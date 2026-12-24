"""Differential Hypothesis property test for the ledger service (Ruling 20).

Executes randomly generated sequences of real SLH-DSA-signed operations through
the in-process sequencer and three validator replicas and checks four invariants
on every step:
1. Whatever the sequencer finalises, all three validator replicas accept with
   byte-identical checkpoint bodies and identical ``replica_substates``.
2. Every finalised block conserves value per asset (``verify_conservation`` and
   every transaction's postings sum to zero per asset).
3. Every refused operation changes nothing (full state snapshot equality).
4. No caller input ever puts the sequencer into a halted state.

Environment variable ``WWAA_LEDGER_PROP_EXAMPLES`` controls the Hypothesis
``max_examples`` count (default ``6`` random sequences of ``6-8`` steps for
the fast tier — each guaranteeing at least one evidence settlement and one
past-limit slice disposal — plus the explicit ``@example`` sequences that
always run; set higher for deeper property runs).
"""

from __future__ import annotations

import os
import secrets
import threading
from collections import defaultdict
from typing import Any

import httpx
import pytest
from hypothesis import HealthCheck, Phase, example, given, note, settings
from hypothesis import strategies as st
from wwaa_core.actions import ActionKind
from wwaa_core.canonical import dumps, parse_amount, parse_index
from wwaa_core.crypto_pq import SUITE_SLH_DSA_128S
from wwaa_core.dst import FIXTURE_ASSET_EXPONENT, FIXTURE_ASSET_ID, digest, digest_text
from wwaa_core.types import record_digest, validate
from wwaa_core.types.signing import SignPurpose
from wwaa_core.wwap import attach_signature, prepare_signed_context, unsigned_envelope
from wwaa_ledger.quorum import SigningProfile
from wwaa_services.agent_node.hooks_contract import ClockAdvanceRequest
from wwaa_services.cold_device.client import build_approval_binding
from wwaa_services.ledger_node.contract import (
    LedgerClientError,
    LedgerEvidenceItem,
    LedgerOpRequest,
    SyncASGITransport,
)
from wwaa_services.ledger_node.sequencer.translation import (
    derive_system_tx_id,
    replica_substates,
)

from .conftest import (
    SessionCryptoRig,
    build_cosigned_observation_envelope,
    sign_wwap_envelope,
)
from .test_recheck1_repro import _make_terms, _snapshot_state
from .test_recheck2_repro import _sign_bilateral_disposition, _sign_two_party_obs_statement
from .test_ruling19_evidence_repro import (
    _make_obs_statement,
    _sign_obs_block,
    _unsigned_hold_settle_env,
)

PROP_EXAMPLES_ENV = "WWAA_LEDGER_PROP_EXAMPLES"
DEFAULT_PROP_EXAMPLES = 6


class _PropMandate:
    """Session mandate whose repr is the digest, not the SLH-DSA signature."""

    __slots__ = ("envelope", "digest")

    def __init__(self, envelope: dict[str, Any], digest: str) -> None:
        self.envelope = envelope
        self.digest = digest

    def __iter__(self) -> Any:
        yield self.envelope
        yield self.digest

    def __repr__(self) -> str:
        return f"_PropMandate(digest={self.digest})"

    def _repr_pretty_(self, printer: Any, cycle: bool) -> None:
        printer.text("...") if cycle else printer.text(repr(self))


def _configured_examples() -> int:
    raw = os.environ.get(PROP_EXAMPLES_ENV, str(DEFAULT_PROP_EXAMPLES))
    return max(1, int(raw))


def test_property_argument_repr_is_compact() -> None:
    """A failing example must stay a short summary.

    Hypothesis pretty-prints dataclass fields and ignores ``__repr__`` unless
    the type defines ``_repr_pretty_``. Walking ``SessionCryptoRig`` printed
    genesis bytes and signing keys (about 1.5 MB), and the suite runner's
    last 3000 characters then cut off the assertion and the seed.
    """
    from hypothesis.vendor.pretty import pretty

    mandate = _PropMandate({"att": [{"sig": "ab" * 4000}]}, "s512:mandate-digest")
    mandate_text = pretty(mandate)
    assert mandate_text == "_PropMandate(digest=s512:mandate-digest)"
    assert "abababab" not in mandate_text

    rig = SessionCryptoRig.__new__(SessionCryptoRig)
    rig.signers = {"sam-signer": object()}
    rig.genesis_128f = type("G", (), {"digest_text": "f-digest", "canonical_bytes": b"\x00" * 80_000})()
    rig.genesis_128s = type("G", (), {"digest_text": "s-digest", "canonical_bytes": b"\x11" * 80_000})()
    rig_text = pretty(rig)
    assert "canonical_bytes" not in rig_text
    assert "delegate_secret" not in rig_text
    assert "f-digest" in rig_text and "s-digest" in rig_text
    assert len(rig_text) < 400


_HOSTILE_IDS = st.sampled_from(
    [
        "sys",
        "sys:",
        "SYS:",
        "s\u0443s:lookalike",
        "\u0455ys:lookalike",
        "sys:time-limit-release:deadbeef",
        "shared-collision-id",
        "op-normal-1",
    ]
)

_STEP_STRATEGY = st.one_of(
    st.tuples(
        st.just("open_hold"),
        st.sampled_from(["settle", "release"]),
        st.integers(min_value=1, max_value=4),  # max_hold_epochs
        st.integers(min_value=0, max_value=2),  # claim_window_epochs
        st.sampled_from(["normal", "sys_op", "s6_hex32_decoy", "derived_suffix", "no_mandate"]),
    ),
    st.tuples(
        st.just("clock_jump"),
        st.integers(min_value=1, max_value=5),
    ),
    st.tuples(
        st.just("freeze_slice"),
        st.booleans(),  # full_slice
    ),
    st.tuples(
        st.just("dispose_slice"),
        st.booleans(),  # valid_conservation
        st.sampled_from(["normal", "s6_real_collision", "sys_prefix_idem"]),
    ),
    st.tuples(
        st.just("two_sig_obs"),
        st.sampled_from(["valid_obs_and_settle", "hostile_sys_ctx"]),
    ),
    st.tuples(
        st.just("cobatch_reg_and_clock"),
        st.integers(min_value=1, max_value=2),
    ),
    st.tuples(
        st.just("cobatch_conflict"),
    ),
    st.tuples(
        st.just("cross_account_collision"),
        st.sampled_from(["shared-op-a", "shared-op-b", "sys"]),
    ),
    st.tuples(
        st.just("evidence_settle"),
        st.booleans(),  # check_replay_and_reuse
    ),
    st.tuples(
        st.just("past_limit_slice_dispose"),
        st.sampled_from(["all_payee", "split", "all_payer"]),
        st.integers(min_value=1, max_value=2),  # extra epochs past limit_epoch
    ),
    st.tuples(
        st.just("raw_hostile_http"),
        _HOSTILE_IDS,
        _HOSTILE_IDS,
    ),
)


@st.composite
def _sequence_strategy(draw: st.DrawFn) -> list[tuple[Any, ...]]:
    """Generate 6-8 step sequences guaranteeing >=1 evidence settlement and >=1 past-limit slice disposal."""
    core = draw(st.lists(_STEP_STRATEGY, min_size=4, max_size=6))
    ev_step = draw(st.tuples(st.just("evidence_settle"), st.booleans()))
    pl_step = draw(
        st.tuples(
            st.just("past_limit_slice_dispose"),
            st.sampled_from(["all_payee", "split", "all_payer"]),
            st.integers(min_value=1, max_value=2),
        )
    )
    return list(draw(st.permutations([*core, ev_step, pl_step])))


_SEQUENCE_STRATEGY = _sequence_strategy()


def _assert_replicas_and_conservation(ledger: Any) -> None:
    """Assert sequencer and all 3 validators agree byte-for-byte and conserve value per asset."""
    seq = ledger._sequencer  # noqa: SLF001
    assert seq is not None
    assert seq.halted_state is None, f"sequencer halted unexpectedly: {seq.halted_state}"
    assert ledger.client.get_healthz().status == "ok"

    seq_cp = ledger.client.get_latest_checkpoint()
    seq_height = parse_index(seq_cp.body["sequence"])
    seq_body_bytes = dumps(seq_cp.body)
    seq_substates = replica_substates(seq._journal, seq._meta)  # noqa: SLF001
    seq._journal.verify_conservation()  # noqa: SLF001

    # Check per-transaction per-asset posting sum == 0 across every finalised block.
    for h in range(seq_height + 1):
        prop = seq._store.get_proposal_archive(h)  # noqa: SLF001
        assert prop is not None
        for tx in prop["transactions"]:
            totals: dict[str, int] = defaultdict(int)
            for posting in tx["postings"]:
                amt = parse_amount(posting["amount"])
                asset = str(posting["asset_id"])
                totals[asset] += amt if posting["direction"] == "CREDIT" else -amt
            for asset, net in totals.items():
                assert net == 0, f"block {h} tx {tx['tx_id']} unbalanced for {asset}: {net}"

    # Check every validator replica has the exact same finalized checkpoint body and substates.
    assert ledger.wait_for_final_delivery(timeout=15.0)
    for vid, vsvc in ledger._validators.items():  # noqa: SLF001
        assert ledger.validator_clients[vid].get_healthz().status == "ok"
        v_head = vsvc._vote_store.head()  # noqa: SLF001
        assert v_head is not None
        assert v_head.sequence == seq_height, f"{vid} head {v_head.sequence} != {seq_height}"
        v_fin = vsvc._vote_store.get_finalized(seq_height)  # noqa: SLF001
        assert v_fin is not None
        assert dumps(v_fin["body"]) == seq_body_bytes, f"{vid} checkpoint body differs at height {seq_height}"
        assert vsvc._meta is not None  # noqa: SLF001
        v_substates = replica_substates(vsvc._journal, vsvc._meta)  # noqa: SLF001
        assert v_substates == seq_substates, f"{vid} substates differ at height {seq_height}"
        vsvc._journal.verify_conservation()  # noqa: SLF001


@pytest.fixture(scope="module")
def prop_sam_mandate(crypto_rig: SessionCryptoRig) -> _PropMandate:
    """Sign one real cold-root SLH-DSA-128s mandate for Sam once per module for fast Hypothesis runs."""
    with crypto_rig.new_ledger(signing_profile=SigningProfile.TEST_128F) as ledger:
        st_sam = ledger.client.get_account_status("sam")
    delegate_kid = st_sam.keyset["delegate_key_ids"][0]
    mandate_body = validate(
        "auth.mandate",
        {
            "schema": "wwaa-poc/auth.mandate/1",
            "mandate_id": "m-prop-session",
            "principal_id": "sam",
            "delegate_id": "sam",
            "delegate_key_id": delegate_kid,
            "audience": "alex",
            "policy_digest": st_sam.policy_state["active_policy_root"],
            "allowed_actions": [ActionKind.PAY_HOLD.value, ActionKind.OBSERVE.value],
            "recipient_rules": ["alex"],
            "purpose_rules": ["poc:commerce"],
            "data_scope": ["poc:summary"],
            "procedure_digest": None,
            "runtime_profile_digest": None,
            "tool_bindings": [],
            "per_asset_limits": [{"asset_id": FIXTURE_ASSET_ID, "max_amount": "1500000000"}],
            "fee_limits": [{"asset_id": FIXTURE_ASSET_ID, "max_amount": "50000000"}],
            "budget_window_and_refund_rule": {"window_epochs": "168", "refund_rule_digest": None},
            "budget_authority_id": "budget-sam-prop-session",
            "challenge_policy": None,
            "expires_at": "10000",
            "status_reference": st_sam.checkpoint_digest,
            "attenuation": {
                "parent_mandate_digest": None,
                "depth_remaining": "1",
                "issuer_key_id": st_sam.keyset["cold_root_key_id"],
            },
        },
    )
    m_mat = prepare_signed_context(
        suite_id=SUITE_SLH_DSA_128S,
        execution_domain_digest=crypto_rig.genesis_128f.ledger.execution_domain_digest,
        account_id="sam",
        policy_epoch=st_sam.policy_state["policy_epoch"],
        authority_id="sam",
        audience="alex",
        operation_id="op-prop-session-mandate",
        nonce=secrets.token_bytes(16),
        not_before=0,
        expires_at=10_000,
        keyset_commitment=st_sam.policy_state["keyset_commitment"],
        payload_type="auth.mandate",
        payload=mandate_body,
        purpose=SignPurpose.ROOT_MANDATE.value,
    )
    code = f"CODE-{secrets.token_hex(6).upper()}"
    cold_res = crypto_rig.cold.client.sign_root_mandate(
        account_id="sam",
        m=m_mat.context,
        payload=mandate_body,
        approval_code=code,
        approval_binding=build_approval_binding(
            approval_code=code,
            account_id="sam",
            node_id="node-sam",
            kind="MANDATE_ISSUE",
            payload_digest=str(m_mat.context["payload_digest"]),
        ),
    )
    assert cold_res.ok and cold_res.signature is not None and cold_res.key_id is not None
    mandate_env = attach_signature(
        unsigned_envelope("auth.mandate", mandate_body),
        m_mat,
        key_id=cold_res.key_id,
        signature=cold_res.signature,
    )
    return _PropMandate(mandate_env, digest_text(record_digest("auth.mandate", mandate_body)))


@settings(
    max_examples=_configured_examples(),
    deadline=None,
    database=None,
    phases=[Phase.explicit, Phase.reuse, Phase.generate],
    suppress_health_check=[HealthCheck.function_scoped_fixture, HealthCheck.too_slow],
)
# Explicit example 1 (T13): S5 collision + real hold-limit crossing with no freeze of victim.
@example(
    steps=[
        ("open_hold", "release", 2, 0, "normal"),
        ("open_hold", "release", 5, 0, "sys_op"),
        ("clock_jump", 3),
    ]
)
# Explicit example 2 (T13): S6 real collision (hex32 decoy hold_id + Idempotency-Key='sys:slice-limit-dispose-release')
# followed by slice-limit crossing on the frozen victim hold.
@example(
    steps=[
        ("open_hold", "release", 2, 1, "normal"),
        ("freeze_slice", True),
        ("open_hold", "release", 6, 1, "s6_hex32_decoy"),
        ("freeze_slice", True),
        ("dispose_slice", True, "s6_real_collision"),
        ("clock_jump", 4),
    ]
)
# Explicit example 3 (T13): S1 hostile two-sig ctx + S14 cross-account reuse + co-batched reg+clock + hostile HTTP.
@example(
    steps=[
        ("two_sig_obs", "hostile_sys_ctx"),
        ("cross_account_collision", "shared-op-a"),
        ("cobatch_reg_and_clock", 1),
        ("raw_hostile_http", "SYS:", "s\u0443s:lookalike"),
    ]
)
# Explicit example 4 (T13/T14): reserved-prefix passes, two ops conflict in one batch, plus validator-only precheck refusal.
@example(
    steps=[
        ("cobatch_conflict",),
        ("precheck_validator_refusal",),
        ("clock_jump", 1),
    ]
)
# Explicit example 5 (Part C): unsigned evidence HOLD_SETTLE (Ruling 19) + past-limit slice disposal (S18).
@example(
    steps=[
        ("open_hold", "settle", 4, 0, "normal"),
        ("evidence_settle", True),
        ("past_limit_slice_dispose", "all_payee", 2),
        ("clock_jump", 1),
    ]
)
# Ruling 20: sam's hold stores caller id "sys"; a later royalty policy that reuses
# it with a different body is 409 IDEMPOTENCY_KEY_REUSED and changes nothing.
# Alex's first use of the same string is not a conflict (S14).
@example(
    steps=[
        ("open_hold", "release", 1, 0, "sys_op"),
        ("cross_account_collision", "sys"),
        ("evidence_settle", False),
        ("past_limit_slice_dispose", "all_payee", 1),
    ]
)
# Ruling 20: two dispositions share one Idempotency-Key in the bilateral scope.
# The second is 409 and changes nothing.
@example(
    steps=[
        ("open_hold", "release", 2, 0, "normal"),
        ("freeze_slice", True),
        ("dispose_slice", True, "s6_real_collision"),
        ("open_hold", "release", 2, 0, "normal"),
        ("freeze_slice", True),
        ("dispose_slice", True, "s6_real_collision"),
        ("evidence_settle", False),
        ("past_limit_slice_dispose", "split", 1),
    ]
)
# Seed 42: a disposition that balances at frozen_slice+1. The schema accepts it;
# the ledger refuses the slice mismatch and changes nothing.
@example(
    steps=[
        ("freeze_slice", True),
        ("cobatch_conflict",),
        ("open_hold", "release", 2, 2, "normal"),
        ("evidence_settle", False),
        ("freeze_slice", True),
        ("dispose_slice", False, "s6_real_collision"),
        ("past_limit_slice_dispose", "all_payee", 2),
        ("past_limit_slice_dispose", "all_payer", 1),
    ]
)
@given(steps=_SEQUENCE_STRATEGY)
def test_ruling20_differential_property_sequencer_vs_validators(
    crypto_rig: SessionCryptoRig,
    prop_sam_mandate: _PropMandate,
    steps: list[tuple[Any, ...]],
) -> None:
    """Differential property test over random hostile/normal sequences on 1 sequencer + 3 validators."""
    mandate_env, sam_mandate = prop_sam_mandate
    with crypto_rig.new_ledger(signing_profile=SigningProfile.TEST_128F) as ledger:
        client = ledger.client
        hooks = ledger.hooks_client
        assert hooks is not None
        assert ledger._sequencer is not None  # noqa: SLF001

        reg_m = client.submit_ledger_op(
            LedgerOpRequest(operation_id="op-prop-session-mandate", envelope=mandate_env, wait_ms=0),
            idempotency_key="idem-prop-session-mandate",
        )
        assert reg_m.status == "FINAL"
        _assert_replicas_and_conservation(ledger)

        # Track opened holds and per-account used operation ids (T13: never mask S14 409s on first use).
        tracked_holds: list[dict[str, Any]] = []
        used_ids_per_account: dict[str, set[str]] = {"sam": set(), "alex": set()}
        # Ruling 20: operation id and Idempotency-Key are replay keys scoped to the
        # signing account. A different body under a key that account already stored
        # is HTTP 409 IDEMPOTENCY_KEY_REUSED, and that refusal changes nothing.
        stored_ops: dict[str, set[str]] = defaultdict(set)
        stored_idems: dict[str, set[str]] = defaultdict(set)

        def _remember_stored(scope: str, op_id: str, idem: str, status: str) -> None:
            # A reserved sys: operation id is refused before the store (Ruling 18 R2).
            if status != "FINAL" and (status != "REJECTED" or op_id.lower().startswith("sys:")):
                return
            stored_ops[scope].add(op_id)
            stored_idems[scope].add(idem)

        def _replay_key_stored(scope: str, op_id: str, idem: str) -> bool:
            return op_id in stored_ops[scope] or idem in stored_idems[scope]

        rule_rel = digest_text(digest("wwaa-poc/v1/terms", b"default:release"))
        rule_set = digest_text(digest("wwaa-poc/v1/terms", b"default:settle"))

        # Always include a deterministic hostile probe sequence prefix? No — let Hypothesis drive steps,
        # and ensure each step kind exercises real hostile values cleanly.
        for step_idx, step in enumerate(steps):
            note(f"step {step_idx}: {step!r}")
            kind = step[0]
            all_hids = tuple(h["hold_id"] for h in tracked_holds)

            if kind == "open_hold":
                _, default_act, max_ep, claim_w, mode = step
                cur_ep = parse_index(client.get_healthz().current_epoch)
                hid = f"hold-p-{step_idx}-{secrets.token_hex(3)}"
                op_id = f"op-p-open-{step_idx}"
                idem_key = f"idem-p-open-{step_idx}"
                use_mandate: str | None = sam_mandate

                if mode == "sys_op":
                    op_id = "sys"
                    idem_key = "sys"
                    if tracked_holds:
                        victim = tracked_holds[-1]
                        target = derive_system_tx_id(
                            "time-limit-release", victim["hold_id"], str(victim["limit_epoch"])
                        )
                        hid = target.removeprefix("sys:")
                elif mode == "s6_hex32_decoy":
                    if tracked_holds:
                        victim = tracked_holds[0]
                        slice_lim = victim["limit_epoch"] + victim["claim_window"]
                        target = derive_system_tx_id(
                            "slice-limit-dispose-release", victim["hold_id"], str(slice_lim)
                        )
                        hid = target.rsplit(":", 1)[1]
                elif mode == "derived_suffix":
                    target = derive_system_tx_id("time-limit-settle", f"h-{step_idx}", str(cur_ep + max_ep))
                    op_id = target
                    idem_key = target
                elif mode == "no_mandate":
                    use_mandate = None

                line: dict[str, Any] = {
                    "hold_id": hid,
                    "amount": "10000000",
                    "release_rule_digest": rule_set if default_act == "settle" else rule_rel,
                    "max_hold_epochs": str(max_ep),
                    "default_action": default_act,
                }
                if default_act == "settle":
                    line["settle_slot"] = "poc:completion"
                if claim_w > 0:
                    line["claim_window_epochs"] = str(claim_w)

                terms, term_cid = _make_terms(ledger.genesis, holds=[line], tag=f"prop-{step_idx}-{secrets.token_hex(2)}")
                snap_before = _snapshot_state(ledger, holds=all_hids + (hid,))
                env = sign_wwap_envelope(
                    crypto_rig,
                    ledger.genesis,
                    account_id="sam",
                    payload_type="terms",
                    payload=terms,
                    operation_id=op_id,
                    mandate_digest=use_mandate,
                )
                try:
                    resp = client.submit_ledger_op(
                        LedgerOpRequest(operation_id=op_id, envelope=env, wait_ms=0),
                        idempotency_key=idem_key,
                    )
                    if resp.status == "REJECTED":
                        assert _snapshot_state(ledger, holds=all_hids + (hid,)) == snap_before
                    else:
                        assert resp.status == "FINAL"
                        tracked_holds.append(
                            {
                                "hold_id": hid,
                                "term_cid": term_cid,
                                "default_action": default_act,
                                "principal": 10_000_000,
                                "limit_epoch": cur_ep + max_ep,
                                "claim_window": claim_w,
                                "is_s6_decoy": mode == "s6_hex32_decoy",
                            }
                        )
                    _remember_stored("acct:sam", op_id, idem_key, resp.status)
                except LedgerClientError as exc:
                    # Ruling 20: 409 is a different body under a key this account already stored.
                    if exc.status_code == 409:
                        assert _replay_key_stored("acct:sam", op_id, idem_key), (
                            f"step {step_idx}: 409 on new hold op {op_id!r} idem {idem_key!r}"
                        )
                    else:
                        assert 400 <= exc.status_code < 500, f"step {step_idx}: {exc}"
                    assert _snapshot_state(ledger, holds=all_hids + (hid,)) == snap_before

            elif kind == "clock_jump":
                _, hours = step
                clk = hooks.advance_clock(
                    ClockAdvanceRequest(hours=hours, reason=f"prop-jump-{step_idx}"),
                    idempotency_key=f"clk-p-{step_idx}-{secrets.token_hex(3)}",
                )
                assert parse_index(clk.new_epoch) == parse_index(clk.previous_epoch) + hours

            elif kind == "freeze_slice":
                _, full_slice = step
                open_candidates = [
                    h for h in tracked_holds if client.get_ledger_hold(h["hold_id"]).state == "OPEN"
                ]
                if open_candidates:
                    target_h = open_candidates[0]
                    amt = target_h["principal"] if full_slice else target_h["principal"] // 2
                    cid_lbl = f"case-p-{step_idx}-{secrets.token_hex(2)}"
                    cur_ep_frz = parse_index(client.get_healthz().current_epoch)
                    frz = validate(
                        "dispute.case_intent",
                        {
                            "schema": "wwaa-poc/dispute.case_intent/1",
                            "case_id": cid_lbl,
                            "term_cid": target_h["term_cid"],
                            "hold_id": target_h["hold_id"],
                            "claimant_authority_id": "alex",
                            "respondent_authority_id": "sam",
                            "alleged_rule": "poc:rule",
                            "asset_id": FIXTURE_ASSET_ID,
                            "exponent": FIXTURE_ASSET_EXPONENT,
                            "held_amount": str(amt),
                            "evidence_digest": digest_text(
                                digest("wwaa-poc/v1/dispute.case_intent", cid_lbl.encode("ascii"))
                            ),
                            "opened_at": str(cur_ep_frz),
                        },
                    )
                    snap_before = _snapshot_state(ledger, holds=all_hids)
                    op_id = f"op-p-frz-{step_idx}"
                    resp = client.submit_ledger_op(
                        LedgerOpRequest(
                            operation_id=op_id,
                            envelope=sign_wwap_envelope(
                                crypto_rig,
                                ledger.genesis,
                                account_id="alex",
                                payload_type="dispute.case_intent",
                                payload=frz,
                                operation_id=op_id,
                            ),
                            wait_ms=0,
                        ),
                        idempotency_key=f"idem-p-frz-{step_idx}",
                    )
                    if resp.status == "REJECTED":
                        assert _snapshot_state(ledger, holds=all_hids) == snap_before

            elif kind == "dispose_slice":
                _, valid_cons, idem_mode = step
                frozen_candidates = [
                    h for h in tracked_holds if client.get_ledger_hold(h["hold_id"]).state == "FROZEN"
                ]
                if frozen_candidates:
                    if idem_mode == "s6_real_collision":
                        decoys = [h for h in frozen_candidates if h.get("is_s6_decoy")]
                        target_h = decoys[0] if decoys else frozen_candidates[-1]
                    else:
                        target_h = frozen_candidates[0]
                    h_view = client.get_ledger_hold(target_h["hold_id"])
                    frozen_amt = parse_amount(h_view.frozen_slices[0].amount)
                    # Schema require_sum rejects an award that does not add up to
                    # held_amount, so that body never reaches the ledger. A record
                    # that balances at frozen_slice+1 is schema-valid; the ledger
                    # refuses it because held_amount is not the frozen slice.
                    if valid_cons:
                        held_amt = frozen_amt
                        rel_amt = frozen_amt // 2
                        pay_amt = frozen_amt - rel_amt
                    else:
                        held_amt = frozen_amt + 1
                        rel_amt = held_amt // 2
                        pay_amt = held_amt - rel_amt
                    op_id = f"op-p-disp-{step_idx}"
                    if idem_mode == "s6_real_collision":
                        idem_key = "sys:slice-limit-dispose-release"
                    elif idem_mode == "sys_prefix_idem":
                        idem_key = f"SYS:disp-{step_idx}"
                    else:
                        idem_key = f"idem-p-disp-{step_idx}"
                    disp_env = _sign_bilateral_disposition(
                        crypto_rig,
                        ledger.genesis,
                        hold_id=target_h["hold_id"],
                        term_cid=target_h["term_cid"],
                        held_amount=held_amt,
                        release_amount=rel_amt,
                        payee_award=pay_amt,
                        op_id=op_id,
                        case_id=f"case-d-{step_idx}",
                    )
                    snap_before = _snapshot_state(ledger, holds=all_hids)
                    disp_scope = "bilateral:alex,sam"
                    try:
                        resp = client.submit_ledger_op(
                            LedgerOpRequest(operation_id=op_id, envelope=disp_env, wait_ms=0),
                            idempotency_key=idem_key,
                        )
                    except LedgerClientError as exc:
                        # Ruling 20: same bilateral scope, same Idempotency-Key, different body.
                        assert exc.status_code == 409, f"step {step_idx}: {exc}"
                        assert _replay_key_stored(disp_scope, op_id, idem_key), (
                            f"step {step_idx}: 409 on new disposition {op_id!r} idem {idem_key!r}"
                        )
                        assert _snapshot_state(ledger, holds=all_hids) == snap_before
                    else:
                        if resp.status == "REJECTED":
                            assert _snapshot_state(ledger, holds=all_hids) == snap_before
                            if not valid_cons:
                                from wwaa_core.errors import ReasonCode

                                assert ReasonCode.UNTYPED_PROPOSAL in resp.reason_codes, (
                                    f"step {step_idx}: slice mismatch refused as {resp.reason_codes}"
                                )
                        else:
                            assert valid_cons is True
                            assert resp.status == "FINAL"
                        # The slice-mismatch refusal is authenticated=False, so the
                        # ledger does not store it. Remembering it would hide a later 409.
                        if valid_cons:
                            _remember_stored(disp_scope, op_id, idem_key, resp.status)

            elif kind == "two_sig_obs":
                _, mode = step
                cur_ep = parse_index(client.get_healthz().current_epoch)
                if mode == "hostile_sys_ctx":
                    subj = digest_text(digest("wwaa-poc/v1/terms", f"prop-hostile-obs-{step_idx}".encode()))
                    bad_env, _ = _sign_two_party_obs_statement(
                        crypto_rig,
                        ledger.genesis,
                        signer_a="sam",
                        signer_b="alex",
                        subject_ref=subj,
                        slot="poc:completion",
                        op_id_a=f"sys:prop-halt-{step_idx}",
                        op_id_b=f"op-p-obs-b-{step_idx}",
                        observed_at=cur_ep,
                    )
                    snap_before = _snapshot_state(ledger, holds=all_hids)
                    resp = client.submit_ledger_op(
                        LedgerOpRequest(operation_id=f"op-p-obs-wrap-{step_idx}", envelope=bad_env, wait_ms=0),
                        idempotency_key=f"idem-p-obs-wrap-{step_idx}",
                    )
                    assert resp.status == "REJECTED"
                    assert _snapshot_state(ledger, holds=all_hids) == snap_before
                else:
                    settle_open = [
                        h
                        for h in tracked_holds
                        if h["default_action"] == "settle"
                        and client.get_ledger_hold(h["hold_id"]).state == "OPEN"
                    ]
                    if settle_open:
                        target_h = settle_open[0]
                        obs_env, obs_dig = build_cosigned_observation_envelope(
                            crypto_rig,
                            ledger.genesis,
                            carrier_account_id="alex",
                            signer_a="sam",
                            signer_b="alex",
                            subject_ref=target_h["term_cid"],
                            slot="poc:completion",
                            observed_at=cur_ep,
                            operation_id=f"op-p-cosign-{step_idx}",
                        )
                        obs_r = client.submit_ledger_op(
                            LedgerOpRequest(operation_id=f"op-p-cosign-{step_idx}", envelope=obs_env, wait_ms=0),
                            idempotency_key=f"idem-p-cosign-{step_idx}",
                        )
                        assert obs_r.status == "FINAL"
                        inst = validate(
                            "vouch.instruction",
                            {
                                "schema": "wwaa-poc/vouch.instruction/1",
                                "asset_id": FIXTURE_ASSET_ID,
                                "exponent": FIXTURE_ASSET_EXPONENT,
                                "hold_id": target_h["hold_id"],
                                "op": "HOLD_SETTLE",
                                "amount": str(target_h["principal"]),
                                "basis_digest": obs_dig,
                            },
                        )
                        s_op = f"op-p-settle-{step_idx}"
                        snap_before = _snapshot_state(ledger, holds=all_hids)
                        s_r = client.submit_ledger_op(
                            LedgerOpRequest(
                                operation_id=s_op,
                                envelope=sign_wwap_envelope(
                                    crypto_rig,
                                    ledger.genesis,
                                    account_id="alex",
                                    payload_type="vouch.instruction",
                                    payload=inst,
                                    operation_id=s_op,
                                ),
                                wait_ms=0,
                            ),
                            idempotency_key=f"idem-p-settle-{step_idx}",
                        )
                        if s_r.status == "REJECTED":
                            assert _snapshot_state(ledger, holds=all_hids) == snap_before

            elif kind == "cobatch_reg_and_clock":
                _, hrs = step
                rpol = validate(
                    "royalty_policy",
                    {
                        "schema": "wwaa-poc/royalty_policy/1",
                        "bom_revision_digest": digest_text(digest("wwaa-poc/v1/spine.bom", f"cb-{step_idx}".encode())),
                        "license_digest": digest_text(digest("wwaa-poc/v1/rights.grant", f"cb-{step_idx}".encode())),
                        "fee_split": [{"payee_account_id": "maya", "basis_points": 10000}],
                        "pool_account_id": "maya",
                        "pool_split": [{"payee_account_id": "maya", "basis_points": 10000}],
                        "cascade": "NONE",
                    },
                )
                reg_op = f"op-p-cb-reg-{step_idx}"
                reg_env = sign_wwap_envelope(
                    crypto_rig,
                    ledger.genesis,
                    account_id="alex",
                    payload_type="royalty_policy",
                    payload=rpol,
                    operation_id=reg_op,
                )
                seq_svc = ledger._sequencer  # noqa: SLF001
                seq_svc.hold_batcher()
                out: dict[str, Any] = {}
                errs: list[Exception] = []

                def _send_reg(
                    _out: dict[str, Any] = out,
                    _errs: list[Exception] = errs,
                    _op: str = reg_op,
                    _env: dict[str, Any] = reg_env,
                    _idx: int = step_idx,
                ) -> None:
                    try:
                        _out["reg"] = client.submit_ledger_op(
                            LedgerOpRequest(operation_id=_op, envelope=_env, wait_ms=0),
                            idempotency_key=f"idem-p-cb-reg-{_idx}",
                        )
                    except Exception as exc:  # pragma: no cover
                        _errs.append(exc)

                def _send_clk(
                    _out: dict[str, Any] = out,
                    _errs: list[Exception] = errs,
                    _hrs: int = hrs,
                    _idx: int = step_idx,
                ) -> None:
                    try:
                        _out["clk"] = hooks.advance_clock(
                            ClockAdvanceRequest(hours=_hrs, reason=f"cb-clk-{_idx}"),
                            idempotency_key=f"clk-p-cb-{_idx}",
                        )
                    except Exception as exc:  # pragma: no cover
                        _errs.append(exc)

                t1 = threading.Thread(target=_send_reg)
                t2 = threading.Thread(target=_send_clk)
                t1.start()
                t2.start()
                try:
                    seq_svc.wait_for_batch_queue(2)
                    assert seq_svc.batch_queue_size() == 2
                finally:
                    seq_svc.release_batcher()
                    t1.join()
                    t2.join()
                assert not errs, f"co-batched registration+clock failed: {errs}"
                assert out["reg"].checkpoint_seq == out["clk"].checkpoint_seq

            elif kind == "cobatch_conflict":
                # T13/U9: two individually valid holds queued into ONE batch whose sum exceeds
                # the mandate's remaining budget so staged execution refuses the second with
                # BUDGET_EXCEEDED in that same block without halting.
                seq_svc = ledger._sequencer  # noqa: SLF001
                b_row = seq_svc._journal.budget_for("sam", sam_mandate)  # noqa: SLF001
                sam_acct = client.get_ledger_account("sam")
                spendable_live = sum(
                    parse_amount(a.live) for a in sam_acct.accounts if a.kind == "spendable"
                )
                rem_budget = (
                    0 if b_row is None else max(0, b_row.cap - (b_row.in_flight + b_row.spent))
                )
                # Pick hold_amt so one hold fits within both remaining budget and spendable balance
                # (including carry), while two holds together exceed remaining budget.
                hold_amt = (rem_budget * 6) // 10
                if hold_amt >= 1_000_000 and spendable_live >= hold_amt + (hold_amt // 50) + 1000:
                    t_c1, _ = _make_terms(
                        ledger.genesis,
                        holds=[
                            {
                                "hold_id": f"hold-p-cb1-{step_idx}-{secrets.token_hex(2)}",
                                "amount": str(hold_amt),
                                "release_rule_digest": rule_rel,
                                "max_hold_epochs": "24",
                                "default_action": "release",
                            }
                        ],
                        tag=f"cb1-{step_idx}",
                    )
                    t_c2, _ = _make_terms(
                        ledger.genesis,
                        holds=[
                            {
                                "hold_id": f"hold-p-cb2-{step_idx}-{secrets.token_hex(2)}",
                                "amount": str(hold_amt),
                                "release_rule_digest": rule_rel,
                                "max_hold_epochs": "24",
                                "default_action": "release",
                            }
                        ],
                        tag=f"cb2-{step_idx}",
                    )
                    op_c1 = f"op-p-cb1-{step_idx}"
                    op_c2 = f"op-p-cb2-{step_idx}"
                    env_c1 = sign_wwap_envelope(
                        crypto_rig,
                        ledger.genesis,
                        account_id="sam",
                        payload_type="terms",
                        payload=t_c1,
                        operation_id=op_c1,
                        mandate_digest=sam_mandate,
                    )
                    env_c2 = sign_wwap_envelope(
                        crypto_rig,
                        ledger.genesis,
                        account_id="sam",
                        payload_type="terms",
                        payload=t_c2,
                        operation_id=op_c2,
                        mandate_digest=sam_mandate,
                    )
                    head_before_cb = parse_index(client.get_latest_checkpoint().body["sequence"])
                    seq_svc.hold_batcher()
                    cb_res: dict[str, Any] = {}
                    cb_errs: list[Exception] = []

                    def _send_cb(
                        k: str,
                        oid: str,
                        env_obj: dict[str, Any],
                        idk: str,
                        _res: dict[str, Any] = cb_res,
                        _errs: list[Exception] = cb_errs,
                    ) -> None:
                        try:
                            _res[k] = client.submit_ledger_op(
                                LedgerOpRequest(operation_id=oid, envelope=env_obj, wait_ms=0),
                                idempotency_key=idk,
                            )
                        except Exception as exc:  # pragma: no cover
                            _errs.append(exc)

                    th_a = threading.Thread(target=_send_cb, args=("1", op_c1, env_c1, f"idem-{op_c1}"))
                    th_b = threading.Thread(target=_send_cb, args=("2", op_c2, env_c2, f"idem-{op_c2}"))
                    th_a.start()
                    th_b.start()
                    try:
                        seq_svc.wait_for_batch_queue(2)
                        assert seq_svc.batch_queue_size() == 2
                    finally:
                        seq_svc.release_batcher()
                        th_a.join()
                        th_b.join()
                    assert not cb_errs, f"co-batched conflict raised unexpectedly: {cb_errs}"
                    assert sorted([cb_res["1"].status, cb_res["2"].status]) == ["FINAL", "REJECTED"]
                    fin_cb = cb_res["1"] if cb_res["1"].status == "FINAL" else cb_res["2"]
                    rej_cb = cb_res["1"] if cb_res["1"].status == "REJECTED" else cb_res["2"]
                    from wwaa_core.errors import ReasonCode

                    assert ReasonCode.BUDGET_EXCEEDED in rej_cb.reason_codes
                    assert parse_index(fin_cb.checkpoint_seq or "0") == head_before_cb + 1
                    assert parse_index(client.get_latest_checkpoint().body["sequence"]) == head_before_cb + 1
                    prop_cb = seq_svc._store.get_proposal_archive(head_before_cb + 1)  # noqa: SLF001
                    assert prop_cb is not None and len(prop_cb["transactions"]) == 1

            elif kind == "precheck_validator_refusal":
                # T14/U9: two individually valid ops co-batched into ONE block; both pass
                # prefix checks and sequencer planning, and _validator_precheck refuses the
                # second op when the first is already present, leaving op 1 FINAL and unhalted.
                import wwaa_services.ledger_node.sequencer.service as seq_mod
                from wwaa_core.errors import ReasonCode
                from wwaa_services.ledger_node.sequencer.translation import TranslationRejected

                marked_a = validate(
                    "royalty_policy",
                    {
                        "schema": "wwaa-poc/royalty_policy/1",
                        "bom_revision_digest": digest_text(
                            digest("wwaa-poc/v1/spine.bom", f"precheck-a-{step_idx}".encode())
                        ),
                        "license_digest": digest_text(
                            digest("wwaa-poc/v1/rights.grant", f"precheck-a-{step_idx}".encode())
                        ),
                        "fee_split": [{"payee_account_id": "maya", "basis_points": 10000}],
                        "pool_account_id": "maya",
                        "pool_split": [{"payee_account_id": "maya", "basis_points": 10000}],
                        "cascade": "NONE",
                    },
                )
                marked_b = validate(
                    "royalty_policy",
                    {
                        "schema": "wwaa-poc/royalty_policy/1",
                        "bom_revision_digest": digest_text(
                            digest("wwaa-poc/v1/spine.bom", f"precheck-b-{step_idx}".encode())
                        ),
                        "license_digest": digest_text(
                            digest("wwaa-poc/v1/rights.grant", f"precheck-b-{step_idx}".encode())
                        ),
                        "fee_split": [{"payee_account_id": "maya", "basis_points": 10000}],
                        "pool_account_id": "maya",
                        "pool_split": [{"payee_account_id": "maya", "basis_points": 10000}],
                        "cascade": "NONE",
                    },
                )
                op_pre_a = f"op-p-precheck-a-{step_idx}"
                op_pre_b = f"op-p-precheck-b-{step_idx}"
                env_pre_a = sign_wwap_envelope(
                    crypto_rig,
                    ledger.genesis,
                    account_id="sam",
                    payload_type="royalty_policy",
                    payload=marked_a,
                    operation_id=op_pre_a,
                )
                env_pre_b = sign_wwap_envelope(
                    crypto_rig,
                    ledger.genesis,
                    account_id="alex",
                    payload_type="royalty_policy",
                    payload=marked_b,
                    operation_id=op_pre_b,
                )
                head_before_pre = parse_index(client.get_latest_checkpoint().body["sequence"])
                orig_exec = seq_mod.execute_verified_envelopes
                called = {"first": False, "refused_second": False}

                def _refuse_second(
                    _orig: Any = orig_exec,
                    _ma: dict[str, Any] = marked_a,
                    _mb: dict[str, Any] = marked_b,
                    _called: dict[str, bool] = called,
                    **kwargs: Any,
                ) -> list[dict[str, Any]]:
                    meta_arg = kwargs.get("meta")
                    existing_boms = {
                        str(p.get("bom_revision_digest", ""))
                        for p in getattr(meta_arg, "royalty_policies", {}).values()
                    }
                    for e in kwargs.get("envelopes", ()):
                        if e.get("type") == "royalty_policy":
                            bom = str(e["payload"]["bom_revision_digest"])
                            if bom in {_ma["bom_revision_digest"], _mb["bom_revision_digest"]}:
                                other = (
                                    _mb["bom_revision_digest"]
                                    if bom == _ma["bom_revision_digest"]
                                    else _ma["bom_revision_digest"]
                                )
                                if other in existing_boms:
                                    _called["refused_second"] = True
                                    raise TranslationRejected(
                                        ReasonCode.PAYLOAD_DIGEST_MISMATCH,
                                        "property test same-batch precheck refusal",
                                        authenticated=False,
                                    )
                                _called["first"] = True
                    return _orig(**kwargs)

                seq_svc = ledger._sequencer  # noqa: SLF001
                pre_res: dict[str, Any] = {}
                pre_errs: list[Exception] = []

                def _send_pre(
                    k: str,
                    oid: str,
                    env_obj: dict[str, Any],
                    idk: str,
                    _res: dict[str, Any] = pre_res,
                    _errs: list[Exception] = pre_errs,
                ) -> None:
                    try:
                        _res[k] = client.submit_ledger_op(
                            LedgerOpRequest(operation_id=oid, envelope=env_obj, wait_ms=0),
                            idempotency_key=idk,
                        )
                    except Exception as exc:  # pragma: no cover
                        _errs.append(exc)

                seq_mod.execute_verified_envelopes = _refuse_second  # type: ignore[assignment]
                try:
                    seq_svc.hold_batcher()
                    th_pa = threading.Thread(
                        target=_send_pre, args=("a", op_pre_a, env_pre_a, f"idem-{op_pre_a}")
                    )
                    th_pb = threading.Thread(
                        target=_send_pre, args=("b", op_pre_b, env_pre_b, f"idem-{op_pre_b}")
                    )
                    th_pa.start()
                    th_pb.start()
                    try:
                        seq_svc.wait_for_batch_queue(2)
                        assert seq_svc.batch_queue_size() == 2
                    finally:
                        seq_svc.release_batcher()
                        th_pa.join()
                        th_pb.join()
                finally:
                    seq_mod.execute_verified_envelopes = orig_exec  # type: ignore[assignment]
                assert not pre_errs, f"same-batch precheck raised unexpectedly: {pre_errs}"
                assert called["first"] is True and called["refused_second"] is True
                assert sorted([pre_res["a"].status, pre_res["b"].status]) == ["FINAL", "REJECTED"]
                fin_pre = pre_res["a"] if pre_res["a"].status == "FINAL" else pre_res["b"]
                assert parse_index(fin_pre.checkpoint_seq or "0") == head_before_pre + 1

            elif kind == "cross_account_collision":
                _, shared_id = step
                for acct in ("sam", "alex"):
                    rpol = validate(
                        "royalty_policy",
                        {
                            "schema": "wwaa-poc/royalty_policy/1",
                            "bom_revision_digest": digest_text(
                                digest("wwaa-poc/v1/spine.bom", f"col-{acct}-{step_idx}".encode())
                            ),
                            "license_digest": digest_text(
                                digest("wwaa-poc/v1/rights.grant", f"col-{acct}-{step_idx}".encode())
                            ),
                            "fee_split": [{"payee_account_id": "maya", "basis_points": 10000}],
                            "pool_account_id": "maya",
                            "pool_split": [{"payee_account_id": "maya", "basis_points": 10000}],
                            "cascade": "NONE",
                        },
                    )
                    env = sign_wwap_envelope(
                        crypto_rig,
                        ledger.genesis,
                        account_id=acct,
                        payload_type="royalty_policy",
                        payload=rpol,
                        operation_id=shared_id,
                    )
                    snap_before = _snapshot_state(ledger, holds=all_hids)
                    scope = f"acct:{acct}"
                    # T13 / S14: 409 is legitimate only when THIS account already stored the id.
                    # Another account's use of the same string must not collide.
                    already = shared_id in used_ids_per_account[acct] or _replay_key_stored(
                        scope, shared_id, shared_id
                    )
                    try:
                        r = client.submit_ledger_op(
                            LedgerOpRequest(operation_id=shared_id, envelope=env, wait_ms=0),
                            idempotency_key=shared_id,
                        )
                        if r.status == "REJECTED":
                            assert _snapshot_state(ledger, holds=all_hids) == snap_before
                        else:
                            used_ids_per_account[acct].add(shared_id)
                        _remember_stored(scope, shared_id, shared_id, r.status)
                    except LedgerClientError as exc:
                        assert already, (
                            f"step {step_idx}: S14 regression: {acct!r} "
                            f"got 409 on first use of {shared_id!r}"
                        )
                        assert exc.status_code == 409, f"step {step_idx}: {exc}"
                        assert _snapshot_state(ledger, holds=all_hids) == snap_before

            elif kind == "evidence_settle":
                # Part C / Ruling 19: unsigned vouch.instruction HOLD_SETTLE backed by obs.cosigned evidence.
                _, check_replay_and_reuse = step
                cur_ep = parse_index(client.get_healthz().current_epoch)
                settle_open = [
                    h
                    for h in tracked_holds
                    if h["default_action"] == "settle"
                    and client.get_ledger_hold(h["hold_id"]).state == "OPEN"
                    and cur_ep < h["limit_epoch"]
                ]
                target_h: dict[str, Any] | None = settle_open[0] if settle_open else None
                if target_h is None:
                    hid = f"hold-p-ev-{step_idx}-{secrets.token_hex(3)}"
                    open_op = f"op-p-ev-open-{step_idx}"
                    ev_terms, ev_cid = _make_terms(
                        ledger.genesis,
                        holds=[
                            {
                                "hold_id": hid,
                                "amount": "10000000",
                                "release_rule_digest": rule_set,
                                "max_hold_epochs": "6",
                                "default_action": "settle",
                                "settle_slot": "poc:completion",
                            }
                        ],
                        observation_slots=["poc:completion"],
                        tag=f"prop-ev-{step_idx}-{secrets.token_hex(2)}",
                    )
                    open_r = client.submit_ledger_op(
                        LedgerOpRequest(
                            operation_id=open_op,
                            envelope=sign_wwap_envelope(
                                crypto_rig,
                                ledger.genesis,
                                account_id="sam",
                                payload_type="terms",
                                payload=ev_terms,
                                operation_id=open_op,
                                mandate_digest=sam_mandate,
                            ),
                            wait_ms=0,
                        ),
                        idempotency_key=f"idem-{open_op}",
                    )
                    assert open_r.status == "FINAL"
                    target_h = {
                        "hold_id": hid,
                        "term_cid": ev_cid,
                        "default_action": "settle",
                        "principal": 10_000_000,
                        "limit_epoch": cur_ep + 6,
                        "claim_window": 0,
                        "is_s6_decoy": False,
                    }
                    tracked_holds.append(target_h)
                    all_hids = tuple(h["hold_id"] for h in tracked_holds)

                stmt = _make_obs_statement(
                    subject_ref=target_h["term_cid"],
                    slot="poc:completion",
                    observed_at=cur_ep,
                    tag=f"prop-ev-s-{step_idx}-{secrets.token_hex(2)}".encode(),
                )
                blk_sam = _sign_obs_block(
                    crypto_rig,
                    ledger,
                    account_id="sam",
                    statement=stmt,
                    operation_id=f"op-p-ev-obs-s-{step_idx}",
                )
                blk_alex = _sign_obs_block(
                    crypto_rig,
                    ledger,
                    account_id="alex",
                    statement=stmt,
                    operation_id=f"op-p-ev-obs-a-{step_idx}",
                )
                cosigned = validate(
                    "obs.cosigned",
                    {
                        "schema": "wwaa-poc/obs.cosigned/1",
                        "statement": stmt,
                        "att": [blk_sam, blk_alex],
                    },
                )
                cosigned_dig = digest_text(record_digest("obs.cosigned", cosigned))
                ev_op_id = f"settle-{target_h['hold_id']}"
                ev_req = LedgerOpRequest(
                    operation_id=ev_op_id,
                    envelope=_unsigned_hold_settle_env(
                        hold_id=target_h["hold_id"],
                        amount=target_h["principal"],
                        basis_digest=cosigned_dig,
                    ),
                    evidence=[LedgerEvidenceItem(record_type="obs.cosigned", body=cosigned)],
                    wait_ms=0,
                )
                ev_res = client.submit_ledger_op(ev_req, idempotency_key=f"idem-{ev_op_id}")
                assert ev_res.status == "FINAL"
                assert ev_res.tx_id is not None and ev_res.tx_id.startswith("sys:evidence-settle:")
                assert client.get_ledger_hold(target_h["hold_id"]).state == "SETTLED"

                if check_replay_and_reuse:
                    snap_post_ev = _snapshot_state(ledger, holds=all_hids)
                    rep_ev = client.submit_ledger_op(ev_req, idempotency_key=f"idem-{ev_op_id}")
                    assert rep_ev.status == "FINAL"
                    assert rep_ev.replayed is True
                    assert rep_ev.tx_id == ev_res.tx_id
                    assert _snapshot_state(ledger, holds=all_hids) == snap_post_ev

            elif kind == "past_limit_slice_dispose":
                # Part C / S18: freeze full slice, advance past limit_epoch (within claim_window),
                # then dispose bilaterally past the limit and check conservation + byte-identical blocks.
                _, award_mode, extra_ep = step
                cur_ep = parse_index(client.get_healthz().current_epoch)
                hid = f"hold-p-pl-{step_idx}-{secrets.token_hex(3)}"
                open_op = f"op-p-pl-open-{step_idx}"
                claim_w = extra_ep + 2
                pl_terms, pl_cid = _make_terms(
                    ledger.genesis,
                    holds=[
                        {
                            "hold_id": hid,
                            "amount": "10000000",
                            "release_rule_digest": rule_rel,
                            "max_hold_epochs": "1",
                            "claim_window_epochs": str(claim_w),
                            "default_action": "release",
                        }
                    ],
                    tag=f"prop-pl-{step_idx}-{secrets.token_hex(2)}",
                )
                open_pl = client.submit_ledger_op(
                    LedgerOpRequest(
                        operation_id=open_op,
                        envelope=sign_wwap_envelope(
                            crypto_rig,
                            ledger.genesis,
                            account_id="sam",
                            payload_type="terms",
                            payload=pl_terms,
                            operation_id=open_op,
                            mandate_digest=sam_mandate,
                        ),
                        wait_ms=0,
                    ),
                    idempotency_key=f"idem-{open_op}",
                )
                assert open_pl.status == "FINAL"
                tracked_holds.append(
                    {
                        "hold_id": hid,
                        "term_cid": pl_cid,
                        "default_action": "release",
                        "principal": 10_000_000,
                        "limit_epoch": cur_ep + 1,
                        "claim_window": claim_w,
                        "is_s6_decoy": False,
                    }
                )
                all_hids = tuple(h["hold_id"] for h in tracked_holds)

                # Freeze full 10,000,000 slice before limit_epoch.
                frz_case = f"case-p-pl-{step_idx}-{secrets.token_hex(2)}"
                frz_op = f"op-p-pl-frz-{step_idx}"
                frz_body = validate(
                    "dispute.case_intent",
                    {
                        "schema": "wwaa-poc/dispute.case_intent/1",
                        "case_id": frz_case,
                        "term_cid": pl_cid,
                        "hold_id": hid,
                        "claimant_authority_id": "alex",
                        "respondent_authority_id": "sam",
                        "alleged_rule": "poc:rule",
                        "asset_id": FIXTURE_ASSET_ID,
                        "exponent": FIXTURE_ASSET_EXPONENT,
                        "held_amount": "10000000",
                        "evidence_digest": digest_text(
                            digest("wwaa-poc/v1/dispute.case_intent", frz_case.encode("ascii"))
                        ),
                        "opened_at": str(cur_ep),
                    },
                )
                frz_r = client.submit_ledger_op(
                    LedgerOpRequest(
                        operation_id=frz_op,
                        envelope=sign_wwap_envelope(
                            crypto_rig,
                            ledger.genesis,
                            account_id="alex",
                            payload_type="dispute.case_intent",
                            payload=frz_body,
                            operation_id=frz_op,
                        ),
                        wait_ms=0,
                    ),
                    idempotency_key=f"idem-{frz_op}",
                )
                assert frz_r.status == "FINAL"
                assert client.get_ledger_hold(hid).state == "FROZEN"

                # Advance strictly past limit_epoch (1 + extra_ep) while still inside claim_window.
                hooks.advance_clock(
                    ClockAdvanceRequest(hours=1 + extra_ep, reason=f"prop-pl-past-limit-{step_idx}"),
                    idempotency_key=f"clk-p-pl-{step_idx}-{secrets.token_hex(3)}",
                )
                h_past = client.get_ledger_hold(hid)
                assert h_past.state == "FROZEN"
                # The hold is funded to the end of the claim window, so the whole slice can still be paid.
                assert parse_amount(h_past.live_amount) >= 10_000_000

                if award_mode == "all_payee":
                    rel_amt, pay_amt = 0, 10_000_000
                elif award_mode == "split":
                    rel_amt, pay_amt = 5_000_000, 5_000_000
                else:
                    rel_amt, pay_amt = 10_000_000, 0

                disp_op = f"op-p-pl-disp-{step_idx}"
                disp_env = _sign_bilateral_disposition(
                    crypto_rig,
                    ledger.genesis,
                    hold_id=hid,
                    term_cid=pl_cid,
                    held_amount=10_000_000,
                    release_amount=rel_amt,
                    payee_award=pay_amt,
                    op_id=disp_op,
                    case_id=frz_case,
                )
                disp_r = client.submit_ledger_op(
                    LedgerOpRequest(operation_id=disp_op, envelope=disp_env, wait_ms=0),
                    idempotency_key=f"idem-{disp_op}",
                )
                assert disp_r.status == "FINAL"
                closed = client.get_ledger_hold(hid)
                assert (closed.state, closed.open_claims) == ("RELEASED", [])

            elif kind == "raw_hostile_http":
                _, hostile_op, hostile_idem = step
                snap_before = _snapshot_state(ledger, holds=all_hids)
                with httpx.Client(
                    base_url="http://ledger-sequencer:7200",
                    transport=SyncASGITransport(ledger.sequencer_app),
                ) as raw_http:
                    try:
                        headers = {"Idempotency-Key": hostile_idem}
                        raw_resp = raw_http.post(
                            "/ledger/v1/ops",
                            headers=headers,
                            json={
                                "operation_id": hostile_op,
                                "envelope": {"schema": "wwaa-poc/wwap.envelope/1", "v": 1, "type": "terms", "payload": {}, "att": []},
                            },
                        )
                        assert raw_resp.status_code < 500
                        if raw_resp.status_code == 200:
                            assert raw_resp.json()["status"] == "REJECTED"
                    except UnicodeEncodeError:
                        # HTTP headers are ASCII/latin-1 only; test Unicode inside JSON body operation_id instead.
                        raw_resp = raw_http.post(
                            "/ledger/v1/ops",
                            headers={"Idempotency-Key": "ascii-idem-unicode-body"},
                            json={
                                "operation_id": hostile_op,
                                "envelope": {"schema": "wwaa-poc/wwap.envelope/1", "v": 1, "type": "terms", "payload": {}, "att": []},
                            },
                        )
                        assert raw_resp.status_code < 500
                        if raw_resp.status_code == 200:
                            assert raw_resp.json()["status"] == "REJECTED"
                assert _snapshot_state(ledger, holds=all_hids) == snap_before

            _assert_replicas_and_conservation(ledger)

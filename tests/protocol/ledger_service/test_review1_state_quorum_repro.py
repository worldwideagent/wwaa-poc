"""Reproduction tests for LEDGER-REVIEW-1 state, clock, quorum, restart, and custody findings.

Covers findings: [4, 5], [6], [7, 12, 14], [9, 13], [16, 17, 22], [18], [21], [23], [24], [25], [26].
All cryptography is real SLH-DSA via the session's isolated signers, cold device, and validators.
"""

from __future__ import annotations

import concurrent.futures
import os
import secrets
from pathlib import Path
from typing import Any

import httpx
import pytest
from wwaa_core.canonical import dumps, format_hex, parse_amount, parse_index
from wwaa_core.crypto_pq import SUITE_SLH_DSA_128F
from wwaa_core.dst import FIXTURE_ASSET_EXPONENT, FIXTURE_ASSET_ID, digest, digest_text
from wwaa_core.errors import ReasonCode
from wwaa_core.types import record_digest, validate
from wwaa_core.types.signing import SignPurpose
from wwaa_core.wwap import pin, prepare_signed_context
from wwaa_ledger.quorum import SigningProfile, build_checkpoint_signed_context
from wwaa_services.agent_node.hooks_contract import ClockAdvanceRequest
from wwaa_services.bootstrap import build_genesis, load_peers, load_seed, read_public_directories
from wwaa_services.ledger_node.config import ValidatorConfig, parse_address_port, reject_wildcard_bind
from wwaa_services.ledger_node.contract import (
    FinalizedCheckpointView,
    LedgerClientError,
    LedgerOpRequest,
    ValidatorFinalRequest,
    ValidatorProposalRequest,
)
from wwaa_services.ledger_node.core import DEFAULT_VALIDATOR_IDS, InProcessLedger
from wwaa_services.ledger_node.sequencer.translation import replica_substates
from wwaa_services.ledger_node.validator.keystore import ValidatorKeystore
from wwaa_services.ledger_node.validator.service import ValidatorService

from tests.protocol.ledger_service.conftest import (
    PEERS_PATH,
    SEED_PATH,
    SIGNER_NAMES,
    SessionCryptoRig,
    build_act1_terms,
    build_cosigned_observation_envelope,
    register_account_mandate,
    sign_wwap_envelope,
)


def _snapshot_state(ledger: Any) -> dict[str, Any]:
    """Full ledger state snapshot for R15 invariance assertions on refused operations."""
    client = ledger.client
    cp = client.get_latest_checkpoint()
    j_count = 0
    cursor_seq: str | None = None
    while True:
        page = client.get_ledger_journal(after_seq=cursor_seq, limit=200)
        j_count += len(page.entries)
        if not page.has_more or not page.entries:
            break
        cursor_seq = page.next_after_seq
    balances: dict[str, dict[str, int]] = {}
    for acct_id in ("sam", "alex", "maya", "nomad", "commons:collector", "commons:reserve"):
        try:
            acct = client.get_ledger_account(acct_id)
            balances[acct_id] = {r.account_ref: parse_amount(r.booked) for r in acct.accounts}
        except LedgerClientError:
            pass
    holds = {
        h.hold_id: (h.status, h.principal, h.booked, h.frozen_slice)
        for h in ledger._sequencer._journal.holds()  # noqa: SLF001
    }
    bonds = {
        b.bond_account: (b.free_booked, b.frozen_booked, b.slashed_findings, b.freeze_decision)
        for b in ledger._sequencer._journal.bonds()  # noqa: SLF001
    }
    return {
        "checkpoint_seq": cp.body["sequence"],
        "checkpoint_digest": cp.body_digest,
        "registry_root": ledger._sequencer._meta.state_digest(),  # noqa: SLF001
        "journal_count": j_count,
        "balances": balances,
        "holds": holds,
        "bonds": bonds,
    }


def _acct_booked(accounts_resp: Any, ref: str) -> int:
    for row in accounts_resp.accounts:
        if row.account_ref == ref:
            return parse_amount(row.booked)
    raise AssertionError(f"missing account row {ref!r}")


def _single_hold_terms(
    genesis: Any,
    *,
    hold_id: str,
    amount: int,
    max_hold_epochs: int,
    default_action: str,
    claim_window_epochs: int | None = None,
    observation_slots: list[str] | None = None,
    settle_slot: str | None = None,
    rights_dependencies: list[dict[str, Any]] | None = None,
) -> tuple[dict[str, Any], str]:
    bond_ref = next(iter(genesis.initial_bond_terms.keys()))
    rule = digest_text(digest("wwaa-poc/v1/terms", f"default:{default_action}".encode("ascii")))
    slots = observation_slots if observation_slots is not None else ["poc:completion"]
    hold_line: dict[str, Any] = {
        "hold_id": hold_id,
        "amount": str(amount),
        "release_rule_digest": rule,
        "max_hold_epochs": str(max_hold_epochs),
        "default_action": default_action,
    }
    if claim_window_epochs is not None:
        hold_line["claim_window_epochs"] = str(claim_window_epochs)
    if settle_slot is not None:
        hold_line["settle_slot"] = settle_slot
    elif default_action == "settle" and "poc:completion" in slots:
        hold_line["settle_slot"] = "poc:completion"
    pinned = pin(
        {
            "hash_suite": "shake256-512",
            "asset_id": FIXTURE_ASSET_ID,
            "exponent": FIXTURE_ASSET_EXPONENT,
            "price": str(amount),
            "fees": [],
            "holds": [hold_line],
            "completion_predicate_digest": digest_text(digest("wwaa-poc/v1/terms", b"pred")),
            "dispute_policy_digest": digest_text(digest("wwaa-poc/v1/terms", b"disp")),
            "rights_dependencies": rights_dependencies or [],
            "observation_slots": slots,
            "bond_ref": bond_ref,
        },
        {
            "schema": "wwaa-poc/app_terms/1",
            "app_schema_cid": digest_text(digest("wwaa-poc/v1/app_schema", b"{}")),
            "body": {"k": hold_id},
        },
    )
    return pinned.terms, pinned.term_cid


def test_finding_4_5_restart_sequencer_and_validators_on_existing_data(
    crypto_rig: SessionCryptoRig,
    golden: dict[str, Any],
    tmp_path: Path,
) -> None:
    """Stopping and restarting the entire cluster on the same directories continues the chain."""
    persist_dir = tmp_path / "cluster_persist"
    with InProcessLedger(
        genesis=crypto_rig.genesis_128f,
        validator_keys_dirs=crypto_rig.val_keys_128f,
        signing_profile=SigningProfile.TEST_128F,
        base_dir=persist_dir,
    ) as ledger1:
        mandate_digest = register_account_mandate(
            crypto_rig, ledger1, operation_id="op-restart-mandate"
        )
        terms, _cid = build_act1_terms(ledger1.genesis, golden)
        assert (
            ledger1.client.submit_ledger_op(
                LedgerOpRequest(
                    operation_id="op-restart-1",
                    envelope=sign_wwap_envelope(
                        crypto_rig,
                        ledger1.genesis,
                        account_id="sam",
                        payload_type="terms",
                        payload=terms,
                        operation_id="op-restart-1",
                        mandate_digest=mandate_digest,
                    ),
                    wait_ms=0,
                ),
                idempotency_key="idem-restart-1",
            ).status
            == "FINAL"
        )
        assert ledger1.hooks_client is not None
        ledger1.hooks_client.advance_clock(
            ClockAdvanceRequest(hours=2, reason="before restart"),
            idempotency_key="clk-before-restart",
        )
        head_before = ledger1.client.get_latest_checkpoint().body_digest

    # Warm restart on the exact same persist_dir (all existing SQLite databases preserved).
    with InProcessLedger(
        genesis=crypto_rig.genesis_128f,
        validator_keys_dirs=crypto_rig.val_keys_128f,
        signing_profile=SigningProfile.TEST_128F,
        base_dir=persist_dir,
    ) as ledger2:
        assert ledger2.client.get_latest_checkpoint().body["sequence"] == "3"
        assert ledger2.client.get_latest_checkpoint().body_digest == head_before
        assert ledger2.client.get_ledger_hold("act1-primary").state == "OPEN"
        assert ledger2.hooks_client is not None
        clk_after = ledger2.hooks_client.advance_clock(
            ClockAdvanceRequest(hours=1, reason="after restart"),
            idempotency_key="clk-after-restart",
        )
        assert clk_after.checkpoint_seq == "4"
        assert clk_after.new_epoch == "3"


def test_finding_6_cobatched_duplicate_op_does_not_halt_chain(
    crypto_rig: SessionCryptoRig,
) -> None:
    """Two co-batched requests sharing one operation_id never add duplicate txs or halt the chain."""
    with crypto_rig.new_ledger(signing_profile=SigningProfile.TEST_128F, linger_ms=250) as ledger:
        client = ledger.client
        hooks = ledger.hooks_client
        assert hooks is not None

        mandate_digest = register_account_mandate(
            crypto_rig, ledger, operation_id="op-f6-mandate"
        )

        terms, _cid = _single_hold_terms(
            ledger.genesis,
            hold_id="hold-f6-dup",
            amount=10_000_000,
            max_hold_epochs=24,
            default_action="release",
        )
        env1 = sign_wwap_envelope(
            crypto_rig,
            ledger.genesis,
            account_id="sam",
            payload_type="terms",
            payload=terms,
            operation_id="op-f6-dup",
            mandate_digest=mandate_digest,
        )
        env2 = sign_wwap_envelope(
            crypto_rig,
            ledger.genesis,
            account_id="sam",
            payload_type="terms",
            payload=terms,
            operation_id="op-f6-dup",
            mandate_digest=mandate_digest,
        )

        def _send(env: dict[str, Any]) -> Any:
            try:
                return client.submit_ledger_op(
                    LedgerOpRequest(operation_id="op-f6-dup", envelope=env, wait_ms=0),
                    idempotency_key="idem-f6-dup",
                )
            except LedgerClientError as exc:
                return exc

        ledger.hold_batcher()
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            f1 = pool.submit(_send, env1)
            f2 = pool.submit(_send, env2)
            try:
                ledger.wait_for_batch_queue(2)
                assert ledger.batch_queue_size() == 2
            finally:
                ledger.release_batcher()
            r1 = f1.result()
            r2 = f2.result()

        finals = [r for r in (r1, r2) if not isinstance(r, LedgerClientError) and r.status == "FINAL"]
        conflicts = [r for r in (r1, r2) if isinstance(r, LedgerClientError) and r.status_code == 409]
        assert len(finals) == 1
        assert len(conflicts) == 1

        # The chain MUST continue committing subsequent blocks cleanly!
        clk = hooks.advance_clock(
            ClockAdvanceRequest(hours=1, reason="after f6"),
            idempotency_key="clk-after-f6",
        )
        assert clk.checkpoint_seq == "3"


def test_finding_7_12_14_rights_settle_act2_and_archive_replay(
    crypto_rig: SessionCryptoRig,
    golden: dict[str, Any],
    tmp_path: Path,
) -> None:
    """Act 2 settlement with rights_dependencies finalises on all three validators with golden numbers."""
    act2 = golden["act2"]
    with crypto_rig.new_ledger(signing_profile=SigningProfile.TEST_128F) as ledger:
        client = ledger.client
        hooks = ledger.hooks_client
        assert hooks is not None

        bom_digest = digest_text(digest("wwaa-poc/v1/spine.bom", b"act2-bom"))
        lic_digest = digest_text(digest("wwaa-poc/v1/rights.grant", b"act2-license"))
        royalty = validate(
            "royalty_policy",
            {
                "schema": "wwaa-poc/royalty_policy/1",
                "bom_revision_digest": bom_digest,
                "license_digest": lic_digest,
                "fee_split": [
                    {"payee_account_id": "maya", "basis_points": 7000},
                    {"payee_account_id": "spendable:pool-act2", "basis_points": 2800},
                    {"payee_account_id": "commons:reserve", "basis_points": 200},
                ],
                "pool_account_id": "spendable:pool-act2",
                "pool_split": [
                    {"payee_account_id": "acoustic-lab", "basis_points": 6000},
                    {"payee_account_id": "hvac-coop", "basis_points": 4000},
                ],
                "cascade": "NONE",
            },
        )
        rpol_digest = digest_text(record_digest("royalty_policy", royalty))
        use_receipt = validate(
            "rights.use_receipt",
            {
                "schema": "wwaa-poc/rights.use_receipt/1",
                "utilization_event_digest": digest_text(digest("wwaa-poc/v1/rights.use_receipt", b"u-1")),
                "usage_policy_digest": digest_text(digest("wwaa-poc/v1/rights.grant", b"up-1")),
                "result_digest": digest_text(digest("wwaa-poc/v1/spine.revision", b"res-1")),
                "bom_revision_digest": bom_digest,
                "royalty_policy_digest": rpol_digest,
                "quantity": "1",
            },
        )

        # Register royalty_policy and rights.use_receipt in blocks.
        rp_res = client.submit_ledger_op(
            LedgerOpRequest(
                operation_id="op-act2-rpol",
                envelope=sign_wwap_envelope(
                    crypto_rig,
                    ledger.genesis,
                    account_id="alex",
                    payload_type="royalty_policy",
                    payload=royalty,
                    operation_id="op-act2-rpol",
                ),
                wait_ms=0,
            ),
            idempotency_key="idem-act2-rpol",
        )
        assert rp_res.checkpoint_seq is not None

        ur_res = client.submit_ledger_op(
            LedgerOpRequest(
                operation_id="op-act2-urec",
                envelope=sign_wwap_envelope(
                    crypto_rig,
                    ledger.genesis,
                    account_id="alex",
                    payload_type="rights.use_receipt",
                    payload=use_receipt,
                    operation_id="op-act2-urec",
                ),
                wait_ms=0,
            ),
            idempotency_key="idem-act2-urec",
        )
        assert ur_res.checkpoint_seq is not None

        mandate_digest = register_account_mandate(
            crypto_rig, ledger, operation_id="op-act2-mandate"
        )
        terms, term_cid = _single_hold_terms(
            ledger.genesis,
            hold_id="act2-hold",
            amount=act2["principal"],
            max_hold_epochs=act2["time_limit"],
            default_action="settle",
            rights_dependencies=[
                {
                    "license_digest": lic_digest,
                    "royalty_policy_digest": rpol_digest,
                    "bom_revision_digest": bom_digest,
                    "fee": str(act2["fee"]),
                    "payer_account_id": "sam",
                }
            ],
        )
        assert (
            client.submit_ledger_op(
                LedgerOpRequest(
                    operation_id="op-act2-open",
                    envelope=sign_wwap_envelope(
                        crypto_rig,
                        ledger.genesis,
                        account_id="sam",
                        payload_type="terms",
                        payload=terms,
                        operation_id="op-act2-open",
                        mandate_digest=mandate_digest,
                    ),
                    wait_ms=0,
                ),
                idempotency_key="idem-act2-open",
            ).status
            == "FINAL"
        )

        hooks.advance_clock(
            ClockAdvanceRequest(hours=act2["terminal_epoch"], reason="act2 +72h"),
            idempotency_key="clk-act2-72",
        )

        obs_env, obs_digest = build_cosigned_observation_envelope(
            crypto_rig,
            ledger.genesis,
            carrier_account_id="alex",
            signer_a="sam",
            signer_b="alex",
            subject_ref=term_cid,
            slot="poc:completion",
            observed_at=72,
            operation_id="op-act2-obs",
        )
        assert (
            client.submit_ledger_op(
                LedgerOpRequest(operation_id="op-act2-obs", envelope=obs_env, wait_ms=0),
                idempotency_key="idem-act2-obs",
            ).checkpoint_seq
            is not None
        )

        settle_payload = validate(
            "vouch.instruction",
            {
                "schema": "wwaa-poc/vouch.instruction/1",
                "asset_id": FIXTURE_ASSET_ID,
                "exponent": FIXTURE_ASSET_EXPONENT,
                "hold_id": "act2-hold",
                "op": "HOLD_SETTLE",
                "amount": str(act2["principal"]),
                "basis_digest": obs_digest,
            },
        )
        settle_res = client.submit_ledger_op(
            LedgerOpRequest(
                operation_id="op-act2-settle",
                envelope=sign_wwap_envelope(
                    crypto_rig,
                    ledger.genesis,
                    account_id="alex",
                    payload_type="vouch.instruction",
                    payload=settle_payload,
                    operation_id="op-act2-settle",
                ),
                wait_ms=0,
            ),
            idempotency_key="idem-act2-settle",
        )
        assert settle_res.status == "FINAL"
        assert _acct_booked(client.get_ledger_account("alex"), "spendable:alex") == act2["base_payee_amount"]
        assert _acct_booked(client.get_ledger_account("maya"), "spendable:maya") == act2["publisher_amount"]
        assert _acct_booked(client.get_ledger_account("acoustic-lab"), "spendable:acoustic-lab") == act2["upstream_first"]
        assert _acct_booked(client.get_ledger_account("hvac-coop"), "spendable:hvac-coop") == act2["upstream_second"]
        assert _acct_booked(client.get_ledger_account("commons:reserve"), "commons:reserve") == act2["commons_net"]

        # Replay ONLY the block archive into two brand-new ValidatorService instances from genesis
        # and verify identical state digests (including the registry compartment) and head digest.
        # A FINAL answer needs a quorum of votes, not that a validator has applied the block:
        # that happens in the background, so wait for it before reading the live replica.
        assert ledger.wait_for_final_delivery(timeout=15.0)
        live_v1 = ledger._validators["validator-1"]  # noqa: SLF001
        live_substates = replica_substates(live_v1._journal, live_v1._meta)  # noqa: SLF001
        live_head = live_v1._vote_store.head()  # noqa: SLF001
        assert live_head is not None
        head_seq = live_head.sequence
        assert head_seq >= 5
        # The replay must include the settlement, not stop at the block before it.
        assert settle_res.checkpoint_seq == str(head_seq)

        genesis_path = tmp_path / "replay_genesis.json"
        genesis_path.write_bytes(ledger.genesis.canonical_bytes)
        for val_idx, vid in enumerate(("validator-1", "validator-2"), start=1):
            fresh_v = ValidatorService(
                ValidatorConfig(
                    validator_id=vid,
                    keys_dir=crypto_rig.val_keys_128f[vid],
                    data_dir=tmp_path / f"replay_val_{val_idx}_data",
                    pub_dir=tmp_path / f"replay_val_{val_idx}_pub",
                    genesis_path=genesis_path,
                    bind_address=f"127.0.0.{20 + val_idx}",
                    port=7300,
                    signing_profile=SigningProfile.TEST_128F,
                )
            )
            try:
                for seq in range(0, head_seq + 1):
                    prop_dict = ledger._sequencer._store.get_proposal_archive(seq)  # noqa: SLF001
                    fin_dict = ledger._sequencer._store.get_checkpoint(seq)  # noqa: SLF001
                    assert prop_dict is not None and fin_dict is not None
                    prop_req = ValidatorProposalRequest.model_validate(prop_dict)
                    fin_req = ValidatorFinalRequest(
                        finalized_checkpoint=FinalizedCheckpointView.model_validate(fin_dict)
                    )
                    v_reply = fresh_v.submit_validator_proposal(
                        prop_req, idempotency_key=f"replay-prop-{vid}-{seq}"
                    )
                    assert v_reply.accepted, (vid, seq, v_reply.reason_codes, v_reply.detail)
                    f_reply = fresh_v.submit_validator_final(
                        fin_req, idempotency_key=f"replay-fin-{vid}-{seq}"
                    )
                    assert f_reply.applied, (vid, seq, f_reply.detail)
                assert fresh_v._vote_store.head() == live_head  # noqa: SLF001
                assert replica_substates(fresh_v._journal, fresh_v._meta) == live_substates  # noqa: SLF001
            finally:
                fresh_v.close()


def test_finding_7_12_14_deterministic_rejection_stops_sequencer_per_ruling_18(
    crypto_rig: SessionCryptoRig,
) -> None:
    """Ruling 18 (R6): when two validators refuse a block, sequencer STOPS (never abandons) and retries exact bytes."""
    with crypto_rig.new_ledger(signing_profile=SigningProfile.TEST_128F) as ledger:
        client = ledger.client
        hooks = ledger.hooks_client
        assert hooks is not None
        mandate_digest = register_account_mandate(
            crypto_rig, ledger, operation_id="op-det-reject-mandate"
        )

        def _reject_reply(req: httpx.Request) -> dict[str, Any]:
            import json

            prop = json.loads(req.content.decode("utf-8"))
            return {
                "validator_id": "validator-x",
                "sequence": prop["body"]["sequence"],
                "body_digest": prop["body_digest"],
                "signing_profile": "test-128f",
                "accepted": False,
                "vote": None,
                "reason_codes": [ReasonCode.PAYLOAD_DIGEST_MISMATCH.value],
                "detail": "injected deterministic mismatch",
            }

        saved_transports: dict[str, httpx.BaseTransport] = {}
        for vid in ("validator-1", "validator-2"):
            vc = ledger._sequencer._validators[vid]  # noqa: SLF001
            saved_transports[vid] = vc._http._transport  # noqa: SLF001
            vc._http._transport = _FaultyValidatorTransport(  # noqa: SLF001
                saved_transports[vid], "wrong_slot", wrong_vote_fn=_reject_reply
            )

        terms, _ = _single_hold_terms(
            ledger.genesis,
            hold_id="hold-det-reject",
            amount=10_000_000,
            max_hold_epochs=24,
            default_action="release",
        )
        with pytest.raises(LedgerClientError) as err:
            client.submit_ledger_op(
                LedgerOpRequest(
                    operation_id="op-det-reject",
                    envelope=sign_wwap_envelope(
                        crypto_rig,
                        ledger.genesis,
                        account_id="sam",
                        payload_type="terms",
                        payload=terms,
                        operation_id="op-det-reject",
                        mandate_digest=mandate_digest,
                    ),
                    wait_ms=0,
                ),
                idempotency_key="idem-det-reject",
            )
        assert err.value.status_code == 503
        assert client.get_healthz().status == "degraded"
        assert client.get_ledger_operation("op-det-reject").status == "UNKNOWN"
        pending = ledger._sequencer._store.get_pending_proposal()  # noqa: SLF001
        assert pending is not None and pending.sequence == 2
        halted = ledger._sequencer.halted_state  # noqa: SLF001
        assert halted is not None and halted["sequence"] == 2

        # Restore validators: re-offering the exact same pending block finalises it at height 2, then chain continues!
        for vid, tr in saved_transports.items():
            ledger._sequencer._validators[vid]._http._transport = tr  # noqa: SLF001
        clk = hooks.advance_clock(
            ClockAdvanceRequest(hours=1, reason="after refusal recovery"),
            idempotency_key="clk-after-det-reject",
        )
        assert clk.checkpoint_seq == "3"
        assert client.get_ledger_operation("op-det-reject").status == "FINAL"
        assert client.get_healthz().status == "ok"


def test_finding_9_13_time_limit_defaults_claim_window_and_dispose(
    crypto_rig: SessionCryptoRig,
    golden: dict[str, Any],
) -> None:
    """Time limits execute pinned defaults automatically, payer releases after claim window, and HOLD_DISPOSE works."""
    # Part A & B: settle-default and release-default holds close automatically across a multi-hour advance.
    with crypto_rig.new_ledger(signing_profile=SigningProfile.TEST_128F) as ledger:
        client = ledger.client
        hooks = ledger.hooks_client
        assert hooks is not None
        mandate_digest_a = register_account_mandate(
            crypto_rig, ledger, operation_id="op-auto-mandate"
        )

        t_settle, _ = _single_hold_terms(
            ledger.genesis,
            hold_id="hold-auto-settle",
            amount=50_000_000,
            max_hold_epochs=2,
            default_action="settle",
        )
        t_release, _ = _single_hold_terms(
            ledger.genesis,
            hold_id="hold-auto-release",
            amount=30_000_000,
            max_hold_epochs=4,
            default_action="release",
            claim_window_epochs=1,
        )
        for op_id, t_body in (("op-auto-1", t_settle), ("op-auto-2", t_release)):
            assert (
                client.submit_ledger_op(
                    LedgerOpRequest(
                        operation_id=op_id,
                        envelope=sign_wwap_envelope(
                            crypto_rig,
                            ledger.genesis,
                            account_id="sam",
                            payload_type="terms",
                            payload=t_body,
                            operation_id=op_id,
                            mandate_digest=mandate_digest_a,
                        ),
                        wait_ms=0,
                    ),
                    idempotency_key=f"idem-{op_id}",
                ).status
                == "FINAL"
            )

        # Multi-hour advance crossing BOTH limits (2 and 4) in ONE block with NO co-signature!
        clk = hooks.advance_clock(
            ClockAdvanceRequest(hours=5, reason="cross both limits"),
            idempotency_key="clk-cross-limits",
        )
        assert clk.new_epoch == "5"
        assert client.get_ledger_hold("hold-auto-settle").state == "SETTLED"
        assert client.get_ledger_hold("hold-auto-release").state == "RELEASED"
        assert _acct_booked(client.get_ledger_account("alex"), "spendable:alex") == 50_000_000

    # Part C: Payer release after claim window + Part D: Act 3 freeze/settle-around/HOLD_DISPOSE.
    act3 = golden["act3"]
    with crypto_rig.new_ledger(signing_profile=SigningProfile.TEST_128F) as ledger:
        client = ledger.client
        hooks = ledger.hooks_client
        assert hooks is not None
        mandate_digest_c = register_account_mandate(
            crypto_rig, ledger, operation_id="op-cw-mandate"
        )

        # Ruling 23 (NLSEC-01): before limit_epoch only the payee may release, whatever claim_window_epochs.
        t_cw, _ = _single_hold_terms(
            ledger.genesis,
            hold_id="hold-claim-win",
            amount=10_000_000,
            max_hold_epochs=24,
            default_action="release",
            claim_window_epochs=2,
        )
        assert (
            client.submit_ledger_op(
                LedgerOpRequest(
                    operation_id="op-cw-open",
                    envelope=sign_wwap_envelope(
                        crypto_rig,
                        ledger.genesis,
                        account_id="sam",
                        payload_type="terms",
                        payload=t_cw,
                        operation_id="op-cw-open",
                        mandate_digest=mandate_digest_c,
                    ),
                    wait_ms=0,
                ),
                idempotency_key="idem-cw-open",
            ).status
            == "FINAL"
        )
        # Unauthorised HOLD_RELEASE: payer (Sam) tries to release BEFORE claim_window_epochs=2 elapses.
        snap_before_early = _snapshot_state(ledger)
        early_rel = validate(
            "vouch.instruction",
            {
                "schema": "wwaa-poc/vouch.instruction/1",
                "asset_id": FIXTURE_ASSET_ID,
                "exponent": FIXTURE_ASSET_EXPONENT,
                "hold_id": "hold-claim-win",
                "op": "HOLD_RELEASE",
                "amount": "10000000",
                "basis_digest": digest_text(digest("wwaa-poc/v1/ledger.payload.hold_release", b"too-early")),
            },
        )
        early_res = client.submit_ledger_op(
            LedgerOpRequest(
                operation_id="op-cw-early-rel",
                envelope=sign_wwap_envelope(
                    crypto_rig,
                    ledger.genesis,
                    account_id="sam",
                    payload_type="vouch.instruction",
                    payload=early_rel,
                    operation_id="op-cw-early-rel",
                ),
                wait_ms=0,
            ),
            idempotency_key="idem-cw-early-rel",
        )
        assert early_res.status == "REJECTED"
        assert ReasonCode.PRINCIPAL_MISMATCH in early_res.reason_codes
        assert _snapshot_state(ledger) == snap_before_early

        # Even after opened_epoch + claim_window_epochs=2, payer (Sam) is STILL refused (Ruling 23).
        hooks.advance_clock(ClockAdvanceRequest(hours=2, reason="claim window passed"), idempotency_key="clk-cw-2")
        rel_payload = validate(
            "vouch.instruction",
            {
                "schema": "wwaa-poc/vouch.instruction/1",
                "asset_id": FIXTURE_ASSET_ID,
                "exponent": FIXTURE_ASSET_EXPONENT,
                "hold_id": "hold-claim-win",
                "op": "HOLD_RELEASE",
                "amount": "10000000",
                "basis_digest": digest_text(digest("wwaa-poc/v1/ledger.payload.hold_release", b"cw-passed")),
            },
        )
        payer_rel_res = client.submit_ledger_op(
            LedgerOpRequest(
                operation_id="op-cw-payer-rel",
                envelope=sign_wwap_envelope(
                    crypto_rig,
                    ledger.genesis,
                    account_id="sam",
                    payload_type="vouch.instruction",
                    payload=rel_payload,
                    operation_id="op-cw-payer-rel",
                ),
                wait_ms=0,
            ),
            idempotency_key="idem-cw-payer-rel",
        )
        assert payer_rel_res.status == "REJECTED"
        assert ReasonCode.PRINCIPAL_MISMATCH in payer_rel_res.reason_codes
        assert client.get_ledger_hold("hold-claim-win").state == "OPEN"

        # Payee (Alex) releases the hold before limit_epoch.
        rel_res = client.submit_ledger_op(
            LedgerOpRequest(
                operation_id="op-cw-payee-rel",
                envelope=sign_wwap_envelope(
                    crypto_rig,
                    ledger.genesis,
                    account_id="alex",
                    payload_type="vouch.instruction",
                    payload=rel_payload,
                    operation_id="op-cw-payee-rel",
                ),
                wait_ms=0,
            ),
            idempotency_key="idem-cw-payee-rel",
        )
        assert rel_res.status == "FINAL"
        assert client.get_ledger_hold("hold-claim-win").state == "RELEASED"

        # Bilateral dispute.disposition -> HOLD_DISPOSE.
        t_disp, cid_disp = _single_hold_terms(
            ledger.genesis,
            hold_id="hold-act3",
            amount=act3["principal"],
            max_hold_epochs=act3["time_limit"],
            default_action="settle",
        )
        assert (
            client.submit_ledger_op(
                LedgerOpRequest(
                    operation_id="op-disp-open",
                    envelope=sign_wwap_envelope(
                        crypto_rig,
                        ledger.genesis,
                        account_id="sam",
                        payload_type="terms",
                        payload=t_disp,
                        operation_id="op-disp-open",
                        mandate_digest=mandate_digest_c,
                    ),
                    wait_ms=0,
                ),
                idempotency_key="idem-disp-open",
            ).status
            == "FINAL"
        )
        case_intent = validate(
            "dispute.case_intent",
            {
                "schema": "wwaa-poc/dispute.case_intent/1",
                "asset_id": FIXTURE_ASSET_ID,
                "exponent": FIXTURE_ASSET_EXPONENT,
                "case_id": "case-act3",
                "term_cid": cid_disp,
                "hold_id": "hold-act3",
                "held_amount": str(act3["frozen_slice"]),
                "alleged_rule": "poc:rule",
                "claimant_authority_id": "sam",
                "respondent_authority_id": "alex",
                "evidence_digest": digest_text(digest("wwaa-poc/v1/dispute.case_intent", b"ev")),
                "opened_at": "2",
            },
        )
        # Unauthorised HOLD_FREEZE_SLICE: signer claiming to be another claimant_authority_id is refused.
        snap_before_bad_freeze = _snapshot_state(ledger)
        bad_intent = dict(case_intent)
        bad_intent["claimant_authority_id"] = "alex"
        bad_intent["respondent_authority_id"] = "sam"
        bad_freeze_res = client.submit_ledger_op(
            LedgerOpRequest(
                operation_id="op-disp-freeze-bad",
                envelope=sign_wwap_envelope(
                    crypto_rig,
                    ledger.genesis,
                    account_id="sam",
                    payload_type="dispute.case_intent",
                    payload=bad_intent,
                    operation_id="op-disp-freeze-bad",
                ),
                wait_ms=0,
            ),
            idempotency_key="idem-disp-freeze-bad",
        )
        assert bad_freeze_res.status == "REJECTED"
        assert ReasonCode.PRINCIPAL_MISMATCH in bad_freeze_res.reason_codes
        assert _snapshot_state(ledger) == snap_before_bad_freeze

        assert (
            client.submit_ledger_op(
                LedgerOpRequest(
                    operation_id="op-disp-freeze",
                    envelope=sign_wwap_envelope(
                        crypto_rig,
                        ledger.genesis,
                        account_id="sam",
                        payload_type="dispute.case_intent",
                        payload=case_intent,
                        operation_id="op-disp-freeze",
                    ),
                    wait_ms=0,
                ),
                idempotency_key="idem-disp-freeze",
            ).status
            == "FINAL"
        )
        obs_env, obs_digest = build_cosigned_observation_envelope(
            crypto_rig,
            ledger.genesis,
            carrier_account_id="alex",
            signer_a="sam",
            signer_b="alex",
            subject_ref=cid_disp,
            slot="poc:completion",
            observed_at=2,
            operation_id="op-disp-obs",
        )
        client.submit_ledger_op(
            LedgerOpRequest(operation_id="op-disp-obs", envelope=obs_env, wait_ms=0),
            idempotency_key="idem-disp-obs",
        )
        settle_around = validate(
            "vouch.instruction",
            {
                "schema": "wwaa-poc/vouch.instruction/1",
                "asset_id": FIXTURE_ASSET_ID,
                "exponent": FIXTURE_ASSET_EXPONENT,
                "hold_id": "hold-act3",
                "op": "HOLD_SETTLE",
                "amount": str(act3["principal"] - act3["frozen_slice"]),
                "basis_digest": obs_digest,
            },
        )
        assert (
            client.submit_ledger_op(
                LedgerOpRequest(
                    operation_id="op-disp-settle",
                    envelope=sign_wwap_envelope(
                        crypto_rig,
                        ledger.genesis,
                        account_id="alex",
                        payload_type="vouch.instruction",
                        payload=settle_around,
                        operation_id="op-disp-settle",
                    ),
                    wait_ms=0,
                ),
                idempotency_key="idem-disp-settle",
            ).status
            == "FINAL"
        )
        disp_body = validate(
            "dispute.disposition",
            {
                "schema": "wwaa-poc/dispute.disposition/1",
                "asset_id": FIXTURE_ASSET_ID,
                "exponent": FIXTURE_ASSET_EXPONENT,
                "case_id": "case-act3",
                "term_cid": cid_disp,
                "hold_id": "hold-act3",
                "held_amount": str(act3["frozen_slice"]),
                "claimant_authority_id": "sam",
                "respondent_authority_id": "alex",
                "awards": [{"payee_account_id": "sam", "amount": str(act3["frozen_slice"])}],
                "case_cost": "0",
                "release_amount": "0",
                "basis_digest": digest_text(digest("wwaa-poc/v1/dispute.disposition", b"agree")),
            },
        )
        sig_blocks = []
        for party in ("sam", "alex"):
            acct = ledger.genesis.account(party)
            assert acct.keyset_commitment is not None
            mat = prepare_signed_context(
                suite_id=SUITE_SLH_DSA_128F,
                execution_domain_digest=ledger.genesis.ledger.execution_domain_digest,
                account_id=party,
                policy_epoch=1,
                authority_id=party,
                audience=ledger.genesis.ledger.issuer,
                operation_id="op-disp-final",
                nonce=secrets.token_bytes(16),
                not_before=0,
                expires_at=10_000,
                keyset_commitment=acct.keyset_commitment,
                payload_type="dispute.disposition",
                payload=disp_body,
                purpose=SignPurpose.WWAP_ENVELOPE.value,
            )
            key_id, signature = crypto_rig.sign_delegate_bytes(party, mat.canonical_bytes)
            sig_blocks.append(
                validate(
                    "signature.block",
                    {
                        "schema": "wwaa-poc/signature.block/1",
                        "alg": SUITE_SLH_DSA_128F,
                        "key_id": key_id,
                        "sig": format_hex(signature),
                        "ctx": mat.context,
                    },
                )
            )
        # Unauthorised HOLD_DISPOSE: single-signature dispute.disposition MUST be refused.
        snap_before_single = _snapshot_state(ledger)
        single_sig_env = validate(
            "wwap.envelope",
            {
                "schema": "wwaa-poc/wwap.envelope/1",
                "v": 1,
                "type": "dispute.disposition",
                "payload": disp_body,
                "att": [sig_blocks[0]],
            },
        )
        single_res = client.submit_ledger_op(
            LedgerOpRequest(operation_id="op-disp-final", envelope=single_sig_env, wait_ms=0),
            idempotency_key="idem-disp-single-bad",
        )
        assert single_res.status == "REJECTED"
        assert ReasonCode.COSIGN_MISSING in single_res.reason_codes
        assert _snapshot_state(ledger) == snap_before_single

        disp_env = validate(
            "wwap.envelope",
            {
                "schema": "wwaa-poc/wwap.envelope/1",
                "v": 1,
                "type": "dispute.disposition",
                "payload": disp_body,
                "att": sig_blocks,
            },
        )
        disp_res = client.submit_ledger_op(
            LedgerOpRequest(operation_id="op-disp-final", envelope=disp_env, wait_ms=0),
            idempotency_key="idem-disp-final",
        )
        assert disp_res.status == "FINAL"
        hold_after = client.get_ledger_hold("hold-act3")
        assert hold_after.state in {"RELEASED", "SETTLED"}
        assert hold_after.booked == "0"
        assert hold_after.frozen_slices == []


def test_finding_16_17_22_validator_crash_between_writes_recovers_and_healthz_honest(
    crypto_rig: SessionCryptoRig,
    tmp_path: Path,
) -> None:
    """Simulated failure between replica backup and vote-store commit recovers on restart and never masks degraded health."""
    persist_dir = tmp_path / "val_crash"
    with InProcessLedger(
        genesis=crypto_rig.genesis_128f,
        validator_keys_dirs=crypto_rig.val_keys_128f,
        signing_profile=SigningProfile.TEST_128F,
        base_dir=persist_dir,
    ) as ledger:
        assert ledger.hooks_client is not None
        # Inject a persistent crash on validator-2 right when committing vote-store final for Block 1
        # (simulating power loss after replica.sqlite3 backup and before vote_store.record_finalized).
        v2 = ledger._validators["validator-2"]  # noqa: SLF001

        def _fail_record(*_args: Any, **_kwargs: Any) -> Any:
            raise OSError("simulated power loss between replica.sqlite3 and vote_store")

        v2._vote_store.record_finalized = _fail_record  # type: ignore[method-assign]  # noqa: SLF001
        clk1 = ledger.hooks_client.advance_clock(
            ClockAdvanceRequest(hours=1, reason="block 1"),
            idempotency_key="clk-crash-1",
        )
        assert clk1.checkpoint_seq == "1"
        assert ledger.wait_for_final_delivery(timeout=15.0)

        # Immediately after the interrupted write, validator-2 MUST report degraded health (never falsely ok).
        h2 = ledger.validator_clients["validator-2"].get_healthz()
        assert h2.status == "degraded"

    # Restart the ENTIRE cluster on the same persist_dir: validator-2 must recover Block 1 at startup
    # from its durable pending_final record, report ok at head 1, and participate in Block 2!
    with InProcessLedger(
        genesis=crypto_rig.genesis_128f,
        validator_keys_dirs=crypto_rig.val_keys_128f,
        signing_profile=SigningProfile.TEST_128F,
        base_dir=persist_dir,
    ) as ledger2:
        h2_restarted = ledger2.validator_clients["validator-2"].get_healthz()
        assert h2_restarted.status == "ok"
        assert h2_restarted.head_sequence == "1"

        assert ledger2.hooks_client is not None
        clk2 = ledger2.hooks_client.advance_clock(
            ClockAdvanceRequest(hours=1, reason="block 2"),
            idempotency_key="clk-crash-2",
        )
        assert clk2.checkpoint_seq == "2"
        assert ledger2.wait_for_final_delivery(timeout=15.0)
        h2_after = ledger2.validator_clients["validator-2"].get_healthz()
        assert h2_after.status == "ok"
        assert h2_after.head_sequence == "2"


def test_finding_18_await_finality_false_is_durable_immediately(
    crypto_rig: SessionCryptoRig,
) -> None:
    """Nothing is acknowledged ACCEPTED unless durably recorded; await_finality=False finalises durably."""
    with crypto_rig.new_ledger(signing_profile=SigningProfile.TEST_128F) as ledger:
        client = ledger.client
        mandate_digest = register_account_mandate(
            crypto_rig, ledger, operation_id="op-f18-mandate"
        )
        terms, _ = _single_hold_terms(
            ledger.genesis,
            hold_id="hold-f18",
            amount=10_000_000,
            max_hold_epochs=24,
            default_action="release",
        )
        env = sign_wwap_envelope(
            crypto_rig,
            ledger.genesis,
            account_id="sam",
            payload_type="terms",
            payload=terms,
            operation_id="op-f18",
            mandate_digest=mandate_digest,
        )
        resp = client.submit_ledger_op(
            LedgerOpRequest(operation_id="op-f18", envelope=env, await_finality=False, wait_ms=0),
            idempotency_key="idem-f18",
        )
        assert resp.status == "FINAL"
        op_st = client.get_ledger_operation("op-f18")
        assert op_st.status == "FINAL"
        assert client.get_ledger_hold("hold-f18").state == "OPEN"


class _FaultyValidatorTransport(httpx.BaseTransport):
    """Wraps a real validator transport to inject malformed 200 or wrong-slot vote responses."""

    def __init__(self, inner: httpx.BaseTransport, mode: str, wrong_vote_fn: Any = None) -> None:
        self._inner = inner
        self.mode = mode
        self._wrong_vote_fn = wrong_vote_fn

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        if request.url.path == "/validator/v1/proposals":
            if self.mode == "malformed_200":
                return httpx.Response(200, json={}, request=request)
            if self.mode == "wrong_slot" and self._wrong_vote_fn is not None:
                return httpx.Response(200, json=self._wrong_vote_fn(request), request=request)
        return self._inner.handle_request(request)


def test_finding_21_bad_validator_reply_and_wrong_slot_vote_do_not_abort_quorum(
    crypto_rig: SessionCryptoRig,
) -> None:
    """A single validator returning malformed 200 or a wrong-slot vote never aborts 2-of-3 quorum."""
    with crypto_rig.new_ledger(signing_profile=SigningProfile.TEST_128F) as ledger:
        assert ledger.hooks_client is not None
        # Variant A: validator-3 returns HTTP 200 {}.
        v3_client = ledger._sequencer._validators["validator-3"]  # noqa: SLF001
        orig_transport = v3_client._http._transport  # noqa: SLF001
        v3_client._http._transport = _FaultyValidatorTransport(orig_transport, "malformed_200")  # noqa: SLF001

        clk1 = ledger.hooks_client.advance_clock(
            ClockAdvanceRequest(hours=1, reason="f21 malformed 200"),
            idempotency_key="clk-f21-malformed",
        )
        assert clk1.checkpoint_seq == "1"

        # Variant B: validator-3 returns a validly signed vote bound to the WRONG sequence slot!
        v3_svc = ledger._validators["validator-3"]  # noqa: SLF001

        def _make_wrong_slot_reply(req: httpx.Request) -> dict[str, Any]:
            import json

            prop = json.loads(req.content.decode("utf-8"))
            ctx = build_checkpoint_signed_context(
                prop["body"],
                validator_id="validator-3",
                execution_domain_digest=ledger.genesis.ledger.execution_domain_digest,
                signing_profile=SigningProfile.TEST_128F,
            )
            ctx["operation_id"] = "checkpoint:ledger:main:999"
            ctx = validate("signed.context", ctx)
            sig_bytes = v3_svc.keystore.sign_fn(SUITE_SLH_DSA_128F, dumps(ctx))
            bad_vote = validate(
                "validator.signature",
                {
                    "schema": "wwaa-poc/validator.signature/1",
                    "signing_profile": "test-128f",
                    "body_digest": prop["body_digest"],
                    "signature": {
                        "schema": "wwaa-poc/signature.block/1",
                        "alg": SUITE_SLH_DSA_128F,
                        "key_id": v3_svc.keystore.key_id,
                        "sig": format_hex(sig_bytes),
                        "ctx": ctx,
                    },
                },
            )
            return {
                "validator_id": "validator-3",
                "sequence": prop["body"]["sequence"],
                "body_digest": prop["body_digest"],
                "signing_profile": "test-128f",
                "accepted": True,
                "vote": bad_vote,
                "reason_codes": [],
                "detail": None,
            }

        v3_client._http._transport = _FaultyValidatorTransport(  # noqa: SLF001
            orig_transport, "wrong_slot", wrong_vote_fn=_make_wrong_slot_reply
        )
        clk2 = ledger.hooks_client.advance_clock(
            ClockAdvanceRequest(hours=1, reason="f21 wrong slot"),
            idempotency_key="clk-f21-wrong-slot",
        )
        assert clk2.checkpoint_seq == "2"


def test_finding_23_validator_refuses_mismatched_genesis(
    crypto_rig: SessionCryptoRig,
    tmp_path: Path,
) -> None:
    """Once genesis names a validator's key or a vote store binds a genesis, mismatch is refused at start."""
    # Generate a brand-new validator-1 key and build a second genesis with a different key for validator-1.
    alt_keys = tmp_path / "alt_val1_keys"
    alt_pub = tmp_path / "alt_pubs" / "validator-1"
    ValidatorKeystore(
        validator_id="validator-1",
        keys_dir=alt_keys,
        pub_dir=alt_pub,
        signing_profile=SigningProfile.TEST_128F,
    )
    seed = load_seed(SEED_PATH)
    peers = load_peers(PEERS_PATH)
    common_pubs = [h.pub_dir for h in crypto_rig.signers.values()] + [crypto_rig.cold.pub_dir]
    alt_bundle = read_public_directories(
        common_pubs + [alt_pub, crypto_rig.val_pubs_128f["validator-2"], crypto_rig.val_pubs_128f["validator-3"]],
        expected_signers=SIGNER_NAMES,
        expected_validators=DEFAULT_VALIDATOR_IDS,
        signing_profile=SigningProfile.TEST_128F,
    )
    alt_genesis = build_genesis(
        seed,
        alt_bundle,
        peers,
        demo_hooks=True,
        signing_profile=SigningProfile.TEST_128F,
    )
    alt_genesis_path = tmp_path / "alt_genesis.json"
    alt_genesis_path.write_bytes(alt_genesis.canonical_bytes)

    # Trying to start validator-1 with its ORIGINAL key against alt_genesis MUST be refused!
    vcfg = ValidatorConfig(
        validator_id="validator-1",
        keys_dir=crypto_rig.val_keys_128f["validator-1"],
        data_dir=tmp_path / "val1_data",
        pub_dir=tmp_path / "val1_pub_out",
        genesis_path=alt_genesis_path,
        bind_address="127.0.0.10",
        port=7300,
        signing_profile=SigningProfile.TEST_128F,
    )
    with pytest.raises(ValueError, match="genesis|key"):
        ValidatorService(vcfg)


def test_finding_24_keystore_refuses_loose_mode_and_silent_remint(
    tmp_path: Path,
) -> None:
    """Keystore refuses non-0600 key files and refuses to silently mint a key when pub record exists."""
    keys_dir = tmp_path / "keys"
    pub_dir = tmp_path / "pub"
    ValidatorKeystore(
        validator_id="validator-1",
        keys_dir=keys_dir,
        pub_dir=pub_dir,
        signing_profile=SigningProfile.TEST_128F,
    )
    kf_128f = keys_dir / "validator_128f.key.json"
    assert kf_128f.exists()

    # 1. Loose permissions (0644) MUST be refused, never silently chmodded.
    os.chmod(kf_128f, 0o644)
    with pytest.raises(PermissionError):
        ValidatorKeystore(
            validator_id="validator-1",
            keys_dir=keys_dir,
            pub_dir=pub_dir,
            signing_profile=SigningProfile.TEST_128F,
        )

    # 2. Deleting secret key while pub_dir/validator_public_key.json exists MUST NOT silently remint.
    kf_128f.unlink()
    with pytest.raises(FileNotFoundError):
        ValidatorKeystore(
            validator_id="validator-1",
            keys_dir=keys_dir,
            pub_dir=pub_dir,
            signing_profile=SigningProfile.TEST_128F,
        )


def test_finding_25_wildcard_bind_equivalent_spellings_refused() -> None:
    """Equivalent unspecified/wildcard spellings (0, 0.0.0, ::0, ::ffff:0.0.0.0) are all refused."""
    for bad in ("0", "0.0.0", "00.0.0.0", "::0", "0:0:0:0:0:0:0:0", "::ffff:0.0.0.0", "localhost"):
        with pytest.raises(ValueError, match="address|unspecified|wildcard"):
            reject_wildcard_bind(bad)
    with pytest.raises(ValueError):
        parse_address_port("tcp:0:7200", default_port=7200)


def test_finding_26_healthy_cluster_records_three_signatures(
    crypto_rig: SessionCryptoRig,
) -> None:
    """When all three validators are healthy, a finalised block carries 3-of-3 valid signatures."""
    with crypto_rig.new_ledger(signing_profile=SigningProfile.TEST_128F) as ledger:
        assert ledger.hooks_client is not None
        clk = ledger.hooks_client.advance_clock(
            ClockAdvanceRequest(hours=1, reason="3-of-3 check"),
            idempotency_key="clk-f26-three-sigs",
        )
        assert clk.checkpoint_seq == "1"
        cp = ledger.client.get_checkpoint("1").to_finalized_checkpoint()
        assert len(cp.signatures) == 3
        assert parse_index(cp.body["sequence"]) == 1

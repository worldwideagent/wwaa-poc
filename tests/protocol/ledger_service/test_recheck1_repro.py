"""Regression tests for LEDGER-RECHECK-1 (R1–R15) and Trust-Path Finding 8.

Every test uses real SLH-DSA cryptography and the real in-process ledger assembly
(sequencer + three validators). No cryptography is mocked.
"""

from __future__ import annotations

import concurrent.futures
import secrets
import sqlite3
from pathlib import Path
from typing import Any

import httpx
import pytest
from wwaa_core.actions import ActionKind
from wwaa_core.canonical import dumps, format_hex, parse_amount
from wwaa_core.crypto_pq import SUITE_SLH_DSA_128F, SUITE_SLH_DSA_128S
from wwaa_core.dst import FIXTURE_ASSET_EXPONENT, FIXTURE_ASSET_ID, digest, digest_text
from wwaa_core.errors import ReasonCode, Stage
from wwaa_core.types import record_digest, validate
from wwaa_core.types.signing import SignPurpose
from wwaa_core.wwap import attach_signature, pin, prepare_signed_context, unsigned_envelope
from wwaa_ledger.checkpoint import build_checkpoint
from wwaa_ledger.evidence import build_equivocation_evidence
from wwaa_ledger.quorum import SigningProfile
from wwaa_services.agent_node.hooks_contract import ClockAdvanceRequest
from wwaa_services.cold_device.client import build_approval_binding
from wwaa_services.ledger_node.contract import (
    LedgerClientError,
    LedgerOpRequest,
    PolicyUpdateRequest,
    ValidatorFinalRequest,
)
from wwaa_services.ledger_node.core import InProcessLedger
from wwaa_services.ledger_node.sequencer.translation import (
    ReplicaMetadata,
    build_wire_tx,
    clone_journal_in_memory,
    replica_substates,
    verify_and_plan_envelope,
)

from tests.protocol.ledger_service.conftest import (
    SessionCryptoRig,
    build_cosigned_observation_envelope,
    sign_cold_policy_update,
    sign_wwap_envelope,
)


def _acct_booked(accounts_resp: Any, ref: str) -> int:
    for row in accounts_resp.accounts:
        if row.account_ref == ref:
            return parse_amount(row.booked)
    raise AssertionError(f"missing account row {ref!r}")


def _snapshot_state(
    ledger: InProcessLedger,
    *,
    accounts: tuple[str, ...] = ("sam", "alex", "maya", "commons:collector", "commons:reserve"),
    holds: tuple[str, ...] = (),
) -> dict[str, Any]:
    """Capture complete finalised balances, holds, journal count, and checkpoint digest (R15)."""
    client = ledger.client
    acct_map: dict[str, list[tuple[str, str, str]]] = {}
    for aid in accounts:
        resp = client.get_ledger_account(aid)
        acct_map[aid] = sorted((r.account_ref, r.booked, r.ref_epoch) for r in resp.accounts)
    hold_map: dict[str, tuple[str, str, str, int] | None] = {}
    for hid in holds:
        try:
            h = client.get_ledger_hold(hid)
            hold_map[hid] = (h.state, h.booked, h.principal_amount, len(h.frozen_slices))
        except LedgerClientError:
            hold_map[hid] = None
    j_count = 0
    cursor_seq: str | None = None
    while True:
        page = client.get_ledger_journal(after_seq=cursor_seq, limit=200)
        j_count += len(page.entries)
        if not page.has_more or not page.entries:
            break
        cursor_seq = page.next_after_seq
    latest = client.get_latest_checkpoint()
    return {
        "accounts": acct_map,
        "holds": hold_map,
        "journal_count": j_count,
        "head_seq": latest.body["sequence"],
        "head_digest": latest.body_digest,
    }


def _make_terms(
    genesis: Any,
    *,
    holds: list[dict[str, Any]],
    observation_slots: list[str] | None = None,
    rights_dependencies: list[dict[str, Any]] | None = None,
    price: int | None = None,
    tag: str = "t",
) -> tuple[dict[str, Any], str]:
    bond_ref = next(iter(genesis.initial_bond_terms.keys()))
    total_price = sum(int(h["amount"]) for h in holds) if price is None else price
    pinned = pin(
        {
            "hash_suite": "shake256-512",
            "asset_id": FIXTURE_ASSET_ID,
            "exponent": FIXTURE_ASSET_EXPONENT,
            "price": str(total_price),
            "fees": [],
            "holds": holds,
            "completion_predicate_digest": digest_text(digest("wwaa-poc/v1/terms", f"p-{tag}".encode("ascii"))),
            "dispute_policy_digest": digest_text(digest("wwaa-poc/v1/terms", f"d-{tag}".encode("ascii"))),
            "rights_dependencies": rights_dependencies or [],
            "observation_slots": observation_slots if observation_slots is not None else ["poc:completion"],
            "bond_ref": bond_ref,
        },
        {
            "schema": "wwaa-poc/app_terms/1",
            "app_schema_cid": digest_text(digest("wwaa-poc/v1/app_schema", b"{}")),
            "body": {"k": tag},
        },
    )
    return pinned.terms, pinned.term_cid


def _register_mandate(
    rig: SessionCryptoRig,
    ledger: InProcessLedger,
    *,
    account_id: str,
    mandate_id: str,
    max_amount: int,
    budget_authority_id: str | None = None,
    delegate_key_id: str | None = None,
    include_delegate_key_id: bool = True,
    audience: str = "alex",
    op_id: str | None = None,
) -> tuple[dict[str, Any], str, Any]:
    client = ledger.client
    st = client.get_account_status(account_id)
    body_raw: dict[str, Any] = {
        "schema": "wwaa-poc/auth.mandate/1",
        "mandate_id": mandate_id,
        "principal_id": account_id,
        "delegate_id": account_id,
        "audience": audience,
        "policy_digest": st.policy_state["active_policy_root"],
        "allowed_actions": [ActionKind.PAY_HOLD.value, ActionKind.OBSERVE.value],
        "recipient_rules": [audience],
        "purpose_rules": ["poc:commerce"],
        "data_scope": ["poc:summary"],
        "procedure_digest": None,
        "runtime_profile_digest": None,
        "tool_bindings": [],
        "per_asset_limits": [{"asset_id": FIXTURE_ASSET_ID, "max_amount": str(max_amount)}],
        "fee_limits": [{"asset_id": FIXTURE_ASSET_ID, "max_amount": "50000000"}],
        "budget_window_and_refund_rule": {"window_epochs": "168", "refund_rule_digest": None},
        "budget_authority_id": budget_authority_id or f"budget-{mandate_id}",
        "challenge_policy": None,
        "expires_at": "1000",
        "status_reference": st.checkpoint_digest,
        "attenuation": {
            "parent_mandate_digest": None,
            "depth_remaining": "1",
            "issuer_key_id": st.keyset["cold_root_key_id"],
        },
    }
    if include_delegate_key_id:
        body_raw["delegate_key_id"] = delegate_key_id or st.keyset["delegate_key_ids"][0]
    mandate_body = validate("auth.mandate", body_raw)
    m_digest = digest_text(record_digest("auth.mandate", mandate_body))
    resolved_op_id = op_id or f"op-reg-{mandate_id}"
    m_mat = prepare_signed_context(
        suite_id=SUITE_SLH_DSA_128S,
        execution_domain_digest=ledger.genesis.ledger.execution_domain_digest,
        account_id=account_id,
        policy_epoch=st.policy_state["policy_epoch"],
        authority_id=account_id,
        audience=audience,
        operation_id=resolved_op_id,
        nonce=secrets.token_bytes(16),
        not_before=0,
        expires_at=1000,
        keyset_commitment=st.policy_state["keyset_commitment"],
        payload_type="auth.mandate",
        payload=mandate_body,
        purpose=SignPurpose.ROOT_MANDATE.value,
    )
    code = f"CODE-{secrets.token_hex(6).upper()}"
    cold_res = rig.cold.client.sign_root_mandate(
        account_id=account_id,
        m=m_mat.context,
        payload=mandate_body,
        approval_code=code,
        approval_binding=build_approval_binding(
            approval_code=code,
            account_id=account_id,
            node_id=f"node-{account_id}",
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
    resp = client.submit_ledger_op(
        LedgerOpRequest(operation_id=resolved_op_id, envelope=mandate_env, wait_ms=0),
        idempotency_key=f"idem-{resolved_op_id}",
    )
    return mandate_body, m_digest, resp


def _sign_obs_stmt(
    rig: SessionCryptoRig,
    genesis: Any,
    *,
    account_id: str,
    subject_ref: str,
    slot: str,
    tag: bytes,
    op_id: str,
) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    acct = genesis.account(account_id)
    assert acct.keyset_commitment is not None
    stmt = validate(
        "obs.statement",
        {
            "schema": "wwaa-poc/obs.statement/1",
            "subject_ref": subject_ref,
            "role": "poc:observer",
            "kind": slot,
            "observed_at": "0",
            "measurements_digest": digest_text(digest("wwaa-poc/v1/obs.statement", tag)),
            "previous_digest": None,
            "observation_slot": slot,
        },
    )
    mat = prepare_signed_context(
        suite_id=SUITE_SLH_DSA_128F,
        execution_domain_digest=genesis.ledger.execution_domain_digest,
        account_id=account_id,
        policy_epoch=1,
        authority_id=account_id,
        audience=genesis.ledger.issuer,
        operation_id=op_id,
        nonce=secrets.token_bytes(16),
        not_before=0,
        expires_at=10_000,
        keyset_commitment=acct.keyset_commitment,
        payload_type="obs.statement",
        payload=stmt,
        purpose=SignPurpose.WWAP_ENVELOPE.value,
    )
    key_id, sig = rig.sign_delegate_bytes(account_id, mat.canonical_bytes)
    sig_block = validate(
        "signature.block",
        {
            "schema": "wwaa-poc/signature.block/1",
            "alg": SUITE_SLH_DSA_128F,
            "key_id": key_id,
            "sig": format_hex(sig),
            "ctx": mat.context,
        },
    )
    env = attach_signature(unsigned_envelope("obs.statement", stmt), mat, key_id=key_id, signature=sig)
    return stmt, sig_block, env


def test_tp8_operation_id_mismatch_and_unauthenticated_poisoning_refused(
    crypto_rig: SessionCryptoRig,
) -> None:
    """Unsigned poison does not occupy op id; ctx/wrapper mismatch -> OPERATION_ID_MISMATCH; future epoch -> 503 INDETERMINATE."""
    with crypto_rig.new_ledger(signing_profile=SigningProfile.TEST_128F) as ledger:
        client = ledger.client
        before = _snapshot_state(ledger)

        # 1. Unsigned envelope under victim's predictable id "settle-victim" is rejected WITHOUT being stored.
        unsigned_bad = unsigned_envelope(
            "vouch.instruction",
            {
                "schema": "wwaa-poc/vouch.instruction/1",
                "asset_id": FIXTURE_ASSET_ID,
                "exponent": FIXTURE_ASSET_EXPONENT,
                "hold_id": "victim",
                "op": "HOLD_SETTLE",
                "amount": "1",
                "basis_digest": digest_text(digest("wwaa-poc/v1/obs.cosigned", b"x")),
            },
        )
        poison_res = client.submit_ledger_op(
            LedgerOpRequest(operation_id="settle-victim", envelope=unsigned_bad, wait_ms=0),
            idempotency_key="idem-poison-1",
        )
        assert poison_res.status == "REJECTED"
        assert _snapshot_state(ledger) == before
        # Crucial: operation_id must NOT be persisted in operations table!
        with pytest.raises(LedgerClientError) as not_found:
            client.get_ledger_operation("settle-victim")
        assert not_found.value.status_code == 404

        # 2. Signed envelope whose ctx.operation_id != wrapper operation_id -> OPERATION_ID_MISMATCH, NOT persisted.
        rpol = validate(
            "royalty_policy",
            {
                "schema": "wwaa-poc/royalty_policy/1",
                "bom_revision_digest": digest_text(digest("wwaa-poc/v1/spine.bom", b"tp8")),
                "license_digest": digest_text(digest("wwaa-poc/v1/rights.grant", b"tp8")),
                "fee_split": [{"payee_account_id": "maya", "basis_points": 10000}],
                "pool_account_id": "maya",
                "pool_split": [{"payee_account_id": "maya", "basis_points": 10000}],
                "cascade": "NONE",
            },
        )
        mismatched_env = sign_wwap_envelope(
            crypto_rig,
            ledger.genesis,
            account_id="alex",
            payload_type="royalty_policy",
            payload=rpol,
            operation_id="op-ctx-real",
        )
        mis_res = client.submit_ledger_op(
            LedgerOpRequest(operation_id="op-wrapper-different", envelope=mismatched_env, wait_ms=0),
            idempotency_key="idem-mismatch-1",
        )
        assert mis_res.status == "REJECTED"
        assert ReasonCode.OPERATION_ID_MISMATCH in mis_res.reason_codes
        assert _snapshot_state(ledger) == before
        with pytest.raises(LedgerClientError) as nf2:
            client.get_ledger_operation("op-wrapper-different")
        assert nf2.value.status_code == 404

        # 3. Envelope signed at policy_epoch > ledger's attested epoch -> 503 INDETERMINATE (STATUS_WATERMARK_STALE), NOT stored.
        future_env = sign_wwap_envelope(
            crypto_rig,
            ledger.genesis,
            account_id="alex",
            payload_type="royalty_policy",
            payload=rpol,
            operation_id="op-future-epoch",
            policy_epoch=2,
        )
        with pytest.raises(LedgerClientError) as stale_err:
            client.submit_ledger_op(
                LedgerOpRequest(operation_id="op-future-epoch", envelope=future_env, wait_ms=0),
                idempotency_key="idem-future-epoch",
            )
        assert stale_err.value.status_code == 503
        assert ReasonCode.STATUS_WATERMARK_STALE in stale_err.value.reason_codes
        with pytest.raises(LedgerClientError) as nf3:
            client.get_ledger_operation("op-future-epoch")
        assert nf3.value.status_code == 404


def test_r1_frozen_slice_never_stops_clock_and_slice_executes_default_at_claim_window(
    crypto_rig: SessionCryptoRig,
) -> None:
    """At limit, undisputed remainder executes default around slice; slice closes at limit + claim_window."""
    with crypto_rig.new_ledger(signing_profile=SigningProfile.TEST_128F) as ledger:
        client = ledger.client
        hooks = ledger.hooks_client
        assert hooks is not None

        _, m_dig, m_resp = _register_mandate(
            crypto_rig, ledger, account_id="sam", mandate_id="m-r1", max_amount=500_000_000
        )
        assert m_resp.checkpoint_seq is not None

        rule_rel = digest_text(digest("wwaa-poc/v1/terms", b"default:release"))
        rule_set = digest_text(digest("wwaa-poc/v1/terms", b"default:settle"))
        terms, term_cid = _make_terms(
            ledger.genesis,
            holds=[
                {
                    "hold_id": "r1-partial-rel",
                    "amount": "30000000",
                    "release_rule_digest": rule_rel,
                    "max_hold_epochs": "2",
                    "default_action": "release",
                    "claim_window_epochs": "3",
                },
                {
                    "hold_id": "r1-full-settle",
                    "amount": "10000000",
                    "release_rule_digest": rule_set,
                    "max_hold_epochs": "2",
                    "default_action": "settle",
                    "settle_slot": "poc:completion",
                },
            ],
            tag="r1",
        )
        assert (
            client.submit_ledger_op(
                LedgerOpRequest(
                    operation_id="op-r1-open",
                    envelope=sign_wwap_envelope(
                        crypto_rig,
                        ledger.genesis,
                        account_id="sam",
                        payload_type="terms",
                        payload=terms,
                        operation_id="op-r1-open",
                        mandate_digest=m_dig,
                    ),
                    wait_ms=0,
                ),
                idempotency_key="idem-r1-open",
            ).status
            == "FINAL"
        )
        # Freeze 10M of r1-partial-rel (undisputed 20M) and all 10M of r1-full-settle.
        for hid, amt, cid_lbl in (("r1-partial-rel", "10000000", "case-r1-a"), ("r1-full-settle", "10000000", "case-r1-b")):
            ci = validate(
                "dispute.case_intent",
                {
                    "schema": "wwaa-poc/dispute.case_intent/1",
                    "asset_id": FIXTURE_ASSET_ID,
                    "exponent": FIXTURE_ASSET_EXPONENT,
                    "case_id": cid_lbl,
                    "term_cid": term_cid,
                    "hold_id": hid,
                    "held_amount": amt,
                    "alleged_rule": "poc:rule",
                    "claimant_authority_id": "sam",
                    "respondent_authority_id": "alex",
                    "evidence_digest": digest_text(digest("wwaa-poc/v1/dispute.case_intent", cid_lbl.encode("ascii"))),
                    "opened_at": "0",
                },
            )
            assert (
                client.submit_ledger_op(
                    LedgerOpRequest(
                        operation_id=f"op-{cid_lbl}",
                        envelope=sign_wwap_envelope(
                            crypto_rig,
                            ledger.genesis,
                            account_id="sam",
                            payload_type="dispute.case_intent",
                            payload=ci,
                            operation_id=f"op-{cid_lbl}",
                        ),
                        wait_ms=0,
                    ),
                    idempotency_key=f"idem-{cid_lbl}",
                ).status
                == "FINAL"
            )

        # Advance to epoch 3 (> limit 2): r1-full-settle (claim_window=0) closed to Alex at epoch 2;
        # r1-partial-rel closed its undisputed 20M at epoch 2 and keeps its 10M slice frozen through epoch 5!
        clk3 = hooks.advance_clock(ClockAdvanceRequest(hours=3, reason="r1 +3h"), idempotency_key="clk-r1-3")
        assert clk3.new_epoch == "3"
        assert _acct_booked(client.get_ledger_account("alex"), "spendable:alex") == 10_000_000
        assert client.get_ledger_hold("r1-full-settle").booked == "0"
        h_part = client.get_ledger_hold("r1-partial-rel")
        assert h_part.state == "FROZEN"
        assert h_part.principal_amount == "10000000"

        # Advance to epoch 6 (past slice limit 2 + 3 = 5): slice closes to Sam via release default; clock never stops!
        clk6 = hooks.advance_clock(ClockAdvanceRequest(hours=3, reason="r1 +6h"), idempotency_key="clk-r1-6")
        assert clk6.new_epoch == "6"
        assert client.get_ledger_hold("r1-partial-rel").booked == "0"
        assert _acct_booked(client.get_ledger_account("alex"), "spendable:alex") == 10_000_000


def test_r2_caller_cannot_preempt_ledger_derived_tx_id(
    crypto_rig: SessionCryptoRig,
) -> None:
    """Caller using 'time-limit-2' cannot block the clock; caller using ledger namespace 'sys:' is refused."""
    with crypto_rig.new_ledger(signing_profile=SigningProfile.TEST_128F) as ledger:
        client = ledger.client
        hooks = ledger.hooks_client
        assert hooks is not None

        _, m_dig, _ = _register_mandate(
            crypto_rig, ledger, account_id="sam", mandate_id="m-r2", max_amount=500_000_000
        )
        rule_set = digest_text(digest("wwaa-poc/v1/terms", b"default:settle"))
        terms, _ = _make_terms(
            ledger.genesis,
            holds=[
                {
                    "hold_id": "h1",
                    "amount": "10000000",
                    "release_rule_digest": rule_set,
                    "max_hold_epochs": "2",
                    "default_action": "settle",
                    "settle_slot": "poc:completion",
                }
            ],
            tag="r2",
        )
        # 1. Caller attempts reserved namespace "sys:attack" -> refused at border, state unchanged.
        before = _snapshot_state(ledger)
        sys_res = client.submit_ledger_op(
            LedgerOpRequest(
                operation_id="sys:attack",
                envelope=sign_wwap_envelope(
                    crypto_rig,
                    ledger.genesis,
                    account_id="sam",
                    payload_type="terms",
                    payload=terms,
                    operation_id="sys:attack",
                    mandate_digest=m_dig,
                ),
                wait_ms=0,
            ),
            idempotency_key="idem-sys-attack",
        )
        assert sys_res.status == "REJECTED"
        assert ReasonCode.GRANT_RESTRICTED in sys_res.reason_codes
        assert _snapshot_state(ledger) == before

        # 2. Caller submits operation_id="time-limit-2" with hold_id="h1" -> clock still advances past epoch 2!
        assert (
            client.submit_ledger_op(
                LedgerOpRequest(
                    operation_id="time-limit-2",
                    envelope=sign_wwap_envelope(
                        crypto_rig,
                        ledger.genesis,
                        account_id="sam",
                        payload_type="terms",
                        payload=terms,
                        operation_id="time-limit-2",
                        mandate_digest=m_dig,
                    ),
                    wait_ms=0,
                ),
                idempotency_key="idem-tl2",
            ).status
            == "FINAL"
        )
        clk = hooks.advance_clock(ClockAdvanceRequest(hours=3, reason="past time-limit-2"), idempotency_key="clk-r2-3")
        assert clk.new_epoch == "3"
        assert client.get_ledger_hold("h1").state == "SETTLED"
        assert _acct_booked(client.get_ledger_account("alex"), "spendable:alex") == 10_000_000


def test_r3_canonical_selection_across_different_insertion_orders(
    crypto_rig: SessionCryptoRig,
) -> None:
    """Two receipts registered in descending digest order settle identically across all 3 validators."""
    with crypto_rig.new_ledger(signing_profile=SigningProfile.TEST_128F) as ledger:
        client = ledger.client
        hooks = ledger.hooks_client
        assert hooks is not None

        _, m_dig, _ = _register_mandate(
            crypto_rig, ledger, account_id="sam", mandate_id="m-r3", max_amount=500_000_000
        )
        bom = digest_text(digest("wwaa-poc/v1/spine.bom", b"r3-bom"))
        lic = digest_text(digest("wwaa-poc/v1/rights.grant", b"r3-lic"))
        rpol = validate(
            "royalty_policy",
            {
                "schema": "wwaa-poc/royalty_policy/1",
                "bom_revision_digest": bom,
                "license_digest": lic,
                "fee_split": [
                    {"payee_account_id": "maya", "basis_points": 9000},
                    {"payee_account_id": "commons:reserve", "basis_points": 1000},
                ],
                "pool_account_id": "maya",
                "pool_split": [{"payee_account_id": "maya", "basis_points": 10000}],
                "cascade": "NONE",
            },
        )
        rpol_dig = digest_text(record_digest("royalty_policy", rpol))
        assert (
            client.submit_ledger_op(
                LedgerOpRequest(
                    operation_id="op-r3-rpol",
                    envelope=sign_wwap_envelope(
                        crypto_rig,
                        ledger.genesis,
                        account_id="alex",
                        payload_type="royalty_policy",
                        payload=rpol,
                        operation_id="op-r3-rpol",
                    ),
                    wait_ms=0,
                ),
                idempotency_key="idem-r3-rpol",
            ).checkpoint_seq
            is not None
        )

        # Build two use receipts and register them strictly in DESCENDING record-digest order!
        receipts: list[tuple[str, dict[str, Any]]] = []
        for idx in (1, 2):
            ur = validate(
                "rights.use_receipt",
                {
                    "schema": "wwaa-poc/rights.use_receipt/1",
                    "utilization_event_digest": digest_text(
                        digest("wwaa-poc/v1/rights.use_receipt", f"r3-u-{idx}".encode("ascii"))
                    ),
                    "usage_policy_digest": digest_text(digest("wwaa-poc/v1/rights.grant", b"r3-up")),
                    "result_digest": digest_text(digest("wwaa-poc/v1/spine.revision", f"r3-res-{idx}".encode("ascii"))),
                    "bom_revision_digest": bom,
                    "royalty_policy_digest": rpol_dig,
                    "quantity": "1",
                },
            )
            receipts.append((digest_text(record_digest("rights.use_receipt", ur)), ur))
        receipts.sort(key=lambda pair: pair[0], reverse=True)
        assert receipts[0][0] > receipts[1][0]

        for idx, (_dig, ur) in enumerate(receipts):
            assert (
                client.submit_ledger_op(
                    LedgerOpRequest(
                        operation_id=f"op-r3-ur-{idx}",
                        envelope=sign_wwap_envelope(
                            crypto_rig,
                            ledger.genesis,
                            account_id="alex",
                            payload_type="rights.use_receipt",
                            payload=ur,
                            operation_id=f"op-r3-ur-{idx}",
                        ),
                        wait_ms=0,
                    ),
                    idempotency_key=f"idem-r3-ur-{idx}",
                ).checkpoint_seq
                is not None
            )

        rule_set = digest_text(digest("wwaa-poc/v1/terms", b"default:settle"))
        terms, term_cid = _make_terms(
            ledger.genesis,
            holds=[
                {
                    "hold_id": "hold-r3",
                    "amount": "20000000",
                    "release_rule_digest": rule_set,
                    "max_hold_epochs": "24",
                    "default_action": "settle",
                    "settle_slot": "poc:completion",
                }
            ],
            rights_dependencies=[
                {
                    "license_digest": lic,
                    "royalty_policy_digest": rpol_dig,
                    "bom_revision_digest": bom,
                    "fee": "1000000",
                    "payer_account_id": "sam",
                }
            ],
            tag="r3",
        )
        assert (
            client.submit_ledger_op(
                LedgerOpRequest(
                    operation_id="op-r3-open",
                    envelope=sign_wwap_envelope(
                        crypto_rig,
                        ledger.genesis,
                        account_id="sam",
                        payload_type="terms",
                        payload=terms,
                        operation_id="op-r3-open",
                        mandate_digest=m_dig,
                    ),
                    wait_ms=0,
                ),
                idempotency_key="idem-r3-open",
            ).status
            == "FINAL"
        )
        obs_env, obs_dig = build_cosigned_observation_envelope(
            crypto_rig,
            ledger.genesis,
            carrier_account_id="alex",
            signer_a="sam",
            signer_b="alex",
            subject_ref=term_cid,
            slot="poc:completion",
            observed_at=0,
            operation_id="op-r3-obs",
        )
        assert (
            client.submit_ledger_op(
                LedgerOpRequest(operation_id="op-r3-obs", envelope=obs_env, wait_ms=0),
                idempotency_key="idem-r3-obs",
            ).checkpoint_seq
            is not None
        )
        settle_inst = validate(
            "vouch.instruction",
            {
                "schema": "wwaa-poc/vouch.instruction/1",
                "asset_id": FIXTURE_ASSET_ID,
                "exponent": FIXTURE_ASSET_EXPONENT,
                "hold_id": "hold-r3",
                "op": "HOLD_SETTLE",
                "amount": "20000000",
                "basis_digest": obs_dig,
            },
        )
        # Before fix: sequencer picks receipts[1] (sorted), validators pick receipts[0] (insertion order) -> REJECTED!
        res = client.submit_ledger_op(
            LedgerOpRequest(
                operation_id="op-r3-settle",
                envelope=sign_wwap_envelope(
                    crypto_rig,
                    ledger.genesis,
                    account_id="alex",
                    payload_type="vouch.instruction",
                    payload=settle_inst,
                    operation_id="op-r3-settle",
                ),
                wait_ms=0,
            ),
            idempotency_key="idem-r3-settle",
        )
        assert res.status == "FINAL"
        assert _acct_booked(client.get_ledger_account("maya"), "spendable:maya") == 900_000
        assert _acct_booked(client.get_ledger_account("alex"), "spendable:alex") == 19_000_000

        # Two independent replicas fed the same two receipts in opposite insertion orders
        # produce byte-identical checkpoint bodies and state digests (Ruling 18 R3).
        m_a = ledger._sequencer._meta.clone()  # noqa: SLF001
        m_b = ledger._sequencer._meta.clone()  # noqa: SLF001
        m_a.use_receipts.clear()
        m_b.use_receipts.clear()
        m_a.use_receipts[receipts[0][0]] = receipts[0][1]
        m_a.use_receipts[receipts[1][0]] = receipts[1][1]
        m_b.use_receipts[receipts[1][0]] = receipts[1][1]
        m_b.use_receipts[receipts[0][0]] = receipts[0][1]
        assert m_a.state_digest() == m_b.state_digest()

        # Re-open a fresh rights-dependent hold on two cloned replicas with opposite receipt dict orders
        # and verify byte-identical block checkpoint bodies!
        j_a = clone_journal_in_memory(ledger._sequencer._journal)  # noqa: SLF001
        j_b = clone_journal_in_memory(ledger._sequencer._journal)  # noqa: SLF001
        try:
            m_a.used_utilization_events.clear()
            m_b.used_utilization_events.clear()
            t_cmp, cid_cmp = _make_terms(
                ledger.genesis,
                holds=[
                    {
                        "hold_id": "hold-r3-cmp",
                        "amount": "20000000",
                        "release_rule_digest": rule_set,
                        "max_hold_epochs": "24",
                        "default_action": "settle",
                        "settle_slot": "poc:completion",
                    }
                ],
                rights_dependencies=[
                    {
                        "license_digest": lic,
                        "royalty_policy_digest": rpol_dig,
                        "bom_revision_digest": bom,
                        "fee": "1000000",
                        "payer_account_id": "sam",
                    }
                ],
                tag="r3-cmp",
            )
            open_cmp = sign_wwap_envelope(
                crypto_rig,
                ledger.genesis,
                account_id="sam",
                payload_type="terms",
                payload=t_cmp,
                operation_id="op-r3-cmp-open",
                mandate_digest=m_dig,
            )
            obs_cmp, obs_cmp_dig = build_cosigned_observation_envelope(
                crypto_rig,
                ledger.genesis,
                carrier_account_id="alex",
                signer_a="sam",
                signer_b="alex",
                subject_ref=cid_cmp,
                slot="poc:completion",
                observed_at=0,
                operation_id="op-r3-cmp-obs",
            )
            settle_cmp_env = sign_wwap_envelope(
                crypto_rig,
                ledger.genesis,
                account_id="alex",
                payload_type="vouch.instruction",
                payload=validate(
                    "vouch.instruction",
                    {
                        "schema": "wwaa-poc/vouch.instruction/1",
                        "asset_id": FIXTURE_ASSET_ID,
                        "exponent": FIXTURE_ASSET_EXPONENT,
                        "hold_id": "hold-r3-cmp",
                        "op": "HOLD_SETTLE",
                        "amount": "20000000",
                        "basis_digest": obs_cmp_dig,
                    },
                ),
                operation_id="op-r3-cmp-settle",
            )
            prev_dig = client.get_latest_checkpoint().body_digest
            block_bytes: list[bytes] = []
            for rep_j, rep_m in ((j_a, m_a), (j_b, m_b)):
                prior = rep_m.history_leaves()
                wires: list[dict[str, Any]] = []
                for env_item, op_name in (
                    (open_cmp, "op-r3-cmp-open"),
                    (obs_cmp, "op-r3-cmp-obs"),
                    (settle_cmp_env, "op-r3-cmp-settle"),
                ):
                    plan_item = verify_and_plan_envelope(
                        env_item,
                        operation_id=op_name,
                        idempotency_key=f"idem-{op_name}",
                        genesis=ledger.genesis,
                        journal=rep_j,
                        meta=rep_m,
                    )
                    for ptx in plan_item.transactions:
                        applied = rep_j.apply(ptx.tx_header, ptx.payload, ptx.supplement)
                        w = build_wire_tx(ptx.tx_header, applied)
                        rep_m.append_history_leaf(w)
                        wires.append(w)
                cp_cmp = build_checkpoint(
                    height=99,
                    previous_checkpoint_digest=prev_dig,
                    block_transactions=wires,
                    substate_roots=replica_substates(rep_j, rep_m),
                    validator_set=ledger.genesis.validators.validator_set,
                    epoch=rep_j.clock(),
                    issued_at=rep_j.clock(),
                    prior_events=prior,
                    issuer=ledger.genesis.ledger.issuer,
                    log_namespace=ledger.genesis.ledger.log_namespace,
                    branch_id=ledger.genesis.ledger.branch_id,
                    genesis_sequence=0,
                )
                block_bytes.append(dumps(cp_cmp.body))
            assert block_bytes[0] == block_bytes[1]
        finally:
            j_a.close()
            j_b.close()


def test_r4_mandates_and_budgets_scoped_to_account(
    crypto_rig: SessionCryptoRig,
) -> None:
    """Alex registering a mandate with Sam's mandate_id/budget_authority_id cannot overwrite or remove Sam's cap."""
    with crypto_rig.new_ledger(signing_profile=SigningProfile.TEST_128F) as ledger:
        client = ledger.client
        _, sam_m_dig, sam_m_res = _register_mandate(
            crypto_rig,
            ledger,
            account_id="sam",
            mandate_id="shared-mandate-id",
            budget_authority_id="shared-budget-id",
            max_amount=600_000_000,
            audience="alex",
            op_id="op-r4-sam-m",
        )
        assert sam_m_res.checkpoint_seq is not None

        # Alex registers its own valid cold-signed mandate with the EXACT same mandate_id & budget_authority_id!
        _, _alex_m_dig, alex_m_res = _register_mandate(
            crypto_rig,
            ledger,
            account_id="alex",
            mandate_id="shared-mandate-id",
            budget_authority_id="shared-budget-id",
            max_amount=2_000_000_000,
            audience="sam",
            op_id="op-r4-alex-m",
        )
        assert alex_m_res.checkpoint_seq is not None

        before = _snapshot_state(ledger)
        rule_rel = digest_text(digest("wwaa-poc/v1/terms", b"default:release"))
        big_terms, _ = _make_terms(
            ledger.genesis,
            holds=[
                {
                    "hold_id": "hold-r4-over",
                    "amount": "700000000",
                    "release_rule_digest": rule_rel,
                    "max_hold_epochs": "24",
                    "default_action": "release",
                }
            ],
            tag="r4",
        )
        res = client.submit_ledger_op(
            LedgerOpRequest(
                operation_id="op-r4-over",
                envelope=sign_wwap_envelope(
                    crypto_rig,
                    ledger.genesis,
                    account_id="sam",
                    payload_type="terms",
                    payload=big_terms,
                    operation_id="op-r4-over",
                    mandate_digest=sam_m_dig,
                ),
                wait_ms=0,
            ),
            idempotency_key="idem-r4-over",
        )
        assert res.status == "REJECTED"
        assert ReasonCode.BUDGET_EXCEEDED in res.reason_codes
        assert _snapshot_state(ledger, holds=("hold-r4-over",)) == {
            **before,
            "holds": {"hold-r4-over": None},
        }


def test_r5_no_uncapped_hold_without_registered_mandate_and_dead_after_rebind(
    crypto_rig: SessionCryptoRig,
) -> None:
    """No hold may open without a registered mandate naming delegate_key_id; mandate dies after client.rebind."""
    with crypto_rig.new_ledger(signing_profile=SigningProfile.TEST_128F) as ledger:
        client = ledger.client
        before = _snapshot_state(ledger)

        rule_rel = digest_text(digest("wwaa-poc/v1/terms", b"default:release"))
        terms, _ = _make_terms(
            ledger.genesis,
            holds=[
                {
                    "hold_id": "hold-r5-uncapped",
                    "amount": "10000000",
                    "release_rule_digest": rule_rel,
                    "max_hold_epochs": "24",
                    "default_action": "release",
                }
            ],
            tag="r5-1",
        )
        # 1. No mandate registered & no ctx.mandate_digest -> MUST be refused (no uncapped hold ever!).
        no_m_res = client.submit_ledger_op(
            LedgerOpRequest(
                operation_id="op-r5-no-m",
                envelope=sign_wwap_envelope(
                    crypto_rig,
                    ledger.genesis,
                    account_id="sam",
                    payload_type="terms",
                    payload=terms,
                    operation_id="op-r5-no-m",
                ),
                wait_ms=0,
            ),
            idempotency_key="idem-r5-no-m",
        )
        assert no_m_res.status == "REJECTED"
        assert ReasonCode.ACTION_NOT_IN_MANDATE in no_m_res.reason_codes
        assert _snapshot_state(ledger, holds=("hold-r5-uncapped",)) == {
            **before,
            "holds": {"hold-r5-uncapped": None},
        }

        # 2. Mandate without delegate_key_id is refused (Ruling 16) with full state unchanged (S17).
        snap_before_no_dk = _snapshot_state(ledger)
        _, _, no_dk_res = _register_mandate(
            crypto_rig,
            ledger,
            account_id="sam",
            mandate_id="m-r5-no-dk",
            max_amount=100_000_000,
            include_delegate_key_id=False,
        )
        assert no_dk_res.status == "REJECTED"
        assert ReasonCode.KEY_NOT_IN_KEYSET in no_dk_res.reason_codes
        assert _snapshot_state(ledger) == snap_before_no_dk

        # 3. Register valid mandate for Sam's initial key, then rebind Sam to nomad's delegate key -> old mandate is dead!
        _, old_m_dig, ok_m_res = _register_mandate(
            crypto_rig, ledger, account_id="sam", mandate_id="m-r5-old", max_amount=100_000_000
        )
        assert ok_m_res.checkpoint_seq is not None

        st_sam = client.get_account_status("sam")
        nomad_kid = ledger.genesis.runtimes["nomad"].delegate_key.key_id
        fence = digest_text(digest("wwaa-poc/v1/client.rebind", b"r5-fence"))
        rebind_body = validate(
            "client.rebind",
            {
                "schema": "wwaa-poc/client.rebind/1",
                "account_id": "sam",
                "expected_policy_epoch": "1",
                "policy_epoch": "2",
                "new_delegate_key_id": nomad_kid,
                "writer_fence": fence,
                "predecessor_update_digest": None,
            },
        )
        rebind_sig = sign_cold_policy_update(
            crypto_rig,
            ledger.genesis,
            account_id="sam",
            record_type="client.rebind",
            body=rebind_body,
            policy_epoch_for_ctx=1,
            keyset_commitment=st_sam.policy_state["keyset_commitment"],
            approval_code="CODE-R5-REBIND",
        )
        assert (
            client.submit_policy_update(
                PolicyUpdateRequest(record_type="client.rebind", body=rebind_body, signature=rebind_sig, wait_ms=0),
                idempotency_key="idem-r5-rebind",
            ).status
            == "FINAL"
        )
        st_sam2 = client.get_account_status("sam")
        before_after_rebind = _snapshot_state(ledger)
        dead_res = client.submit_ledger_op(
            LedgerOpRequest(
                operation_id="op-r5-dead-m",
                envelope=sign_wwap_envelope(
                    crypto_rig,
                    ledger.genesis,
                    account_id="sam",
                    runtime_id="nomad",
                    payload_type="terms",
                    payload=terms,
                    operation_id="op-r5-dead-m",
                    policy_epoch=2,
                    keyset_commitment=st_sam2.policy_state["keyset_commitment"],
                    writer_fence=fence,
                    mandate_digest=old_m_dig,
                ),
                wait_ms=0,
            ),
            idempotency_key="idem-r5-dead-m",
        )
        assert dead_res.status == "REJECTED"
        assert ReasonCode.KEY_NOT_IN_KEYSET in dead_res.reason_codes
        assert _snapshot_state(ledger) == before_after_rebind


class _InjectRejectTransport(httpx.BaseTransport):
    def __init__(self, inner: httpx.BaseTransport) -> None:
        self._inner = inner

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        if request.url.path == "/validator/v1/proposals":
            import json

            prop = json.loads(request.content.decode("utf-8"))
            return httpx.Response(
                200,
                json={
                    "validator_id": "validator-x",
                    "sequence": prop["body"]["sequence"],
                    "body_digest": prop["body_digest"],
                    "signing_profile": "test-128f",
                    "accepted": False,
                    "vote": None,
                    "reason_codes": [ReasonCode.PAYLOAD_DIGEST_MISMATCH.value],
                    "detail": "injected deterministic refusal",
                },
                request=request,
            )
        return self._inner.handle_request(request)


def test_r6_refused_block_stops_sequencer_and_reoffers_same_bytes_on_restart(
    crypto_rig: SessionCryptoRig,
    tmp_path: Path,
) -> None:
    """Two validator refusals stop the sequencer (UNKNOWN, degraded health, pending retained); restart re-offers exact bytes."""
    persist_dir = tmp_path / "r6_persist"
    with InProcessLedger(
        genesis=crypto_rig.genesis_128f,
        validator_keys_dirs=crypto_rig.val_keys_128f,
        signing_profile=SigningProfile.TEST_128F,
        base_dir=persist_dir,
    ) as ledger1:
        client = ledger1.client
        for vid in ("validator-1", "validator-2"):
            vc = ledger1._sequencer._validators[vid]  # noqa: SLF001
            vc._http._transport = _InjectRejectTransport(vc._http._transport)  # noqa: SLF001

        rpol = validate(
            "royalty_policy",
            {
                "schema": "wwaa-poc/royalty_policy/1",
                "bom_revision_digest": digest_text(digest("wwaa-poc/v1/spine.bom", b"r6")),
                "license_digest": digest_text(digest("wwaa-poc/v1/rights.grant", b"r6")),
                "fee_split": [{"payee_account_id": "maya", "basis_points": 10000}],
                "pool_account_id": "maya",
                "pool_split": [{"payee_account_id": "maya", "basis_points": 10000}],
                "cascade": "NONE",
            },
        )
        with pytest.raises(LedgerClientError) as halt_err:
            client.submit_ledger_op(
                LedgerOpRequest(
                    operation_id="op-r6-halted",
                    envelope=sign_wwap_envelope(
                        crypto_rig,
                        ledger1.genesis,
                        account_id="alex",
                        payload_type="royalty_policy",
                        payload=rpol,
                        operation_id="op-r6-halted",
                    ),
                    wait_ms=0,
                ),
                idempotency_key="idem-r6-halted",
            )
        assert halt_err.value.status_code == 503
        # Op MUST be UNKNOWN (never REJECTED, never FINAL)!
        op_st = client.get_ledger_operation("op-r6-halted")
        assert op_st.status == "UNKNOWN"
        assert op_st.stage is Stage.UNKNOWN
        # Sequencer health MUST be degraded and record the halted height + refusal reason codes!
        assert client.get_healthz().status == "degraded"
        halted = ledger1._sequencer.halted_state  # noqa: SLF001
        assert halted is not None
        assert halted["sequence"] == 1
        assert ReasonCode.PAYLOAD_DIGEST_MISMATCH.value in halted["reason_codes"]
        pending = ledger1._sequencer._store.get_pending_proposal()  # noqa: SLF001
        assert pending is not None
        frozen_digest = pending.body_digest

    # Restart on the exact same directory with healthy validators: exact same Block 1 bytes re-offered and finalised by ALL 3!
    with InProcessLedger(
        genesis=crypto_rig.genesis_128f,
        validator_keys_dirs=crypto_rig.val_keys_128f,
        signing_profile=SigningProfile.TEST_128F,
        base_dir=persist_dir,
    ) as ledger2:
        cp1 = ledger2.client.get_latest_checkpoint()
        assert cp1.body["sequence"] == "1"
        assert cp1.body_digest == frozen_digest
        assert ledger2.client.get_healthz().status == "ok"
        for vid in ("validator-1", "validator-2", "validator-3"):
            vh = ledger2.validator_clients[vid].get_healthz()
            assert vh.status == "ok"
            assert vh.head_sequence == "1"


def test_r7_rights_fee_exceeding_hold_refused_at_open_and_bad_policy_refused(
    crypto_rig: SessionCryptoRig,
) -> None:
    """Terms whose rights fee exceeds a hold line are refused at HOLD_OPEN; non-spendable policy leaf refused."""
    with crypto_rig.new_ledger(signing_profile=SigningProfile.TEST_128F) as ledger:
        client = ledger.client
        _, m_dig, _ = _register_mandate(
            crypto_rig, ledger, account_id="sam", mandate_id="m-r7", max_amount=500_000_000
        )
        bom = digest_text(digest("wwaa-poc/v1/spine.bom", b"r7-bom"))
        lic = digest_text(digest("wwaa-poc/v1/rights.grant", b"r7-lic"))

        # 1. Policy with non-spendable leaf "hold:bad" refused at registration, state unchanged.
        before_pol = _snapshot_state(ledger)
        bad_pol = validate(
            "royalty_policy",
            {
                "schema": "wwaa-poc/royalty_policy/1",
                "bom_revision_digest": bom,
                "license_digest": lic,
                "fee_split": [
                    {"payee_account_id": "hold:bad", "basis_points": 5000},
                    {"payee_account_id": "maya", "basis_points": 5000},
                ],
                "pool_account_id": "maya",
                "pool_split": [{"payee_account_id": "maya", "basis_points": 10000}],
                "cascade": "NONE",
            },
        )
        bad_pol_res = client.submit_ledger_op(
            LedgerOpRequest(
                operation_id="op-r7-bad-pol",
                envelope=sign_wwap_envelope(
                    crypto_rig,
                    ledger.genesis,
                    account_id="alex",
                    payload_type="royalty_policy",
                    payload=bad_pol,
                    operation_id="op-r7-bad-pol",
                ),
                wait_ms=0,
            ),
            idempotency_key="idem-r7-bad-pol",
        )
        assert bad_pol_res.status == "REJECTED"
        assert _snapshot_state(ledger) == before_pol

        # 2. Terms with fee (20M) > hold line amount (10M) refused at HOLD_OPEN, state unchanged.
        before_open = _snapshot_state(ledger)
        rule_set = digest_text(digest("wwaa-poc/v1/terms", b"default:settle"))
        bad_terms, _ = _make_terms(
            ledger.genesis,
            holds=[
                {
                    "hold_id": "hold-r7-overfee",
                    "amount": "10000000",
                    "release_rule_digest": rule_set,
                    "max_hold_epochs": "2",
                    "default_action": "settle",
                    "settle_slot": "poc:completion",
                }
            ],
            rights_dependencies=[
                {
                    "license_digest": lic,
                    "royalty_policy_digest": digest_text(digest("wwaa-poc/v1/royalty_policy", b"r7")),
                    "bom_revision_digest": bom,
                    "fee": "20000000",
                    "payer_account_id": "sam",
                }
            ],
            tag="r7",
        )
        open_res = client.submit_ledger_op(
            LedgerOpRequest(
                operation_id="op-r7-open",
                envelope=sign_wwap_envelope(
                    crypto_rig,
                    ledger.genesis,
                    account_id="sam",
                    payload_type="terms",
                    payload=bad_terms,
                    operation_id="op-r7-open",
                    mandate_digest=m_dig,
                ),
                wait_ms=0,
            ),
            idempotency_key="idem-r7-open",
        )
        assert open_res.status == "REJECTED"
        assert ReasonCode.FEE_LIMIT_EXCEEDED in open_res.reason_codes
        assert _snapshot_state(ledger, holds=("hold-r7-overfee",)) == {
            **before_open,
            "holds": {"hold-r7-overfee": None},
        }

        # A fee of zero cannot be recorded as a split. The settle default would fail at the limit,
        # and the clock would stop for every account.
        no_fee, _ = _make_terms(
            ledger.genesis,
            holds=[{**bad_terms["holds"][0], "hold_id": "hold-r7-nofee"}],
            rights_dependencies=[{**bad_terms["rights_dependencies"][0], "fee": "0"}],
            tag="r7-nofee",
        )
        refused = client.submit_ledger_op(
            LedgerOpRequest(
                operation_id="op-r7-nofee",
                envelope=sign_wwap_envelope(
                    crypto_rig,
                    ledger.genesis,
                    account_id="sam",
                    payload_type="terms",
                    payload=no_fee,
                    operation_id="op-r7-nofee",
                    mandate_digest=m_dig,
                ),
                wait_ms=0,
            ),
            idempotency_key="idem-r7-nofee",
        )
        assert refused.status == "REJECTED"
        assert refused.reason_codes == [ReasonCode.GRANT_RESTRICTED]


def test_r8_early_disposition_touches_only_frozen_slice(
    crypto_rig: SessionCryptoRig,
) -> None:
    """Disposition before settle-around pays only the 50M slice and keeps undisputed 350M open for Alex."""
    with crypto_rig.new_ledger(signing_profile=SigningProfile.TEST_128F) as ledger:
        client = ledger.client
        _, m_dig, _ = _register_mandate(
            crypto_rig, ledger, account_id="sam", mandate_id="m-r8", max_amount=500_000_000
        )
        rule_set = digest_text(digest("wwaa-poc/v1/terms", b"default:settle"))
        terms, term_cid = _make_terms(
            ledger.genesis,
            holds=[
                {
                    "hold_id": "hold-r8-early",
                    "amount": "400000000",
                    "release_rule_digest": rule_set,
                    "max_hold_epochs": "168",
                    "default_action": "settle",
                    "settle_slot": "poc:completion",
                }
            ],
            tag="r8",
        )
        assert (
            client.submit_ledger_op(
                LedgerOpRequest(
                    operation_id="op-r8-open",
                    envelope=sign_wwap_envelope(
                        crypto_rig,
                        ledger.genesis,
                        account_id="sam",
                        payload_type="terms",
                        payload=terms,
                        operation_id="op-r8-open",
                        mandate_digest=m_dig,
                    ),
                    wait_ms=0,
                ),
                idempotency_key="idem-r8-open",
            ).status
            == "FINAL"
        )
        ci = validate(
            "dispute.case_intent",
            {
                "schema": "wwaa-poc/dispute.case_intent/1",
                "asset_id": FIXTURE_ASSET_ID,
                "exponent": FIXTURE_ASSET_EXPONENT,
                "case_id": "case-r8",
                "term_cid": term_cid,
                "hold_id": "hold-r8-early",
                "held_amount": "50000000",
                "alleged_rule": "poc:rule",
                "claimant_authority_id": "sam",
                "respondent_authority_id": "alex",
                "evidence_digest": digest_text(digest("wwaa-poc/v1/dispute.case_intent", b"r8")),
                "opened_at": "0",
            },
        )
        assert (
            client.submit_ledger_op(
                LedgerOpRequest(
                    operation_id="op-r8-freeze",
                    envelope=sign_wwap_envelope(
                        crypto_rig,
                        ledger.genesis,
                        account_id="sam",
                        payload_type="dispute.case_intent",
                        payload=ci,
                        operation_id="op-r8-freeze",
                    ),
                    wait_ms=0,
                ),
                idempotency_key="idem-r8-freeze",
            ).status
            == "FINAL"
        )
        sam_before = _acct_booked(client.get_ledger_account("sam"), "spendable:sam")
        disp_body = validate(
            "dispute.disposition",
            {
                "schema": "wwaa-poc/dispute.disposition/1",
                "asset_id": FIXTURE_ASSET_ID,
                "exponent": FIXTURE_ASSET_EXPONENT,
                "case_id": "case-r8",
                "term_cid": term_cid,
                "hold_id": "hold-r8-early",
                "held_amount": "50000000",
                "claimant_authority_id": "sam",
                "respondent_authority_id": "alex",
                "awards": [{"payee_account_id": "sam", "amount": "50000000"}],
                "case_cost": "0",
                "release_amount": "0",
                "basis_digest": digest_text(digest("wwaa-poc/v1/dispute.disposition", b"r8")),
            },
        )
        sigs = []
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
                operation_id="op-r8-dispose",
                nonce=secrets.token_bytes(16),
                not_before=0,
                expires_at=10_000,
                keyset_commitment=acct.keyset_commitment,
                payload_type="dispute.disposition",
                payload=disp_body,
                purpose=SignPurpose.WWAP_ENVELOPE.value,
            )
            kid, sig = crypto_rig.sign_delegate_bytes(party, mat.canonical_bytes)
            sigs.append(
                validate(
                    "signature.block",
                    {
                        "schema": "wwaa-poc/signature.block/1",
                        "alg": SUITE_SLH_DSA_128F,
                        "key_id": kid,
                        "sig": format_hex(sig),
                        "ctx": mat.context,
                    },
                )
            )
        disp_env = validate(
            "wwap.envelope",
            {
                "schema": "wwaa-poc/wwap.envelope/1",
                "v": 1,
                "type": "dispute.disposition",
                "payload": disp_body,
                "att": sigs,
            },
        )
        assert (
            client.submit_ledger_op(
                LedgerOpRequest(operation_id="op-r8-dispose", envelope=disp_env, wait_ms=0),
                idempotency_key="idem-r8-dispose",
            ).status
            == "FINAL"
        )
        # Sam received ONLY 50M, NOT 400M; undisputed 350M remains OPEN!
        assert _acct_booked(client.get_ledger_account("sam"), "spendable:sam") == sam_before + 50_000_000
        h_after = client.get_ledger_hold("hold-r8-early")
        assert h_after.state == "OPEN"
        assert h_after.principal_amount == "350000000"
        assert h_after.frozen_slices == []


def test_r9_cobatched_registration_and_clock_advance_agree_across_replicas(
    crypto_rig: SessionCryptoRig,
) -> None:
    """A registration (expires_at=0) co-batched BEFORE a +1h clock advance executes in arrival order on all replicas."""
    with crypto_rig.new_ledger(signing_profile=SigningProfile.TEST_128F, linger_ms=300) as ledger:
        client = ledger.client
        hooks = ledger.hooks_client
        assert hooks is not None

        rpol = validate(
            "royalty_policy",
            {
                "schema": "wwaa-poc/royalty_policy/1",
                "bom_revision_digest": digest_text(digest("wwaa-poc/v1/spine.bom", b"r9")),
                "license_digest": digest_text(digest("wwaa-poc/v1/rights.grant", b"r9")),
                "fee_split": [{"payee_account_id": "maya", "basis_points": 10000}],
                "pool_account_id": "maya",
                "pool_split": [{"payee_account_id": "maya", "basis_points": 10000}],
                "cascade": "NONE",
            },
        )
        # Signed strictly valid ONLY at epoch 0 (expires_at=0)!
        reg_env = sign_wwap_envelope(
            crypto_rig,
            ledger.genesis,
            account_id="alex",
            payload_type="royalty_policy",
            payload=rpol,
            operation_id="op-r9-reg-e0",
            not_before=0,
            expires_at=0,
        )
        # Hold the batcher so registration is deterministically queued FIRST, then clock advance SECOND.
        ledger.hold_batcher()
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            f_reg = pool.submit(
                client.submit_ledger_op,
                LedgerOpRequest(operation_id="op-r9-reg-e0", envelope=reg_env, wait_ms=0),
                idempotency_key="idem-r9-reg-e0",
            )
            try:
                ledger.wait_for_batch_queue(1)
                assert ledger.batch_queue_size() == 1
                f_clk = pool.submit(
                    hooks.advance_clock,
                    ClockAdvanceRequest(hours=1, reason="r9 cobatch +1h"),
                    idempotency_key="clk-r9-1",
                )
                ledger.wait_for_batch_queue(2)
                assert ledger.batch_queue_size() == 2
            finally:
                ledger.release_batcher()
            reg_res = f_reg.result()
            clk_res = f_clk.result()

        assert reg_res.status in {"ACCEPTED", "FINAL"}
        assert clk_res.new_epoch == "1"
        assert reg_res.checkpoint_seq == clk_res.checkpoint_seq == "1"


def test_r10_rights_settle_default_without_receipt_executes_as_release(
    crypto_rig: SessionCryptoRig,
) -> None:
    """At limit, a rights-dependent settle default with NO unused use receipt executes as release to payer."""
    with crypto_rig.new_ledger(signing_profile=SigningProfile.TEST_128F) as ledger:
        client = ledger.client
        hooks = ledger.hooks_client
        assert hooks is not None

        _, m_dig, _ = _register_mandate(
            crypto_rig, ledger, account_id="sam", mandate_id="m-r10", max_amount=500_000_000
        )
        bom = digest_text(digest("wwaa-poc/v1/spine.bom", b"r10-bom"))
        lic = digest_text(digest("wwaa-poc/v1/rights.grant", b"r10-lic"))
        rpol = validate(
            "royalty_policy",
            {
                "schema": "wwaa-poc/royalty_policy/1",
                "bom_revision_digest": bom,
                "license_digest": lic,
                "fee_split": [{"payee_account_id": "maya", "basis_points": 10000}],
                "pool_account_id": "maya",
                "pool_split": [{"payee_account_id": "maya", "basis_points": 10000}],
                "cascade": "NONE",
            },
        )
        rpol_dig = digest_text(record_digest("royalty_policy", rpol))
        client.submit_ledger_op(
            LedgerOpRequest(
                operation_id="op-r10-rpol",
                envelope=sign_wwap_envelope(
                    crypto_rig,
                    ledger.genesis,
                    account_id="alex",
                    payload_type="royalty_policy",
                    payload=rpol,
                    operation_id="op-r10-rpol",
                ),
                wait_ms=0,
            ),
            idempotency_key="idem-r10-rpol",
        )

        # Open rights-dependent settle-default hold WITHOUT registering any rights.use_receipt!
        rule_set = digest_text(digest("wwaa-poc/v1/terms", b"default:settle"))
        terms, _ = _make_terms(
            ledger.genesis,
            holds=[
                {
                    "hold_id": "hold-r10",
                    "amount": "20000000",
                    "release_rule_digest": rule_set,
                    "max_hold_epochs": "2",
                    "default_action": "settle",
                    "settle_slot": "poc:completion",
                }
            ],
            rights_dependencies=[
                {
                    "license_digest": lic,
                    "royalty_policy_digest": rpol_dig,
                    "bom_revision_digest": bom,
                    "fee": "1000000",
                    "payer_account_id": "sam",
                }
            ],
            tag="r10",
        )
        assert (
            client.submit_ledger_op(
                LedgerOpRequest(
                    operation_id="op-r10-open",
                    envelope=sign_wwap_envelope(
                        crypto_rig,
                        ledger.genesis,
                        account_id="sam",
                        payload_type="terms",
                        payload=terms,
                        operation_id="op-r10-open",
                        mandate_digest=m_dig,
                    ),
                    wait_ms=0,
                ),
                idempotency_key="idem-r10-open",
            ).status
            == "FINAL"
        )
        hooks.advance_clock(ClockAdvanceRequest(hours=3, reason="r10 past limit"), idempotency_key="clk-r10-3")
        assert client.get_ledger_hold("hold-r10").state == "RELEASED"
        assert _acct_booked(client.get_ledger_account("alex"), "spendable:alex") == 0


def test_r11_settle_slot_must_be_explicit_on_hold_line(
    crypto_rig: SessionCryptoRig,
) -> None:
    """An observation on slots[0] ('poc:arrival') cannot settle a line whose settle_slot is 'poc:completion' or absent."""
    with crypto_rig.new_ledger(signing_profile=SigningProfile.TEST_128F) as ledger:
        client = ledger.client
        _, m_dig, _ = _register_mandate(
            crypto_rig, ledger, account_id="sam", mandate_id="m-r11", max_amount=500_000_000
        )
        rule_set = digest_text(digest("wwaa-poc/v1/terms", b"default:settle"))
        terms, term_cid = _make_terms(
            ledger.genesis,
            observation_slots=["poc:arrival", "poc:completion"],
            holds=[
                {
                    "hold_id": "hold-r11-named",
                    "amount": "10000000",
                    "release_rule_digest": rule_set,
                    "max_hold_epochs": "24",
                    "default_action": "settle",
                    "settle_slot": "poc:completion",
                },
                {
                    "hold_id": "hold-r11-noslot",
                    "amount": "10000000",
                    "release_rule_digest": rule_set,
                    "max_hold_epochs": "24",
                    "default_action": "settle",
                },
            ],
            tag="r11",
        )
        assert (
            client.submit_ledger_op(
                LedgerOpRequest(
                    operation_id="op-r11-open",
                    envelope=sign_wwap_envelope(
                        crypto_rig,
                        ledger.genesis,
                        account_id="sam",
                        payload_type="terms",
                        payload=terms,
                        operation_id="op-r11-open",
                        mandate_digest=m_dig,
                    ),
                    wait_ms=0,
                ),
                idempotency_key="idem-r11-open",
            ).status
            == "FINAL"
        )
        arr_env, arr_dig = build_cosigned_observation_envelope(
            crypto_rig,
            ledger.genesis,
            carrier_account_id="alex",
            signer_a="sam",
            signer_b="alex",
            subject_ref=term_cid,
            slot="poc:arrival",
            observed_at=0,
            operation_id="op-r11-arr",
        )
        client.submit_ledger_op(
            LedgerOpRequest(operation_id="op-r11-arr", envelope=arr_env, wait_ms=0),
            idempotency_key="idem-r11-arr",
        )
        before = _snapshot_state(ledger, holds=("hold-r11-named", "hold-r11-noslot"))
        # Arrival observation MUST be refused on BOTH lines (one names poc:completion, one names no slot).
        for hid in ("hold-r11-named", "hold-r11-noslot"):
            inst = validate(
                "vouch.instruction",
                {
                    "schema": "wwaa-poc/vouch.instruction/1",
                    "asset_id": FIXTURE_ASSET_ID,
                    "exponent": FIXTURE_ASSET_EXPONENT,
                    "hold_id": hid,
                    "op": "HOLD_SETTLE",
                    "amount": "10000000",
                    "basis_digest": arr_dig,
                },
            )
            r = client.submit_ledger_op(
                LedgerOpRequest(
                    operation_id=f"op-r11-try-{hid}",
                    envelope=sign_wwap_envelope(
                        crypto_rig,
                        ledger.genesis,
                        account_id="alex",
                        payload_type="vouch.instruction",
                        payload=inst,
                        operation_id=f"op-r11-try-{hid}",
                    ),
                    wait_ms=0,
                ),
                idempotency_key=f"idem-r11-try-{hid}",
            )
            assert r.status == "REJECTED"
            assert ReasonCode.SLOT_MISMATCH in r.reason_codes
        assert _snapshot_state(ledger, holds=("hold-r11-named", "hold-r11-noslot")) == before


def test_r12_validator_storage_failure_on_stage_or_backup_marks_degraded(
    crypto_rig: SessionCryptoRig,
) -> None:
    """sqlite3.OperationalError during stage_pending_final returns applied=False (VERIFICATION_UNAVAILABLE) and degraded health."""
    with crypto_rig.new_ledger(signing_profile=SigningProfile.TEST_128F) as ledger:
        assert ledger.hooks_client is not None
        v2 = ledger._validators["validator-2"]  # noqa: SLF001

        def _disk_full(*_args: Any, **_kwargs: Any) -> Any:
            raise sqlite3.OperationalError("database or disk is full")

        v2._vote_store.stage_pending_final = _disk_full  # type: ignore[method-assign]  # noqa: SLF001
        clk1 = ledger.hooks_client.advance_clock(
            ClockAdvanceRequest(hours=1, reason="r12 disk full"),
            idempotency_key="clk-r12-1",
        )
        assert clk1.checkpoint_seq == "1"

        # Direct call must return applied=False with VERIFICATION_UNAVAILABLE (NOT raise HTTP 500).
        cp1 = ledger.client.get_checkpoint("1")
        fin_resp = ledger.validator_clients["validator-2"].submit_validator_final(
            ValidatorFinalRequest(finalized_checkpoint=cp1),
            idempotency_key="idem-r12-direct-final",
        )
        assert fin_resp.applied is False
        assert ReasonCode.VERIFICATION_UNAVAILABLE in fin_resp.reason_codes

        # Healthz MUST report degraded (never falsely ok!).
        assert ledger.validator_clients["validator-2"].get_healthz().status == "degraded"


def test_r14_state_digest_covers_policy_states_and_last_external_update(
    crypto_rig: SessionCryptoRig,
) -> None:
    """Mutating account_policy_states or last_external_update changes ReplicaMetadata.state_digest()."""
    meta_a = ReplicaMetadata.from_genesis(crypto_rig.genesis_128f)
    meta_b = meta_a.clone()
    meta_b.account_policy_states["sam"]["active_policy_root"] = digest_text(
        digest("wwaa-poc/v1/auth.policy_update", b"r14-changed-root")
    )
    assert meta_a.state_digest() != meta_b.state_digest()

    meta_c = meta_a.clone()
    meta_c.last_external_update["sam"] = digest_text(
        digest("wwaa-poc/v1/auth.policy_update", b"r14-changed-ext")
    )
    assert meta_a.state_digest() != meta_c.state_digest()


def test_r15_unauthorised_ops_leave_full_state_unchanged_and_exercise_dedupe_and_reuse(
    crypto_rig: SessionCryptoRig,
) -> None:
    """Proves NONCE_REPLAY on T2 reuse, wrong-slot SLOT_MISMATCH, and post-slash COORDINATE_ALREADY_SIGNED with zero state change."""
    with crypto_rig.new_ledger(signing_profile=SigningProfile.TEST_128F) as ledger:
        client = ledger.client
        hooks = ledger.hooks_client
        assert hooks is not None

        _, m_dig, _ = _register_mandate(
            crypto_rig, ledger, account_id="sam", mandate_id="m-r15", max_amount=500_000_000
        )
        rule_set = digest_text(digest("wwaa-poc/v1/terms", b"default:settle"))
        t1, cid1 = _make_terms(
            ledger.genesis,
            holds=[
                {
                    "hold_id": "hold-r15-t1",
                    "amount": "10000000",
                    "release_rule_digest": rule_set,
                    "max_hold_epochs": "24",
                    "default_action": "settle",
                    "settle_slot": "poc:completion",
                }
            ],
            tag="r15-t1",
        )
        t2, _cid2 = _make_terms(
            ledger.genesis,
            observation_slots=["poc:completion", "poc:wrong_slot"],
            holds=[
                {
                    "hold_id": "hold-r15-t2",
                    "amount": "10000000",
                    "release_rule_digest": rule_set,
                    "max_hold_epochs": "24",
                    "default_action": "settle",
                    "settle_slot": "poc:completion",
                }
            ],
            tag="r15-t2",
        )
        for op_id, t_body in (("op-r15-o1", t1), ("op-r15-o2", t2)):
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
                            mandate_digest=m_dig,
                        ),
                        wait_ms=0,
                    ),
                    idempotency_key=f"idem-{op_id}",
                ).status
                == "FINAL"
            )
        obs_env, obs_dig = build_cosigned_observation_envelope(
            crypto_rig,
            ledger.genesis,
            carrier_account_id="alex",
            signer_a="sam",
            signer_b="alex",
            subject_ref=cid1,
            slot="poc:completion",
            observed_at=0,
            operation_id="op-r15-obs1",
        )
        client.submit_ledger_op(
            LedgerOpRequest(operation_id="op-r15-obs1", envelope=obs_env, wait_ms=0),
            idempotency_key="idem-r15-obs1",
        )
        s1 = validate(
            "vouch.instruction",
            {
                "schema": "wwaa-poc/vouch.instruction/1",
                "asset_id": FIXTURE_ASSET_ID,
                "exponent": FIXTURE_ASSET_EXPONENT,
                "hold_id": "hold-r15-t1",
                "op": "HOLD_SETTLE",
                "amount": "10000000",
                "basis_digest": obs_dig,
            },
        )
        assert (
            client.submit_ledger_op(
                LedgerOpRequest(
                    operation_id="op-r15-s1",
                    envelope=sign_wwap_envelope(
                        crypto_rig,
                        ledger.genesis,
                        account_id="alex",
                        payload_type="vouch.instruction",
                        payload=s1,
                        operation_id="op-r15-s1",
                    ),
                    wait_ms=0,
                ),
                idempotency_key="idem-r15-s1",
            ).status
            == "FINAL"
        )

        # Reuse consumed observation on second settle-default hold hold-r15-t2 -> NONCE_REPLAY, state unchanged!
        snap_before_reuse = _snapshot_state(ledger, holds=("hold-r15-t1", "hold-r15-t2"))
        s2 = validate(
            "vouch.instruction",
            {
                "schema": "wwaa-poc/vouch.instruction/1",
                "asset_id": FIXTURE_ASSET_ID,
                "exponent": FIXTURE_ASSET_EXPONENT,
                "hold_id": "hold-r15-t2",
                "op": "HOLD_SETTLE",
                "amount": "10000000",
                "basis_digest": obs_dig,
            },
        )
        reuse_res = client.submit_ledger_op(
            LedgerOpRequest(
                operation_id="op-r15-reuse-t2",
                envelope=sign_wwap_envelope(
                    crypto_rig,
                    ledger.genesis,
                    account_id="alex",
                    payload_type="vouch.instruction",
                    payload=s2,
                    operation_id="op-r15-reuse-t2",
                ),
                wait_ms=0,
            ),
            idempotency_key="idem-r15-reuse-t2",
        )
        assert reuse_res.status == "REJECTED"
        assert ReasonCode.NONCE_REPLAY in reuse_res.reason_codes
        assert _snapshot_state(ledger, holds=("hold-r15-t1", "hold-r15-t2")) == snap_before_reuse

        # Wrong-slot observation on hold-r15-t2 -> SLOT_MISMATCH, state unchanged (S17).
        wrong_slot_env, wrong_slot_dig = build_cosigned_observation_envelope(
            crypto_rig,
            ledger.genesis,
            carrier_account_id="alex",
            signer_a="sam",
            signer_b="alex",
            subject_ref=_cid2,
            slot="poc:wrong_slot",
            observed_at=0,
            operation_id="op-r15-wrong-slot-obs",
        )
        client.submit_ledger_op(
            LedgerOpRequest(operation_id="op-r15-wrong-slot-obs", envelope=wrong_slot_env, wait_ms=0),
            idempotency_key="idem-r15-wrong-slot-obs",
        )
        snap_before_wrong_slot = _snapshot_state(ledger, holds=("hold-r15-t1", "hold-r15-t2"))
        s_wrong_slot = validate(
            "vouch.instruction",
            {
                "schema": "wwaa-poc/vouch.instruction/1",
                "asset_id": FIXTURE_ASSET_ID,
                "exponent": FIXTURE_ASSET_EXPONENT,
                "hold_id": "hold-r15-t2",
                "op": "HOLD_SETTLE",
                "amount": "10000000",
                "basis_digest": wrong_slot_dig,
            },
        )
        wrong_slot_res = client.submit_ledger_op(
            LedgerOpRequest(
                operation_id="op-r15-wrong-slot-settle",
                envelope=sign_wwap_envelope(
                    crypto_rig,
                    ledger.genesis,
                    account_id="alex",
                    payload_type="vouch.instruction",
                    payload=s_wrong_slot,
                    operation_id="op-r15-wrong-slot-settle",
                ),
                wait_ms=0,
            ),
            idempotency_key="idem-r15-wrong-slot-settle",
        )
        assert wrong_slot_res.status == "REJECTED"
        assert ReasonCode.SLOT_MISMATCH in wrong_slot_res.reason_codes
        assert _snapshot_state(ledger, holds=("hold-r15-t1", "hold-r15-t2")) == snap_before_wrong_slot

        # Post-slash equivocation dedupe test: prove swapped evidence AFTER slash fails COORDINATE_ALREADY_SIGNED!
        subj = digest_text(digest("wwaa-poc/v1/terms", b"r15-equiv"))
        st1, sg1, e1 = _sign_obs_stmt(
            crypto_rig, ledger.genesis, account_id="alex", subject_ref=subj, slot="poc:eq", tag=b"1", op_id="op-r15-eq1"
        )
        st2, sg2, e2 = _sign_obs_stmt(
            crypto_rig, ledger.genesis, account_id="alex", subject_ref=subj, slot="poc:eq", tag=b"2", op_id="op-r15-eq2"
        )
        alex_key = ledger.genesis.all_keys_for_account("alex")[sg1["key_id"]]
        # Amendment 4: attach inline first_statement / second_statement directly on equivocation.evidence!
        ev_raw = build_equivocation_evidence(st1, sg1, st2, sg2, alex_key, signing_profile=SigningProfile.TEST_128F)
        ev_inline = validate(
            "equivocation.evidence",
            {**ev_raw, "first_statement": st1, "second_statement": st2},
        )
        ev_res = client.submit_ledger_op(
            LedgerOpRequest(
                operation_id="op-r15-ev-inline",
                envelope=sign_wwap_envelope(
                    crypto_rig,
                    ledger.genesis,
                    account_id="sam",
                    payload_type="equivocation.evidence",
                    payload=ev_inline,
                    operation_id="op-r15-ev-inline",
                ),
                wait_ms=0,
            ),
            idempotency_key="idem-r15-ev-inline",
        )
        assert ev_res.status == "FINAL"
        bond_terms = next(iter(ledger.genesis.initial_bond_terms.values()))
        hooks.advance_clock(
            ClockAdvanceRequest(hours=int(bond_terms["response_window_epochs"]) + 1, reason="r15 slash"),
            idempotency_key="clk-r15-slash",
        )
        assert _acct_booked(client.get_ledger_account("alex"), "bond_frozen:alex") == 0

        # Now bond is UN-FROZEN after slash; resubmitting swapped pair MUST hit dedupe (COORDINATE_ALREADY_SIGNED)!
        snap_post_slash = _snapshot_state(ledger)
        ev_swap_raw = build_equivocation_evidence(st2, sg2, st1, sg1, alex_key, signing_profile=SigningProfile.TEST_128F)
        ev_swap = validate(
            "equivocation.evidence",
            {**ev_swap_raw, "first_statement": st2, "second_statement": st1},
        )
        swap_res = client.submit_ledger_op(
            LedgerOpRequest(
                operation_id="op-r15-ev-swap",
                envelope=sign_wwap_envelope(
                    crypto_rig,
                    ledger.genesis,
                    account_id="sam",
                    payload_type="equivocation.evidence",
                    payload=ev_swap,
                    operation_id="op-r15-ev-swap",
                ),
                wait_ms=0,
            ),
            idempotency_key="idem-r15-ev-swap",
        )
        assert swap_res.status == "REJECTED"
        assert ReasonCode.COORDINATE_ALREADY_SIGNED in swap_res.reason_codes
        assert _snapshot_state(ledger) == snap_post_slash

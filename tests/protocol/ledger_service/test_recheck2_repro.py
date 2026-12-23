"""Reproduction tests for Round 4 findings (LEDGER-RECHECK-2.md, Ruling 20).

Covers S1, S2, S5, S6, S7, S9, S10, S11, S14, S15, S16, S17, and proves that
test-only batcher hooks are unreachable from HTTP routes and the deployed CLI.
Every test uses real SLH-DSA cryptography and real in-process/validator replicas
with zero mocks.
"""

from __future__ import annotations

import copy
import json
import secrets
import sqlite3
from pathlib import Path
from typing import Any

import pytest
from wwaa_core.actions import ActionKind
from wwaa_core.broker.gate import (
    GateSnapshot,
    PinnedTermsEntry,
    ProposedEffect,
    SignedMandate,
    evaluate,
)
from wwaa_core.canonical import format_hex, format_index, parse_index
from wwaa_core.crypto_pq import SUITE_SLH_DSA_128F, SUITE_SLH_DSA_128S
from wwaa_core.dst import FIXTURE_ASSET_EXPONENT, FIXTURE_ASSET_ID, digest, digest_text
from wwaa_core.errors import Decision, ReasonCode, Stage
from wwaa_core.types import record_digest, validate
from wwaa_core.types.signing import SignPurpose
from wwaa_core.wwap import attach_signature, prepare_signed_context, unsigned_envelope
from wwaa_ledger.checkpoint import build_checkpoint
from wwaa_ledger.quorum import SigningProfile
from wwaa_services.agent_node.border_contract import ServiceClientError
from wwaa_services.agent_node.hooks_contract import ClockAdvanceRequest
from wwaa_services.cold_device.client import build_approval_binding
from wwaa_services.ledger_node.__main__ import _build_parser
from wwaa_services.ledger_node.config import SequencerConfig, ValidatorConfig
from wwaa_services.ledger_node.contract import (
    LedgerClientError,
    LedgerOpRequest,
    SequencerHealthResponse,
    SyncASGITransport,
    ValidatorClient,
    ValidatorFinalRequest,
    ValidatorProposalRequest,
    live_route_table,
)
from wwaa_services.ledger_node.sequencer.translation import (
    derive_system_tx_id,
)
from wwaa_services.ledger_node.validator.service import ValidatorService

from .conftest import (
    SessionCryptoRig,
    build_act1_terms,
    build_cosigned_observation_envelope,
    register_account_mandate,
    sign_wwap_envelope,
)
from .test_recheck1_repro import (
    _InjectRejectTransport,
    _make_terms,
    _snapshot_state,
)


def _sign_two_party_obs_statement(
    rig: SessionCryptoRig,
    genesis: Any,
    *,
    signer_a: str,
    signer_b: str,
    subject_ref: str,
    slot: str,
    op_id_a: str,
    op_id_b: str,
    observed_at: int = 0,
) -> tuple[dict[str, Any], str]:
    """Build a real two-signature ``obs.statement`` envelope with explicit per-signer ctx op ids."""
    stmt = validate(
        "obs.statement",
        {
            "schema": "wwaa-poc/obs.statement/1",
            "subject_ref": subject_ref,
            "role": "poc:observer",
            "kind": slot,
            "observed_at": format_index(observed_at),
            "measurements_digest": digest_text(digest("wwaa-poc/v1/obs.statement", b"s1-obs")),
            "previous_digest": None,
            "observation_slot": slot,
        },
    )
    att: list[dict[str, Any]] = []
    for party, op_id in ((signer_a, op_id_a), (signer_b, op_id_b)):
        acct = genesis.account(party)
        assert acct.keyset_commitment is not None
        mat = prepare_signed_context(
            suite_id=SUITE_SLH_DSA_128F,
            execution_domain_digest=genesis.ledger.execution_domain_digest,
            account_id=party,
            policy_epoch=1,
            authority_id=party,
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
        kid, sig = rig.sign_delegate_bytes(party, mat.canonical_bytes)
        att.append(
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
    env = validate(
        "wwap.envelope",
        {
            "schema": "wwaa-poc/wwap.envelope/1",
            "v": 1,
            "type": "obs.statement",
            "payload": stmt,
            "att": att,
        },
    )
    return env, digest_text(record_digest("obs.statement", stmt))


def _sign_bilateral_disposition(
    rig: SessionCryptoRig,
    genesis: Any,
    *,
    hold_id: str,
    term_cid: str,
    held_amount: int,
    release_amount: int,
    payee_award: int,
    op_id: str,
    case_id: str = "case-s6",
    fault_authority_id: str | None = None,
    max_fault_cost: int = 10**15,
) -> dict[str, Any]:
    """Build a real two-signature ``dispute.disposition`` signed by both sam and alex."""
    awards = []
    if payee_award > 0:
        awards.append({"payee_account_id": "alex", "amount": str(payee_award)})
    payload = validate(
        "dispute.disposition",
        {
            "schema": "wwaa-poc/dispute.disposition/1",
            "case_id": case_id,
            "term_cid": term_cid,
            "hold_id": hold_id,
            "asset_id": FIXTURE_ASSET_ID,
            "exponent": FIXTURE_ASSET_EXPONENT,
            "held_amount": str(held_amount),
            "claimant_authority_id": "alex",
            "respondent_authority_id": "sam",
            "awards": awards,
            "release_amount": str(release_amount),
            "case_cost": "0",
            "basis_digest": digest_text(digest("wwaa-poc/v1/dispute.disposition", case_id.encode())),
            **(
                {"fault_authority_id": fault_authority_id, "max_fault_cost": str(max_fault_cost)}
                if fault_authority_id is not None
                else {}
            ),
        },
    )
    att: list[dict[str, Any]] = []
    for party in ("sam", "alex"):
        acct = genesis.account(party)
        assert acct.keyset_commitment is not None
        mat = prepare_signed_context(
            suite_id=SUITE_SLH_DSA_128F,
            execution_domain_digest=genesis.ledger.execution_domain_digest,
            account_id=party,
            policy_epoch=1,
            authority_id=party,
            audience=genesis.ledger.issuer,
            operation_id=op_id,
            nonce=secrets.token_bytes(16),
            not_before=0,
            expires_at=10_000,
            keyset_commitment=acct.keyset_commitment,
            payload_type="dispute.disposition",
            payload=payload,
            purpose=SignPurpose.WWAP_ENVELOPE.value,
        )
        kid, sig = rig.sign_delegate_bytes(party, mat.canonical_bytes)
        att.append(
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
    return validate(
        "wwap.envelope",
        {
            "schema": "wwaa-poc/wwap.envelope/1",
            "v": 1,
            "type": "dispute.disposition",
            "payload": payload,
            "att": att,
        },
    )


def test_s1_two_sig_observation_with_sys_prefix_ctx_id_refused_without_halt(
    crypto_rig: SessionCryptoRig,
) -> None:
    """S1: A two-sig obs.statement carrying ctx.operation_id='sys:...' is refused to caller and NEVER halts."""
    with crypto_rig.new_ledger(signing_profile=SigningProfile.TEST_128F) as ledger:
        client = ledger.client
        hooks = ledger.hooks_client
        assert hooks is not None

        before = _snapshot_state(ledger)
        subj = digest_text(digest("wwaa-poc/v1/terms", b"s1-subject"))
        bad_obs_env, _ = _sign_two_party_obs_statement(
            crypto_rig,
            ledger.genesis,
            signer_a="sam",
            signer_b="alex",
            subject_ref=subj,
            slot="poc:completion",
            op_id_a="sys:halt-sequencer",
            op_id_b="op-s1-b",
        )
        res = client.submit_ledger_op(
            LedgerOpRequest(operation_id="op-s1-wrapper-clean", envelope=bad_obs_env, wait_ms=0),
            idempotency_key="idem-s1-wrapper-clean",
        )
        assert res.status == "REJECTED"
        assert ReasonCode.GRANT_RESTRICTED in res.reason_codes
        assert _snapshot_state(ledger) == before
        assert client.get_healthz().status == "ok"
        assert ledger._sequencer is not None  # noqa: SLF001
        assert ledger._sequencer.halted_state is None  # noqa: SLF001

        # Chain must continue normally with subsequent blocks.
        clk = hooks.advance_clock(ClockAdvanceRequest(hours=1, reason="s1 continue"), idempotency_key="clk-s1-1")
        assert clk.new_epoch == "1"


def test_s2_account_status_checkpoint_anchor_moves_after_non_policy_block_and_gate_allows(
    crypto_rig: SessionCryptoRig,
    golden: dict[str, Any],
) -> None:
    """S2: After a non-policy block, every account's policy_state.checkpoint_digest matches head and gate returns ALLOW."""
    with crypto_rig.new_ledger(signing_profile=SigningProfile.TEST_128F) as ledger:
        client = ledger.client
        hooks = ledger.hooks_client
        assert hooks is not None

        # Finalise a non-policy block (clock advance at height 1).
        clk = hooks.advance_clock(ClockAdvanceRequest(hours=1, reason="s2 non-policy block"), idempotency_key="clk-s2-1")
        assert clk.checkpoint_seq == "1"

        cp1 = client.get_latest_checkpoint()
        assert cp1.body["sequence"] == "1"

        for acct_id in ("sam", "alex", "maya"):
            st = client.get_account_status(acct_id)
            assert st.checkpoint_digest == cp1.body_digest
            assert st.policy_state["checkpoint_digest"] == cp1.body_digest

        # Prove the real broker gate accepts Sam's status snapshot at height 1 (no STATUS_WATERMARK_STALE).
        status = client.get_account_status("sam")
        acct_snapshot = status.to_account_state_snapshot()
        watermark = status.to_policy_watermark()
        terms, term_cid = build_act1_terms(ledger.genesis, golden)

        mandate_body = validate(
            "auth.mandate",
            {
                "schema": "wwaa-poc/auth.mandate/1",
                "mandate_id": "mandate-s2-gate",
                "principal_id": "sam",
                "delegate_id": "sam",
                "delegate_key_id": status.keyset["delegate_key_ids"][0],
                "audience": ledger.genesis.ledger.issuer,
                "policy_digest": status.policy_state["active_policy_root"],
                "allowed_actions": [ActionKind.PAY_HOLD.value],
                "recipient_rules": ["alex"],
                "purpose_rules": ["poc:commerce"],
                "data_scope": ["poc:summary"],
                "procedure_digest": None,
                "runtime_profile_digest": None,
                "tool_bindings": [],
                "per_asset_limits": [{"asset_id": FIXTURE_ASSET_ID, "max_amount": "600000000"}],
                "fee_limits": [{"asset_id": FIXTURE_ASSET_ID, "max_amount": "20000000"}],
                "budget_window_and_refund_rule": {"window_epochs": "168", "refund_rule_digest": None},
                "budget_authority_id": "budget-s2-1",
                "challenge_policy": None,
                "expires_at": "168",
                "status_reference": status.checkpoint_digest,
                "attenuation": {
                    "parent_mandate_digest": None,
                    "depth_remaining": "1",
                    "issuer_key_id": status.keyset["cold_root_key_id"],
                },
            },
        )
        m_mat = prepare_signed_context(
            suite_id=SUITE_SLH_DSA_128S,
            execution_domain_digest=status.execution_domain_digest,
            account_id="sam",
            policy_epoch=status.policy_state["policy_epoch"],
            authority_id="sam",
            audience=ledger.genesis.ledger.issuer,
            operation_id="op-s2-mandate",
            nonce=secrets.token_bytes(16),
            not_before=0,
            expires_at=168,
            keyset_commitment=status.policy_state["keyset_commitment"],
            payload_type="auth.mandate",
            payload=mandate_body,
            purpose=SignPurpose.ROOT_MANDATE.value,
        )
        cold_res = crypto_rig.cold.client.sign_root_mandate(
            account_id="sam",
            m=m_mat.context,
            payload=mandate_body,
            approval_code="CODE-S2-GATE-001",
            approval_binding=build_approval_binding(
                approval_code="CODE-S2-GATE-001",
                account_id="sam",
                node_id="node-sam",
                kind="MANDATE_ISSUE",
                payload_digest=str(m_mat.context["payload_digest"]),
            ),
        )
        assert cold_res.ok and cold_res.signature is not None and cold_res.key_id is not None
        mandate_sig = validate(
            "signature.block",
            {
                "schema": "wwaa-poc/signature.block/1",
                "alg": SUITE_SLH_DSA_128S,
                "key_id": cold_res.key_id,
                "sig": format_hex(cold_res.signature),
                "ctx": m_mat.context,
            },
        )
        draft = validate(
            "draft_intent",
            {
                "schema": "wwaa-poc/draft_intent/1",
                "proposal_id": "prop-s2-1",
                "action_kind": ActionKind.PAY_HOLD.value,
                "purpose": "poc:commerce",
                "data_scope": ["poc:summary"],
                "recipient_authority_id": "alex",
                "proposed_params": {"term_cid": term_cid, "in_reply_to": None, "app_terms": None},
                "expires_at": "100",
                "source_manifest_digest": digest_text(digest("wwaa-poc/v1/spine.bom", b"s2-src")),
            },
        )
        gate_snap = GateSnapshot(
            account_state=acct_snapshot,
            ledger_epoch=parse_index(status.observed_epoch),
            watermark=watermark,
            mandate_chain=(SignedMandate(body=mandate_body, signature=mandate_sig),),
            execution_domain_digest=status.execution_domain_digest,
            pinned_terms={
                term_cid: PinnedTermsEntry(
                    terms=terms,
                    carry_amount=golden["act1"]["primary"]["carry"] + golden["act1"]["secondary"]["carry"],
                    payee_account_id="alex",
                )
            },
            operation_id="op-s2-gate-eval",
            audience=ledger.genesis.ledger.issuer,
            ledger_issuer=ledger.genesis.ledger.issuer,
            proposed_effect=ProposedEffect(
                payload_type="terms",
                payload=terms,
                audience=ledger.genesis.ledger.issuer,
            ),
        )
        result = evaluate(draft, gate_snap)
        assert result.decision is Decision.ALLOW, f"gate rejected at height 1: {result.reason_codes}"

        # Validators must have identical registry substate digest to sequencer.
        assert ledger.wait_for_final_delivery(timeout=15.0)
        assert ledger._sequencer is not None  # noqa: SLF001
        seq_reg = ledger._sequencer._meta.state_digest()  # noqa: SLF001
        for vid, vsvc in ledger._validators.items():  # noqa: SLF001
            assert vsvc._meta is not None  # noqa: SLF001
            assert vsvc._meta.state_digest() == seq_reg, f"{vid} registry diverged after non-policy block"  # noqa: SLF001


def test_s5_operation_id_sys_plus_hold_id_cannot_collide_with_derived_tx_id_or_stop_clock(
    crypto_rig: SessionCryptoRig,
) -> None:
    """S5: Caller using operation_id='sys' and hold_id=derived_suffix cannot pre-occupy a time-limit tx_id."""
    with crypto_rig.new_ledger(signing_profile=SigningProfile.TEST_128F) as ledger:
        client = ledger.client
        hooks = ledger.hooks_client
        assert hooks is not None

        m_dig = register_account_mandate(crypto_rig, ledger, account_id="sam", operation_id="op-s5-m")
        rule_rel = digest_text(digest("wwaa-poc/v1/terms", b"default:release"))

        # 1. Open normal victim hold due to release at epoch 2.
        victim_terms, _ = _make_terms(
            ledger.genesis,
            holds=[
                {
                    "hold_id": "hold-s5-victim",
                    "amount": "10000000",
                    "release_rule_digest": rule_rel,
                    "max_hold_epochs": "2",
                    "default_action": "release",
                }
            ],
            tag="s5-victim",
        )
        res_v = client.submit_ledger_op(
            LedgerOpRequest(
                operation_id="op-s5-victim",
                envelope=sign_wwap_envelope(
                    crypto_rig,
                    ledger.genesis,
                    account_id="sam",
                    payload_type="terms",
                    payload=victim_terms,
                    operation_id="op-s5-victim",
                    mandate_digest=m_dig,
                ),
                wait_ms=0,
            ),
            idempotency_key="idem-s5-victim",
        )
        assert res_v.status == "FINAL"

        # 2. Attacker computes victim's derived time-limit tx_id and submits operation_id='sys' + hold_id=suffix!
        victim_derived_tx = derive_system_tx_id("time-limit-release", "hold-s5-victim", "2")
        assert victim_derived_tx.startswith("sys:")
        hostile_hold_id = victim_derived_tx.removeprefix("sys:")
        attack_terms, _ = _make_terms(
            ledger.genesis,
            holds=[
                {
                    "hold_id": hostile_hold_id,
                    "amount": "10000000",
                    "release_rule_digest": rule_rel,
                    "max_hold_epochs": "10",
                    "default_action": "release",
                }
            ],
            tag="s5-attack",
        )
        res_atk = client.submit_ledger_op(
            LedgerOpRequest(
                operation_id="sys",
                envelope=sign_wwap_envelope(
                    crypto_rig,
                    ledger.genesis,
                    account_id="sam",
                    payload_type="terms",
                    payload=attack_terms,
                    operation_id="sys",
                    mandate_digest=m_dig,
                ),
                wait_ms=0,
            ),
            idempotency_key="sys",
        )
        # Either accepted cleanly in ledger-derived op: namespace (never sys:) OR refused.
        if res_atk.status == "FINAL":
            assert res_atk.tx_id is not None
            assert not res_atk.tx_id.startswith("sys:")

        # 3. Clock MUST advance cleanly past epoch 2 and close hold-s5-victim!
        clk = hooks.advance_clock(ClockAdvanceRequest(hours=3, reason="s5 past victim limit"), idempotency_key="clk-s5-3")
        assert clk.new_epoch == "3"
        assert client.get_ledger_hold("hold-s5-victim").state == "RELEASED"


def test_s6_disposition_idempotency_key_cannot_take_slice_limit_default_key(
    crypto_rig: SessionCryptoRig,
) -> None:
    """S6: Caller Idempotency-Key cannot collide with a ledger-derived slice-limit disposition idem_key."""
    with crypto_rig.new_ledger(signing_profile=SigningProfile.TEST_128F) as ledger:
        client = ledger.client
        hooks = ledger.hooks_client
        assert hooks is not None

        m_dig = register_account_mandate(crypto_rig, ledger, account_id="sam", operation_id="op-s6-m")
        rule_rel = digest_text(digest("wwaa-poc/v1/terms", b"default:release"))

        # 1. Open hold-s6-victim (limit=2, claim_window=2 -> slice_limit=4) AND a decoy hold
        # whose hold_id IS the exact 32-hex suffix of hold-s6-victim's slice-limit dispose key (T12).
        target_slice_key = derive_system_tx_id("slice-limit-dispose-release", "hold-s6-victim", "4")
        hex32_suffix = target_slice_key.rsplit(":", 1)[1]
        terms_v, cid_v = _make_terms(
            ledger.genesis,
            holds=[
                {
                    "hold_id": "hold-s6-victim",
                    "amount": "10000000",
                    "release_rule_digest": rule_rel,
                    "max_hold_epochs": "2",
                    "default_action": "release",
                    "claim_window_epochs": "2",
                },
                {
                    "hold_id": hex32_suffix,
                    "amount": "10000000",
                    "release_rule_digest": rule_rel,
                    "max_hold_epochs": "10",
                    "default_action": "release",
                    "claim_window_epochs": "2",
                },
            ],
            tag="s6-victim",
        )
        assert (
            client.submit_ledger_op(
                LedgerOpRequest(
                    operation_id="op-s6-open",
                    envelope=sign_wwap_envelope(
                        crypto_rig,
                        ledger.genesis,
                        account_id="sam",
                        payload_type="terms",
                        payload=terms_v,
                        operation_id="op-s6-open",
                        mandate_digest=m_dig,
                    ),
                    wait_ms=0,
                ),
                idempotency_key="idem-s6-open",
            ).status
            == "FINAL"
        )
        for hid, cid in (("hold-s6-victim", "case-s6-v"), (hex32_suffix, "case-s6-d")):
            freeze = validate(
                "dispute.case_intent",
                {
                    "schema": "wwaa-poc/dispute.case_intent/1",
                    "case_id": cid,
                    "term_cid": cid_v,
                    "hold_id": hid,
                    "claimant_authority_id": "alex",
                    "respondent_authority_id": "sam",
                    "alleged_rule": "poc:rule",
                    "asset_id": FIXTURE_ASSET_ID,
                    "exponent": FIXTURE_ASSET_EXPONENT,
                    "held_amount": "10000000",
                    "evidence_digest": digest_text(
                        digest("wwaa-poc/v1/dispute.case_intent", cid.encode("ascii"))
                    ),
                    "opened_at": "0",
                },
            )
            assert (
                client.submit_ledger_op(
                    LedgerOpRequest(
                        operation_id=f"op-s6-frz-{cid}",
                        envelope=sign_wwap_envelope(
                            crypto_rig,
                            ledger.genesis,
                            account_id="alex",
                            payload_type="dispute.case_intent",
                            payload=freeze,
                            operation_id=f"op-s6-frz-{cid}",
                        ),
                        wait_ms=0,
                    ),
                    idempotency_key=f"idem-s6-frz-{cid}",
                ).status
                == "FINAL"
            )

        # 2. Real S6 collision shape (T12): bilaterally dispose the frozen hold whose hold_id is
        # hex32_suffix with Idempotency-Key='sys:slice-limit-dispose-release'. On pre-Round-4 code,
        # derive_line_id(idem, hold_id) built the EXACT target_slice_key under (LEDGER, HOLD_DISPOSE)
        # and permanently stopped the clock at epoch 4.
        disp_env = _sign_bilateral_disposition(
            crypto_rig,
            ledger.genesis,
            hold_id=hex32_suffix,
            term_cid=cid_v,
            held_amount=10_000_000,
            release_amount=10_000_000,
            payee_award=0,
            op_id="op-s6-disp-decoy",
            case_id="case-s6-d",
        )
        disp_res = client.submit_ledger_op(
            LedgerOpRequest(operation_id="op-s6-disp-decoy", envelope=disp_env, wait_ms=0),
            idempotency_key="sys:slice-limit-dispose-release",
        )
        assert disp_res.status == "FINAL"
        assert disp_res.tx_id is not None
        assert not disp_res.tx_id.startswith("sys:")

        # 3. Advance clock past slice_limit (epoch 4): hold-s6-victim MUST close cleanly!
        clk = hooks.advance_clock(ClockAdvanceRequest(hours=5, reason="s6 past slice limit"), idempotency_key="clk-s6-5")
        assert clk.new_epoch == "5"
        assert client.get_ledger_hold("hold-s6-victim").state == "RELEASED"


def test_s7_node_shaped_mandate_registration_and_cosigned_nonce_handling(
    crypto_rig: SessionCryptoRig,
) -> None:
    """S7 / CR-LEDGER-01: Register owner-console/node-shaped auth.mandate (delegate audience, digest idempotent)."""
    with crypto_rig.new_ledger(signing_profile=SigningProfile.TEST_128F) as ledger:
        client = ledger.client
        st_sam = client.get_account_status("sam")

        # Build auth.mandate with delegate/recipient audience ('alex', NOT ledger issuer!),
        # matching wwaa_core.mandates.builder.build_mandate_signed_context.
        mandate_body = validate(
            "auth.mandate",
            {
                "schema": "wwaa-poc/auth.mandate/1",
                "mandate_id": "mandate-s7-node-shaped",
                "principal_id": "sam",
                "delegate_id": "sam",
                "delegate_key_id": st_sam.keyset["delegate_key_ids"][0],
                "audience": "alex",
                "policy_digest": st_sam.policy_state["active_policy_root"],
                "allowed_actions": [ActionKind.PAY_HOLD.value],
                "recipient_rules": ["alex"],
                "purpose_rules": ["poc:commerce"],
                "data_scope": ["poc:summary"],
                "procedure_digest": None,
                "runtime_profile_digest": None,
                "tool_bindings": [],
                "per_asset_limits": [{"asset_id": FIXTURE_ASSET_ID, "max_amount": "500000000"}],
                "fee_limits": [{"asset_id": FIXTURE_ASSET_ID, "max_amount": "20000000"}],
                "budget_window_and_refund_rule": {"window_epochs": "168", "refund_rule_digest": None},
                "budget_authority_id": "budget-s7-1",
                "challenge_policy": None,
                "expires_at": "168",
                "status_reference": st_sam.checkpoint_digest,
                "attenuation": {
                    "parent_mandate_digest": None,
                    "depth_remaining": "1",
                    "issuer_key_id": st_sam.keyset["cold_root_key_id"],
                },
            },
        )
        m_digest = digest_text(record_digest("auth.mandate", mandate_body))
        m_mat = prepare_signed_context(
            suite_id=SUITE_SLH_DSA_128S,
            execution_domain_digest=st_sam.execution_domain_digest,
            account_id="sam",
            policy_epoch=st_sam.policy_state["policy_epoch"],
            authority_id="sam",
            audience="alex",  # delegate/recipient audience, NOT ledger issuer!
            operation_id="op-approval-s7-001",
            nonce=secrets.token_bytes(16),
            not_before=0,
            expires_at=168,
            keyset_commitment=st_sam.policy_state["keyset_commitment"],
            payload_type="auth.mandate",
            payload=mandate_body,
            purpose=SignPurpose.ROOT_MANDATE.value,
        )
        cold_res = crypto_rig.cold.client.sign_root_mandate(
            account_id="sam",
            m=m_mat.context,
            payload=mandate_body,
            approval_code="CODE-S7-NODE-001",
            approval_binding=build_approval_binding(
                approval_code="CODE-S7-NODE-001",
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

        # 1. Owner's node submits mandate under its own registration operation_id.
        r1 = client.submit_ledger_op(
            LedgerOpRequest(operation_id="reg-mandate-s7-1", envelope=mandate_env, wait_ms=0),
            idempotency_key="idem-s7-m1",
        )
        assert r1.status == "FINAL"
        assert r1.checkpoint_seq is not None

        # 2. Re-submitting the EXACT same mandate under a DIFFERENT operation_id and Idempotency-Key
        # is idempotent by record digest (never NONCE_REPLAY, state unchanged!).
        snap_after_first = _snapshot_state(ledger)
        r2 = client.submit_ledger_op(
            LedgerOpRequest(operation_id="reg-mandate-s7-2", envelope=mandate_env, wait_ms=0),
            idempotency_key="idem-s7-m2",
        )
        assert r2.status == "FINAL"
        assert r2.replayed is True
        assert _snapshot_state(ledger) == snap_after_first

        # 3. Sam can immediately open a hold referencing this registered mandate!
        rule_rel = digest_text(digest("wwaa-poc/v1/terms", b"default:release"))
        terms, term_cid = _make_terms(
            ledger.genesis,
            holds=[
                {
                    "hold_id": "hold-s7-ok",
                    "amount": "10000000",
                    "release_rule_digest": rule_rel,
                    "max_hold_epochs": "24",
                    "default_action": "release",
                }
            ],
            tag="s7-hold",
        )
        open_res = client.submit_ledger_op(
            LedgerOpRequest(
                operation_id="op-s7-open",
                envelope=sign_wwap_envelope(
                    crypto_rig,
                    ledger.genesis,
                    account_id="sam",
                    payload_type="terms",
                    payload=terms,
                    operation_id="op-s7-open",
                    mandate_digest=m_digest,
                ),
                wait_ms=0,
            ),
            idempotency_key="idem-s7-open",
        )
        assert open_res.status == "FINAL"

        # 4. Submitting a valid co-signed observation works without double-remember NONCE_REPLAY,
        # while submitting a DIFFERENT observation reusing one co-signer's nonce IS rejected with NONCE_REPLAY (T11).
        obs_env, _ = build_cosigned_observation_envelope(
            crypto_rig,
            ledger.genesis,
            carrier_account_id="alex",
            signer_a="sam",
            signer_b="alex",
            subject_ref=term_cid,
            slot="poc:completion",
            observed_at=0,
            operation_id="op-s7-obs",
        )
        obs_res = client.submit_ledger_op(
            LedgerOpRequest(operation_id="op-s7-obs", envelope=obs_env, wait_ms=0),
            idempotency_key="idem-s7-obs",
        )
        assert obs_res.status == "FINAL"

        # T11: build a DIFFERENT obs.statement reusing Sam's exact co-signature nonce from obs_env!
        reused_sam_nonce = bytes.fromhex(obs_env["payload"]["att"][0]["ctx"]["nonce"])
        diff_stmt = validate(
            "obs.statement",
            {
                "schema": "wwaa-poc/obs.statement/1",
                "subject_ref": term_cid,
                "role": "poc:observer",
                "kind": "poc:completion",
                "observed_at": "0",
                "measurements_digest": digest_text(digest("wwaa-poc/v1/obs.statement", b"s7-diff-body")),
                "previous_digest": None,
                "observation_slot": "poc:completion",
            },
        )
        reused_att: list[dict[str, Any]] = []
        for party, nonce_bytes in (("sam", reused_sam_nonce), ("alex", secrets.token_bytes(16))):
            acct = ledger.genesis.account(party)
            assert acct.keyset_commitment is not None
            mat = prepare_signed_context(
                suite_id=SUITE_SLH_DSA_128F,
                execution_domain_digest=ledger.genesis.ledger.execution_domain_digest,
                account_id=party,
                policy_epoch=1,
                authority_id=party,
                audience=ledger.genesis.ledger.issuer,
                operation_id=f"op-s7-reuse-{party}",
                nonce=nonce_bytes,
                not_before=0,
                expires_at=10_000,
                keyset_commitment=acct.keyset_commitment,
                payload_type="obs.statement",
                payload=diff_stmt,
                purpose=SignPurpose.WWAP_ENVELOPE.value,
            )
            kid, sig = crypto_rig.sign_delegate_bytes(party, mat.canonical_bytes)
            reused_att.append(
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
        reused_cosigned = validate(
            "obs.cosigned",
            {"schema": "wwaa-poc/obs.cosigned/1", "statement": diff_stmt, "att": reused_att},
        )
        reused_carrier = sign_wwap_envelope(
            crypto_rig,
            ledger.genesis,
            account_id="alex",
            payload_type="obs.cosigned",
            payload=reused_cosigned,
            operation_id="op-s7-obs-nonce-replay",
        )
        snap_before_replay = _snapshot_state(ledger, holds=("hold-s7-ok",))
        replay_res = client.submit_ledger_op(
            LedgerOpRequest(operation_id="op-s7-obs-nonce-replay", envelope=reused_carrier, wait_ms=0),
            idempotency_key="idem-s7-obs-nonce-replay",
        )
        assert replay_res.status == "REJECTED"
        assert ReasonCode.NONCE_REPLAY in replay_res.reason_codes
        assert _snapshot_state(ledger, holds=("hold-s7-ok",)) == snap_before_replay


def test_s9_late_genesis_bind_storage_error_returns_503_and_degraded_health(
    crypto_rig: SessionCryptoRig,
    tmp_path: Path,
) -> None:
    """S9: sqlite3.OperationalError during late bind_identity returns 503 VERIFICATION_UNAVAILABLE and degraded health."""
    genesis_path = tmp_path / "genesis" / "genesis.json"
    vcfg = ValidatorConfig(
        validator_id="validator-1",
        keys_dir=crypto_rig.val_keys_128f["validator-1"],
        data_dir=tmp_path / "data" / "validator-1",
        pub_dir=tmp_path / "pub" / "validator-1",
        genesis_path=genesis_path,
        bind_address="127.0.0.10",
        port=7300,
        signing_profile=SigningProfile.TEST_128F,
    )
    svc = ValidatorService(vcfg)
    try:
        app = svc.create_app()
        client = ValidatorClient("http://validator-1:7300", transport=SyncASGITransport(app))
        try:
            # Write genesis AFTER validator started so _bind_genesis_locked runs lazily.
            genesis_path.parent.mkdir(parents=True, exist_ok=True)
            genesis_path.write_bytes(crypto_rig.genesis_128f.canonical_bytes)

            orig_bind = svc._vote_store.bind_identity  # noqa: SLF001

            def _bind_fail(*_args: Any, **_kwargs: Any) -> Any:
                raise sqlite3.OperationalError("disk I/O error on bind_identity")

            svc._vote_store.bind_identity = _bind_fail  # type: ignore[method-assign]  # noqa: SLF001

            # Build a minimal proposal request to trigger _ensure_genesis_locked.
            with crypto_rig.new_ledger(signing_profile=SigningProfile.TEST_128F) as ref_ledger:
                assert ref_ledger._sequencer is not None  # noqa: SLF001
                prop0 = ref_ledger._sequencer._store.get_proposal_archive(0)  # noqa: SLF001
                assert prop0 is not None
                prop_req = ValidatorProposalRequest.model_validate(prop0)

            with pytest.raises(LedgerClientError) as err:
                client.submit_validator_proposal(prop_req, idempotency_key="idem-s9-prop0")
            assert err.value.status_code == 503
            assert ReasonCode.VERIFICATION_UNAVAILABLE in err.value.reason_codes
            assert client.get_healthz().status == "degraded"

            # Ruling 21 (T7): once the transient storage error clears, retry succeeds without restart!
            svc._vote_store.bind_identity = orig_bind  # type: ignore[method-assign]  # noqa: SLF001
            ok_resp = client.submit_validator_proposal(prop_req, idempotency_key="idem-s9-prop0-ok")
            assert ok_resp.accepted is True
            assert client.get_healthz().status == "ok"
        finally:
            client.close()
    finally:
        svc.close()


def test_s10_transient_healthz_read_error_does_not_latch_or_block_votes(
    crypto_rig: SessionCryptoRig,
) -> None:
    """S10: A single transient sqlite3 error during get_healthz degrades ONLY that response and never latches."""
    with crypto_rig.new_ledger(signing_profile=SigningProfile.TEST_128F) as ledger:
        assert ledger.hooks_client is not None
        v2 = ledger._validators["validator-2"]  # noqa: SLF001
        orig_head = v2._vote_store.head  # noqa: SLF001
        calls = {"n": 0}

        def _flaky_head() -> Any:
            calls["n"] += 1
            if calls["n"] == 1:
                raise sqlite3.OperationalError("database is locked")
            return orig_head()

        v2._vote_store.head = _flaky_head  # type: ignore[method-assign]  # noqa: SLF001
        try:
            # Ruling 21 (T4/S10): failed health read answers 503 (never fabricated head 0) without latching.
            with pytest.raises(LedgerClientError) as vh_err:
                ledger.validator_clients["validator-2"].get_healthz()
            assert vh_err.value.status_code == 503
            assert ReasonCode.VERIFICATION_UNAVAILABLE in vh_err.value.reason_codes

            # Second health check succeeds -> MUST return ok (not latched!).
            h2 = ledger.validator_clients["validator-2"].get_healthz()
            assert h2.status == "ok"
        finally:
            v2._vote_store.head = orig_head  # type: ignore[method-assign]  # noqa: SLF001

        # Next block must still collect all 3 validator signatures (validator-2 NOT permanently bricked).
        clk = ledger.hooks_client.advance_clock(
            ClockAdvanceRequest(hours=1, reason="s10 after transient healthz"),
            idempotency_key="clk-s10-1",
        )
        assert clk.checkpoint_seq == "1"
        cp1 = ledger.client.get_checkpoint("1")
        assert len(cp1.signatures) == 3

        # Sequencer get_healthz() transient read error answers 503 (never epoch 0) and recovers without latch.
        assert ledger._sequencer is not None  # noqa: SLF001
        orig_latest = ledger._sequencer._store.latest_checkpoint  # noqa: SLF001
        seq_calls = {"n": 0}

        def _flaky_latest() -> Any:
            seq_calls["n"] += 1
            if seq_calls["n"] == 1:
                raise sqlite3.OperationalError("database is locked")
            return orig_latest()

        ledger._sequencer._store.latest_checkpoint = _flaky_latest  # type: ignore[method-assign]  # noqa: SLF001
        try:
            with pytest.raises(LedgerClientError) as sh_err:
                ledger.client.get_healthz()
            assert sh_err.value.status_code == 503
            assert ReasonCode.VERIFICATION_UNAVAILABLE in sh_err.value.reason_codes
            sh2 = ledger.client.get_healthz()
            assert sh2.status == "ok"
            assert sh2.current_epoch == "1"
        finally:
            ledger._sequencer._store.latest_checkpoint = orig_latest  # type: ignore[method-assign]  # noqa: SLF001


def test_s11_journal_clone_storage_error_on_validator_and_sequencer_returns_unavailable_and_degraded(
    crypto_rig: SessionCryptoRig,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """S11: Storage error on journal clone returns VERIFICATION_UNAVAILABLE + degraded health on validator and sequencer."""
    with crypto_rig.new_ledger(signing_profile=SigningProfile.TEST_128F) as ledger:
        assert ledger.hooks_client is not None
        assert ledger._sequencer is not None  # noqa: SLF001

        # Advance 1 block cleanly so we have a real proposal and final at height 1.
        clk1 = ledger.hooks_client.advance_clock(
            ClockAdvanceRequest(hours=1, reason="s11 seed"),
            idempotency_key="clk-s11-1",
        )
        assert clk1.checkpoint_seq == "1"
        prop1 = ValidatorProposalRequest.model_validate(
            ledger._sequencer._store.get_proposal_archive(1)  # noqa: SLF001
        )
        cp1 = ledger.client.get_checkpoint("1")

        # 1. Validator proposal clone failure (use a fresh validator-2 at height 0 receiving height 1 -> no, height 0).
        v2 = ledger._validators["validator-2"]  # noqa: SLF001
        v2._clear_staged_cache_locked()  # noqa: SLF001

        def _fail_clone(_src: Any) -> Any:
            raise sqlite3.OperationalError("disk I/O error during backup clone")

        # 1a. Validator submit_validator_proposal clone failure (send next height 2 proposal).
        # Build a height-2 proposal by stopping validator-2, advancing to height 2, then re-enabling validator-2.
        assert ledger.wait_for_final_delivery(timeout=15.0)
        ledger.stop_validator("validator-2")
        clk2 = ledger.hooks_client.advance_clock(
            ClockAdvanceRequest(hours=1, reason="s11 height 2"),
            idempotency_key="clk-s11-2",
        )
        assert clk2.checkpoint_seq == "2"
        prop2 = ValidatorProposalRequest.model_validate(
            ledger._sequencer._store.get_proposal_archive(2)  # noqa: SLF001
        )
        cp2 = ledger.client.get_checkpoint("2")
        ledger.start_validator("validator-2")

        import wwaa_services.ledger_node.validator.service as val_mod

        with monkeypatch.context() as mp:
            mp.setattr(val_mod, "clone_journal_in_memory", _fail_clone)
            resp_p = ledger.validator_clients["validator-2"].submit_validator_proposal(
                prop2, idempotency_key="idem-s11-prop2"
            )
            assert resp_p.accepted is False
            assert ReasonCode.VERIFICATION_UNAVAILABLE in resp_p.reason_codes
            assert ledger.validator_clients["validator-2"].get_healthz().status == "degraded"

        # Ruling 21 (T3): validator-2 recovers AUTOMATICALLY (no manual flag reset!) on next proposal!
        resp_p_ok = ledger.validator_clients["validator-2"].submit_validator_proposal(
            prop2, idempotency_key="idem-s11-prop2-ok"
        )
        assert resp_p_ok.accepted is True
        assert ledger.validator_clients["validator-2"].get_healthz().status == "ok"
        v2._clear_staged_cache_locked()  # noqa: SLF001

        with monkeypatch.context() as mp:
            mp.setattr(val_mod, "clone_journal_in_memory", _fail_clone)
            resp_f = ledger.validator_clients["validator-2"].submit_validator_final(
                ValidatorFinalRequest(finalized_checkpoint=cp2),
                idempotency_key="idem-s11-fin2",
            )
            assert resp_f.applied is False
            assert ReasonCode.VERIFICATION_UNAVAILABLE in resp_f.reason_codes
            assert ledger.validator_clients["validator-2"].get_healthz().status == "degraded"

        # 2. Sequencer _process_batch clone failure returns 503 INDETERMINATE (not 500) + degraded health.
        import wwaa_services.ledger_node.sequencer.service as seq_mod

        del prop1, cp1
        rpol = validate(
            "royalty_policy",
            {
                "schema": "wwaa-poc/royalty_policy/1",
                "bom_revision_digest": digest_text(digest("wwaa-poc/v1/spine.bom", b"s11")),
                "license_digest": digest_text(digest("wwaa-poc/v1/rights.grant", b"s11")),
                "fee_split": [{"payee_account_id": "maya", "basis_points": 10000}],
                "pool_account_id": "maya",
                "pool_split": [{"payee_account_id": "maya", "basis_points": 10000}],
                "cascade": "NONE",
            },
        )
        env = sign_wwap_envelope(
            crypto_rig,
            ledger.genesis,
            account_id="sam",
            payload_type="royalty_policy",
            payload=rpol,
            operation_id="op-s11-seq-clone",
        )
        with monkeypatch.context() as mp:
            mp.setattr(seq_mod, "clone_journal_in_memory", _fail_clone)
            with pytest.raises(LedgerClientError) as seq_err:
                ledger.client.submit_ledger_op(
                    LedgerOpRequest(operation_id="op-s11-seq-clone", envelope=env, wait_ms=0),
                    idempotency_key="idem-s11-seq-clone",
                )
            assert seq_err.value.status_code == 503
            assert ReasonCode.VERIFICATION_UNAVAILABLE in seq_err.value.reason_codes
            assert ledger.client.get_healthz().status == "degraded"


def test_s14_operation_ids_and_idempotency_keys_scoped_per_account_and_multisig_by_digest(
    crypto_rig: SessionCryptoRig,
) -> None:
    """S14: Two different accounts can reuse the same operation_id and Idempotency-Key without 409 conflict."""
    with crypto_rig.new_ledger(signing_profile=SigningProfile.TEST_128F) as ledger:
        client = ledger.client

        rpol_sam = validate(
            "royalty_policy",
            {
                "schema": "wwaa-poc/royalty_policy/1",
                "bom_revision_digest": digest_text(digest("wwaa-poc/v1/spine.bom", b"s14-sam")),
                "license_digest": digest_text(digest("wwaa-poc/v1/rights.grant", b"s14-sam")),
                "fee_split": [{"payee_account_id": "maya", "basis_points": 10000}],
                "pool_account_id": "maya",
                "pool_split": [{"payee_account_id": "maya", "basis_points": 10000}],
                "cascade": "NONE",
            },
        )
        rpol_alex = validate(
            "royalty_policy",
            {
                "schema": "wwaa-poc/royalty_policy/1",
                "bom_revision_digest": digest_text(digest("wwaa-poc/v1/spine.bom", b"s14-alex")),
                "license_digest": digest_text(digest("wwaa-poc/v1/rights.grant", b"s14-alex")),
                "fee_split": [{"payee_account_id": "maya", "basis_points": 10000}],
                "pool_account_id": "maya",
                "pool_split": [{"payee_account_id": "maya", "basis_points": 10000}],
                "cascade": "NONE",
            },
        )

        # 1. Sam submits with operation_id="shared-op-1" and Idempotency-Key="shared-idem-1".
        sam_env = sign_wwap_envelope(
            crypto_rig,
            ledger.genesis,
            account_id="sam",
            payload_type="royalty_policy",
            payload=rpol_sam,
            operation_id="shared-op-1",
        )
        r_sam = client.submit_ledger_op(
            LedgerOpRequest(operation_id="shared-op-1", envelope=sam_env, wait_ms=0),
            idempotency_key="shared-idem-1",
        )
        assert r_sam.status in ("ACCEPTED", "FINAL")

        # 2. Alex submits a DIFFERENT body with the EXACT SAME operation_id and Idempotency-Key -> MUST SUCCEED!
        alex_env = sign_wwap_envelope(
            crypto_rig,
            ledger.genesis,
            account_id="alex",
            payload_type="royalty_policy",
            payload=rpol_alex,
            operation_id="shared-op-1",
        )
        r_alex = client.submit_ledger_op(
            LedgerOpRequest(operation_id="shared-op-1", envelope=alex_env, wait_ms=0),
            idempotency_key="shared-idem-1",
        )
        assert r_alex.status in ("ACCEPTED", "FINAL")
        assert r_alex.replayed is False

        # 3. Sam replaying its own exact request -> replayed=True; Sam reusing shared-op-1 with different body -> 409!
        snap_before_conflict = _snapshot_state(ledger)
        r_sam_replay = client.submit_ledger_op(
            LedgerOpRequest(operation_id="shared-op-1", envelope=sam_env, wait_ms=0),
            idempotency_key="shared-idem-1",
        )
        assert r_sam_replay.replayed is True
        assert _snapshot_state(ledger) == snap_before_conflict

        sam_env_diff = sign_wwap_envelope(
            crypto_rig,
            ledger.genesis,
            account_id="sam",
            payload_type="royalty_policy",
            payload=rpol_alex,
            operation_id="shared-op-1",
        )
        with pytest.raises(LedgerClientError) as conflict:
            client.submit_ledger_op(
                LedgerOpRequest(operation_id="shared-op-1", envelope=sam_env_diff, wait_ms=0),
                idempotency_key="shared-idem-other",
            )
        assert conflict.value.status_code == 409
        assert conflict.value.code == "IDEMPOTENCY_KEY_REUSED"
        assert _snapshot_state(ledger) == snap_before_conflict

        # 4. Multi-sig obs.statement registration is idempotent by record digest across different op ids / idem keys.
        m_s14 = register_account_mandate(
            crypto_rig,
            ledger,
            account_id="sam",
            max_amount=500_000_000,
            mandate_id="m-s14-obs",
            operation_id="op-s14-m-obs",
        )
        rule_set = digest_text(digest("wwaa-poc/v1/terms", b"default:settle"))
        t_s14, subj = _make_terms(
            ledger.genesis,
            holds=[
                {
                    "hold_id": "hold-s14-obs",
                    "amount": "10000000",
                    "release_rule_digest": rule_set,
                    "max_hold_epochs": "24",
                    "default_action": "settle",
                    "settle_slot": "poc:completion",
                }
            ],
            observation_slots=["poc:completion"],
            tag="s14-obs",
        )
        assert (
            client.submit_ledger_op(
                LedgerOpRequest(
                    operation_id="op-s14-open-obs",
                    envelope=sign_wwap_envelope(
                        crypto_rig,
                        ledger.genesis,
                        account_id="sam",
                        payload_type="terms",
                        payload=t_s14,
                        operation_id="op-s14-open-obs",
                        mandate_digest=m_s14,
                    ),
                    wait_ms=0,
                ),
                idempotency_key="idem-s14-open-obs",
            ).status
            == "FINAL"
        )
        obs_env, _ = _sign_two_party_obs_statement(
            crypto_rig,
            ledger.genesis,
            signer_a="sam",
            signer_b="alex",
            subject_ref=subj,
            slot="poc:completion",
            op_id_a="op-s14-obs-a",
            op_id_b="op-s14-obs-b",
        )
        o1 = client.submit_ledger_op(
            LedgerOpRequest(operation_id="op-s14-obs-wrap-1", envelope=obs_env, wait_ms=0),
            idempotency_key="idem-s14-obs-1",
        )
        assert o1.status in ("ACCEPTED", "FINAL")
        snap_obs = _snapshot_state(ledger, holds=("hold-s14-obs",))
        o2 = client.submit_ledger_op(
            LedgerOpRequest(operation_id="op-s14-obs-wrap-2", envelope=obs_env, wait_ms=0),
            idempotency_key="idem-s14-obs-2",
        )
        assert o2.status in ("ACCEPTED", "FINAL")
        assert o2.replayed is True
        assert _snapshot_state(ledger, holds=("hold-s14-obs",)) == snap_obs


def test_s15_validator_refuses_proposal_with_altered_caller_tx_id_or_idem_key(
    crypto_rig: SessionCryptoRig,
) -> None:
    """S15: Validator independently re-derives tx_id and idem_key and refuses any proposal that alters them."""
    with crypto_rig.new_ledger(signing_profile=SigningProfile.TEST_128F) as ledger:
        client = ledger.client
        assert ledger._sequencer is not None  # noqa: SLF001

        m_dig = register_account_mandate(crypto_rig, ledger, account_id="sam", operation_id="op-s15-m")
        rule_rel = digest_text(digest("wwaa-poc/v1/terms", b"default:release"))
        terms, _ = _make_terms(
            ledger.genesis,
            holds=[
                {
                    "hold_id": "hold-s15",
                    "amount": "10000000",
                    "release_rule_digest": rule_rel,
                    "max_hold_epochs": "24",
                    "default_action": "release",
                }
            ],
            tag="s15",
        )

        # Stop validator-3 before cutting the hold-open block so validator-3 remains at height 1.
        assert ledger.wait_for_final_delivery(timeout=15.0)
        ledger.stop_validator("validator-3")
        open_res = client.submit_ledger_op(
            LedgerOpRequest(
                operation_id="op-s15-open",
                envelope=sign_wwap_envelope(
                    crypto_rig,
                    ledger.genesis,
                    account_id="sam",
                    payload_type="terms",
                    payload=terms,
                    operation_id="op-s15-open",
                    mandate_digest=m_dig,
                ),
                wait_ms=0,
            ),
            idempotency_key="idem-s15-open",
        )
        assert open_res.status == "FINAL"
        assert open_res.checkpoint_seq is not None
        open_seq = parse_index(open_res.checkpoint_seq)
        orig_prop_dict = ledger._sequencer._store.get_proposal_archive(open_seq)  # noqa: SLF001
        assert orig_prop_dict is not None

        # Re-enable validator-3 (still at height open_seq - 1) and feed it a tampered proposal
        # with altered tx_id (and recomputed checkpoint roots/body so only tx_id/idem_key differs!).
        ledger.start_validator("validator-3")
        v3 = ledger._validators["validator-3"]  # noqa: SLF001
        assert v3._meta is not None  # noqa: SLF001
        prior_leaves = v3._meta.history_leaves()  # noqa: SLF001
        prev_cp_digest = orig_prop_dict["body"]["previous_checkpoint_digest"]

        for tamper_field, tamper_val in (
            ("tx_id", "op:tampered-tx-id-999"),
            ("idem_key", "op:tampered-idem-key-999"),
        ):
            tampered_txs = copy.deepcopy(orig_prop_dict["transactions"])
            tampered_txs[0][tamper_field] = tamper_val
            # Recompute substate roots using validator-3's staged journal if needed? Even simpler:
            # build_checkpoint over tampered_txs with original substates (or real substates after tampered tx):
            from wwaa_services.ledger_node.sequencer.translation import (
                clone_journal_in_memory,
                replica_substates,
                verify_and_plan_envelope,
            )

            sim_j = clone_journal_in_memory(v3._journal)  # noqa: SLF001
            sim_m = v3._meta.clone()  # noqa: SLF001
            try:
                env0 = orig_prop_dict["envelopes"][0]
                plan0 = verify_and_plan_envelope(
                    env0,
                    operation_id=str(env0["att"][0]["ctx"]["operation_id"]),
                    idempotency_key="idem-s15-open",
                    genesis=ledger.genesis,
                    journal=sim_j,
                    meta=sim_m,
                )
                ptx0 = plan0.transactions[0]
                hdr = {**ptx0.tx_header, tamper_field: tamper_val}
                sim_j.apply(hdr, ptx0.payload, ptx0.supplement)
                sim_substates = replica_substates(sim_j, sim_m)
            finally:
                sim_j.close()

            rebuilt = build_checkpoint(
                height=open_seq,
                previous_checkpoint_digest=prev_cp_digest,
                block_transactions=tampered_txs,
                substate_roots=sim_substates,
                validator_set=ledger.genesis.validators.validator_set,
                epoch=parse_index(orig_prop_dict["body"]["epoch"]),
                issued_at=parse_index(orig_prop_dict["body"]["issued_at"]),
                prior_events=prior_leaves,
                issuer=ledger.genesis.ledger.issuer,
                log_namespace=ledger.genesis.ledger.log_namespace,
                branch_id=ledger.genesis.ledger.branch_id,
                genesis_sequence=0,
            )
            tampered_req = ValidatorProposalRequest(
                signing_profile=orig_prop_dict["signing_profile"],
                execution_domain_digest=orig_prop_dict["execution_domain_digest"],
                body=rebuilt.body,
                body_digest=rebuilt.body_digest,
                tx_root=rebuilt.tx_root,
                compartment_manifest=rebuilt.compartment_manifest,  # type: ignore[arg-type]
                envelopes=orig_prop_dict["envelopes"],
                transactions=tampered_txs,
            )
            resp = ledger.validator_clients["validator-3"].submit_validator_proposal(
                tampered_req,
                idempotency_key=f"idem-s15-tamper-{tamper_field}",
            )
            assert resp.accepted is False, f"validator-3 accepted tampered {tamper_field}!"
            assert ReasonCode.PAYLOAD_DIGEST_MISMATCH in resp.reason_codes


def test_s16_halted_sequencer_health_and_op_status(
    crypto_rig: SessionCryptoRig,
) -> None:
    """S16 (owned surface): Halted sequencer reports degraded health, persisted halted_state, and UNKNOWN op status."""
    with crypto_rig.new_ledger(signing_profile=SigningProfile.TEST_128F) as ledger:
        assert ledger._sequencer is not None  # noqa: SLF001
        for vid in ("validator-1", "validator-2"):
            vclient = ledger._sequencer._validators[vid]  # noqa: SLF001
            vclient._http._transport = _InjectRejectTransport(vclient._http._transport)  # noqa: SLF001

        rpol = validate(
            "royalty_policy",
            {
                "schema": "wwaa-poc/royalty_policy/1",
                "bom_revision_digest": digest_text(digest("wwaa-poc/v1/spine.bom", b"s16")),
                "license_digest": digest_text(digest("wwaa-poc/v1/rights.grant", b"s16")),
                "fee_split": [{"payee_account_id": "maya", "basis_points": 10000}],
                "pool_account_id": "maya",
                "pool_split": [{"payee_account_id": "maya", "basis_points": 10000}],
                "cascade": "NONE",
            },
        )
        env = sign_wwap_envelope(
            crypto_rig,
            ledger.genesis,
            account_id="sam",
            payload_type="royalty_policy",
            payload=rpol,
            operation_id="op-s16-halt",
        )
        with pytest.raises(LedgerClientError) as err:
            ledger.client.submit_ledger_op(
                LedgerOpRequest(operation_id="op-s16-halt", envelope=env, wait_ms=0),
                idempotency_key="idem-s16-halt",
            )
        assert err.value.status_code == 503
        assert ReasonCode.PAYLOAD_DIGEST_MISMATCH in err.value.reason_codes

        health = ledger.client.get_healthz()
        assert health.status == "degraded"
        halted = ledger._sequencer.halted_state  # noqa: SLF001
        assert halted is not None
        assert halted["sequence"] == 1
        assert ReasonCode.PAYLOAD_DIGEST_MISMATCH.value in halted["reason_codes"]

        op_st = ledger.client.get_ledger_operation("op-s16-halt")
        assert op_st.status == "UNKNOWN"
        assert op_st.stage is Stage.UNKNOWN
        assert ReasonCode.PAYLOAD_DIGEST_MISMATCH in op_st.reason_codes


def test_s16_halted_sequencer_health_response_wire_fields(
    crypto_rig: SessionCryptoRig,
) -> None:
    """S16 / T15: SequencerHealthResponse exposes halted_sequence, halted_body_digest, and halted_reason_codes on the wire."""
    assert "halted_sequence" in SequencerHealthResponse.model_fields
    assert "halted_body_digest" in SequencerHealthResponse.model_fields
    assert "halted_reason_codes" in SequencerHealthResponse.model_fields
    with crypto_rig.new_ledger(signing_profile=SigningProfile.TEST_128F) as ledger:
        assert ledger._sequencer is not None  # noqa: SLF001

        # Healthy sequencer leaves halt fields None.
        h_ok = ledger.client.get_healthz()
        assert h_ok.status == "ok"
        assert h_ok.halted_sequence is None
        assert h_ok.halted_body_digest is None
        assert h_ok.halted_reason_codes is None

        for vid in ("validator-1", "validator-2"):
            vclient = ledger._sequencer._validators[vid]  # noqa: SLF001
            vclient._http._transport = _InjectRejectTransport(vclient._http._transport)  # noqa: SLF001

        assert ledger.hooks_client is not None
        with pytest.raises(ServiceClientError):
            ledger.hooks_client.advance_clock(
                ClockAdvanceRequest(hours=1, reason="s16 wire halt"),
                idempotency_key="clk-s16-wire",
            )
        health = ledger.client.get_healthz()
        assert health.status == "degraded"
        assert health.halted_sequence == "1"
        assert health.halted_body_digest is not None
        assert health.halted_body_digest.startswith("s512:")
        assert ledger._sequencer.halted_state is not None  # noqa: SLF001
        assert health.halted_body_digest == ledger._sequencer.halted_state["body_digest"]  # noqa: SLF001
        assert health.halted_reason_codes is not None
        assert ReasonCode.PAYLOAD_DIGEST_MISMATCH in health.halted_reason_codes


def test_s17_validator_backup_failure_stays_degraded_across_reconcile(
    crypto_rig: SessionCryptoRig,
) -> None:
    """S17: sqlite3.OperationalError during staged_journal.connection.backup keeps validator degraded across reconcile."""
    with crypto_rig.new_ledger(signing_profile=SigningProfile.TEST_128F) as ledger:
        assert ledger.hooks_client is not None
        v2 = ledger._validators["validator-2"]  # noqa: SLF001

        # Advance height 1 while validator-2 is stopped so we can drive submit_validator_final directly.
        ledger.stop_validator("validator-2")
        clk1 = ledger.hooks_client.advance_clock(
            ClockAdvanceRequest(hours=1, reason="s17 backup failure"),
            idempotency_key="clk-s17-1",
        )
        assert clk1.checkpoint_seq == "1"
        assert ledger._sequencer is not None  # noqa: SLF001
        prop1 = ValidatorProposalRequest.model_validate(
            ledger._sequencer._store.get_proposal_archive(1)  # noqa: SLF001
        )
        cp1 = ledger.client.get_checkpoint("1")
        ledger.start_validator("validator-2")

        # Let validator-2 vote on prop1 (populates _staged_cache).
        vote_resp = ledger.validator_clients["validator-2"].submit_validator_proposal(
            prop1, idempotency_key="idem-s17-prop1"
        )
        assert vote_resp.accepted is True
        assert v2._staged_cache is not None  # noqa: SLF001

        # Wrap staged_journal.connection with a proxy whose backup() raises sqlite3.OperationalError.
        class _FailBackupConn:
            def __init__(self, inner: sqlite3.Connection) -> None:
                self._inner = inner

            def backup(self, *_args: Any, **_kwargs: Any) -> None:
                raise sqlite3.OperationalError("database or disk is full during backup")

            def __getattr__(self, name: str) -> Any:
                return getattr(self._inner, name)

        staged_j = v2._staged_cache[3]  # noqa: SLF001
        orig_conn = staged_j._conn  # noqa: SLF001
        staged_j._conn = _FailBackupConn(orig_conn)  # type: ignore[assignment]  # noqa: SLF001

        fin_resp = ledger.validator_clients["validator-2"].submit_validator_final(
            ValidatorFinalRequest(finalized_checkpoint=cp1),
            idempotency_key="idem-s17-fin1-fail",
        )
        assert fin_resp.applied is False
        assert ReasonCode.VERIFICATION_UNAVAILABLE in fin_resp.reason_codes
        assert ledger.validator_clients["validator-2"].get_healthz().status == "degraded"

        # Send a subsequent request to exercise _reconcile_pending_final_locked's head_matches branch:
        # health MUST remain degraded (not cleared prematurely before a final commits!).
        prop_again = ledger.validator_clients["validator-2"].submit_validator_proposal(
            prop1, idempotency_key="idem-s17-prop1-after-fail"
        )
        assert prop_again.accepted is False
        assert ReasonCode.VERIFICATION_UNAVAILABLE in prop_again.reason_codes
        assert ledger.validator_clients["validator-2"].get_healthz().status == "degraded"

        # Once the final succeeds cleanly, validator-2 recovers to ok!
        fin_ok = ledger.validator_clients["validator-2"].submit_validator_final(
            ValidatorFinalRequest(finalized_checkpoint=cp1),
            idempotency_key="idem-s17-fin1-ok",
        )
        assert fin_ok.applied is True
        assert ledger.validator_clients["validator-2"].get_healthz().status == "ok"


def test_batcher_hooks_not_reachable_from_routes_or_cli(
    crypto_rig: SessionCryptoRig,
) -> None:
    """Test-only batcher hooks (hold_batcher, release_batcher, batch_queue_size) are unreachable from routes or CLI."""
    forbidden = (
        "hold_batcher",
        "release_batcher",
        "batch_queue_size",
        "wait_for_batch_queue",
        "batch_gate",
        "batcher",
    )

    # 1. CLI parser options for both sequencer and validator must not expose any batcher hook.
    parser = _build_parser()
    cli_texts: list[str] = [parser.format_help()]
    for action in parser._actions:  # noqa: SLF001
        choices = getattr(action, "choices", None)
        if isinstance(choices, dict):
            for sub_parser in choices.values():
                cli_texts.append(sub_parser.format_help())
                for sub_act in sub_parser._actions:  # noqa: SLF001
                    cli_texts.extend(sub_act.option_strings)
                    cli_texts.append(str(sub_act.dest))
    joined_cli = "\n".join(cli_texts).lower()
    for term in forbidden:
        assert term not in joined_cli, f"CLI unexpectedly exposes test-only hook {term!r}"

    # 2. Config dataclass fields must not expose any batcher hook.
    for field_name in SequencerConfig.__dataclass_fields__:
        for term in forbidden:
            assert term not in field_name.lower(), f"SequencerConfig exposes {term!r}"

    # 3. Live HTTP routes and OpenAPI schemas on sequencer, hooks, and validator apps must not expose any hook.
    with crypto_rig.new_ledger(signing_profile=SigningProfile.TEST_128F, demo_hooks=True) as ledger:
        for app_name, app in (
            ("sequencer", ledger.sequencer_app),
            ("hooks", ledger.hooks_app),
            ("validator", ledger.validator_apps["validator-1"]),
        ):
            routes = live_route_table(app)
            schema_text = json.dumps(app.openapi()).lower()
            for (method, path), op_name in routes.items():
                haystack = f"{method} {path} {op_name}".lower()
                for term in forbidden:
                    assert term not in haystack, f"{app_name} route exposes {term!r}: {haystack}"
            for term in forbidden:
                assert term not in schema_text, f"{app_name} OpenAPI schema exposes {term!r}"

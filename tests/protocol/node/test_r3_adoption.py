"""Round 3 adoption tests covering Items 1 through 8 and Act 1 Ruling 15 counters.

Committed first with ``xfail(strict=True)`` before implementing the Round 3
changes across ``protocol/wwaa_services/agent_node/``. Each test states whether
it runs against the real ``InProcessLedger`` or ``FakeLedgerSequencer``.
"""

from __future__ import annotations

import copy
import dataclasses
from pathlib import Path
from typing import Any

import pytest
from wwaa_core.actions import ActionKind
from wwaa_core.broker.gate import GateEvaluation
from wwaa_core.canonical import dumps, parse_amount
from wwaa_core.dst import FIXTURE_ASSET_ID
from wwaa_core.errors import Decision, ReasonCode, Stage
from wwaa_core.types import SchemaError, record_digest, validate
from wwaa_core.types.signing import SignerResult
from wwaa_services.agent_node.api_contract import (
    ActionLimitView,
    AppSchemaRegisterRequest,
    AppTermsObject,
    AssetLimitView,
    DraftIntentRequest,
    DraftProposedParams,
    EpisodeIngestRequest,
    MandateRequestInput,
    PromotionProposalRequest,
    ProtocolTermsInput,
    SealedCreateRequest,
    TermsDraftRequest,
)
from wwaa_services.agent_node.config import AgentNodeConfig, parse_bind
from wwaa_services.agent_node.runtime import gate_runner as gate_runner_mod
from wwaa_services.agent_node.runtime import sealed as sealed_mod
from wwaa_services.agent_node.runtime.engine import AgentNodeEngine
from wwaa_services.bootstrap import load as load_genesis

from tests.protocol.node.conftest import LocalApiError, NodeTestCluster, SessionCryptoCluster
from tests.stubnode.act1 import (
    ACT1_DEFAULT_APP_TERMS,
    ACT1_DEFAULT_PROTOCOL_TERMS,
    ACT1_SEALED_PLAINTEXT,
)


def _pin_and_quote_terms(
    cluster: NodeTestCluster,
    *,
    suffix: str,
    bond_ref_override: str | None = None,
) -> Any:
    schema = cluster.alex.app_client.register_app_schema(
        AppSchemaRegisterRequest(schema_document={"type": "object"}),
        idempotency_key=f"r3-schema-{suffix}",
    )
    app_terms = copy.deepcopy(ACT1_DEFAULT_APP_TERMS)
    app_terms["app_schema_cid"] = schema.app_schema_cid
    proto = copy.deepcopy(ACT1_DEFAULT_PROTOCOL_TERMS)
    if bond_ref_override is not None:
        proto["bond_ref"] = bond_ref_override
    elif cluster.genesis.initial_bond_terms:
        proto["bond_ref"] = next(iter(cluster.genesis.initial_bond_terms))
    pinned = cluster.alex.app_client.submit_terms_draft(
        TermsDraftRequest(
            protocol_terms=ProtocolTermsInput.model_validate(proto),
            app_terms=AppTermsObject.model_validate(app_terms),
        ),
        idempotency_key=f"r3-terms-{suffix}",
    )
    pub = cluster.alex.app_client.submit_draft(
        DraftIntentRequest(
            proposal_id=f"r3-pub-{suffix}",
            action_kind=ActionKind.PUBLISH,
            recipient_authority_id="sam",
            purpose="openstay:discover",
            data_scope=["openstay:region_coarse"],
            proposed_params=DraftProposedParams(term_cid=pinned.term_cid),
            expires_at="200",
        ),
        idempotency_key=f"r3-pub-{suffix}",
    )
    assert pub.decision is Decision.ALLOW
    quote = cluster.alex.app_client.submit_draft(
        DraftIntentRequest(
            proposal_id=f"r3-quote-{suffix}",
            action_kind=ActionKind.QUOTE_OFFER,
            recipient_authority_id="sam",
            purpose="openstay:quote",
            data_scope=["openstay:terms_summary"],
            proposed_params=DraftProposedParams(term_cid=pinned.term_cid),
            expires_at="200",
        ),
        idempotency_key=f"r3-quote-{suffix}",
    )
    assert quote.decision is Decision.ALLOW
    return pinned


def test_r3_item1_pre_gate_proposed_effect_and_sign_gated_send(real_cluster: NodeTestCluster) -> None:
    """Ledger: InProcessLedger. Gate receives proposed_effect; exact GateEvaluation goes to sign_gated_send."""
    # No post-ALLOW context builder or removed sign_wwap_envelope helper in runtime modules.
    assert not hasattr(gate_runner_mod, "prepare_signed_context")
    assert not hasattr(sealed_mod, "prepare_signed_context")

    real_cluster.ensure_alex_provider_mandate()
    real_cluster.ensure_sam_buyer_mandate()
    pinned = _pin_and_quote_terms(real_cluster, suffix="item1")

    acc = real_cluster.sam.app_client.submit_draft(
        DraftIntentRequest(
            proposal_id="r3-i1-acc",
            action_kind=ActionKind.QUOTE_ACCEPT,
            recipient_authority_id="alex",
            purpose="openstay:book",
            data_scope=["openstay:terms_summary"],
            proposed_params=DraftProposedParams(term_cid=pinned.term_cid),
            expires_at="200",
        ),
        idempotency_key="r3-i1-acc",
    )
    assert acc.decision is Decision.ALLOW

    seen_evals: list[GateEvaluation] = []
    real_sign = real_cluster.sam.engine.signer.sign_gated_send

    def _spy_sign(evaluation: GateEvaluation, *args: Any, **kwargs: Any) -> Any:
        seen_evals.append(evaluation)
        return real_sign(evaluation, *args, **kwargs)

    real_cluster.sam.engine.signer.sign_gated_send = _spy_sign  # type: ignore[method-assign]
    try:
        pay = real_cluster.sam.app_client.submit_draft(
            DraftIntentRequest(
                proposal_id="r3-i1-pay",
                action_kind=ActionKind.PAY_HOLD,
                recipient_authority_id="alex",
                purpose="openstay:book",
                data_scope=["openstay:terms_summary"],
                proposed_params=DraftProposedParams(term_cid=pinned.term_cid),
                expires_at="200",
            ),
            idempotency_key="r3-i1-pay",
        )
    finally:
        real_cluster.sam.engine.signer.sign_gated_send = real_sign  # type: ignore[method-assign]

    assert pay.decision is Decision.ALLOW
    assert pay.stage is Stage.CONFIRMED
    assert len(seen_evals) == 1
    ge = seen_evals[0]
    assert ge.dispatch_envelope is None
    assert ge.signed_context_bytes is not None
    assert ge.effect_payload_bytes is not None
    op_row = real_cluster.sam.engine.store.get_operation(pay.operation_id)
    assert op_row is not None and op_row["dispatched_envelope"] is not None
    env = op_row["dispatched_envelope"]
    assert env["type"] == ge.effect_payload_type
    assert dumps(env["payload"]) == ge.effect_payload_bytes
    assert dumps(env["att"][0]["ctx"]) == ge.signed_context_bytes


def test_r3_item1_tampered_effect_after_gate_refused_by_real_signer(real_cluster: NodeTestCluster) -> None:
    """Ledger: InProcessLedger. Tampering effect_payload after gate ALLOW is refused by real isolated signer."""
    real_cluster.ensure_alex_provider_mandate()
    real_cluster.ensure_sam_buyer_mandate()
    captured: list[GateEvaluation] = []
    real_sign = real_cluster.sam.engine.signer.sign_gated_send

    def _capture(evaluation: GateEvaluation, *args: Any, **kwargs: Any) -> Any:
        captured.append(evaluation)
        return real_sign(evaluation, *args, **kwargs)

    real_cluster.sam.engine.signer.sign_gated_send = _capture  # type: ignore[method-assign]
    try:
        disc = real_cluster.sam.app_client.submit_draft(
            DraftIntentRequest(
                proposal_id="r3-i1-tamper-disc",
                action_kind=ActionKind.DISCOVER,
                recipient_authority_id="alex",
                purpose="openstay:discover",
                data_scope=["openstay:region_coarse"],
                proposed_params=DraftProposedParams(),
                expires_at="200",
            ),
            idempotency_key="r3-i1-tamper-disc",
        )
    finally:
        real_cluster.sam.engine.signer.sign_gated_send = real_sign  # type: ignore[method-assign]
    assert disc.decision is Decision.ALLOW
    assert len(captured) == 1
    ge = captured[0]
    assert ge.effect_payload is not None
    tampered_payload = dict(ge.effect_payload)
    tampered_payload["topic_prefix"] = "tampered-offer"
    tampered_eval = dataclasses.replace(
        ge,
        effect_payload=tampered_payload,
        effect_payload_bytes=dumps(tampered_payload),
    )
    status = real_cluster.sam.engine.status.get_account_status("sam")
    stats_before = real_cluster.sam.signer_stats()
    signed_before = int(stats_before["signed_count"])
    refused_before = int(stats_before["refused_count"])
    # 1. Tampering effect_payload alone is refused before signing with SchemaError (0 signatures).
    with pytest.raises(SchemaError, match="effect_payload_digest"):
        real_cluster.sam.engine.signer.sign_gated_send(
            tampered_eval,
            account_id="sam",
            public_keys=status.keys,
        )
    assert int(real_cluster.sam.signer_stats()["signed_count"]) == signed_before

    # 2. Even if an attacker recomputes consistent digests for a disallowed recipient ("maya"),
    # the REAL isolated signer daemon re-verifies the mandate chain and refuses over the Unix socket!
    assert ge.action_intent is not None and ge.authorization is not None and ge.signed_context is not None
    forged_intent = dict(ge.action_intent)
    forged_intent["recipient_authority_id"] = "maya"
    forged_intent["audience"] = "maya"
    from wwaa_core.dst import digest_text

    forged_intent_digest = digest_text(record_digest("action_intent", forged_intent))
    forged_auth = dict(ge.authorization)
    forged_auth["action_intent_digest"] = forged_intent_digest
    forged_ctx = dict(ge.signed_context)
    forged_ctx["audience"] = "maya"
    forged_eval = dataclasses.replace(
        ge,
        action_intent=forged_intent,
        authorization=forged_auth,
        signed_context=forged_ctx,
        signed_context_bytes=dumps(forged_ctx),
    )
    res = real_cluster.sam.engine.signer.sign_gated_send(
        forged_eval,
        account_id="sam",
        public_keys=status.keys,
    )
    assert res.result is SignerResult.REFUSED
    assert res.signature is None
    stats_after = real_cluster.sam.signer_stats()
    assert int(stats_after["signed_count"]) == signed_before
    assert int(stats_after["refused_count"]) == refused_before + 1


def test_r3_item2_payee_from_attested_bond_and_no_zero_value_shim(cluster: NodeTestCluster) -> None:
    """Ledger: FakeLedgerSequencer. Unattested bond_ref -> 422 on author, RECIPIENT_NOT_ALLOWED on buyer gate."""
    from wwaa_core.dst import HASH_SUITE
    from wwaa_core.wwap import pin as pin_terms
    from wwaa_services.agent_node.runtime.border_intake import compute_terms_previews

    assert not hasattr(gate_runner_mod, "_ZERO_VALUE_OPTIONAL_TERMS_ACTIONS")
    cluster.ensure_alex_provider_mandate()
    cluster.ensure_sam_buyer_mandate()

    fake_bond_ref = "s512:" + ("aa" * 64)
    # Round 11: authoring with a non-genesis bond_ref is refused at POST /terms-drafts with 422.
    with pytest.raises(LocalApiError) as exc_bad:
        _pin_and_quote_terms(cluster, suffix="i2-badbond", bond_ref_override=fake_bond_ref)
    assert exc_bad.value.status_code == 422

    # Defense in depth: if a malicious peer bypasses its own API and advertises/quotes terms with
    # an unattested bond_ref, Sam's gate still refuses PAY_HOLD with RECIPIENT_NOT_ALLOWED.
    schema = cluster.alex.app_client.register_app_schema(
        AppSchemaRegisterRequest(schema_document={"type": "object"}),
        idempotency_key="r3-schema-i2-forged",
    )
    proto = copy.deepcopy(ACT1_DEFAULT_PROTOCOL_TERMS)
    proto["bond_ref"] = fake_bond_ref
    proto["hash_suite"] = HASH_SUITE
    app_terms_wire = {
        "schema": "wwaa-poc/app_terms/1",
        "app_schema_cid": schema.app_schema_cid,
        "body": copy.deepcopy(ACT1_DEFAULT_APP_TERMS["body"]),
    }
    pinned_bad = pin_terms(proto, app_terms_wire)
    previews, all_in_total, carry_total = compute_terms_previews(pinned_bad.terms, opened_epoch=0)
    cluster.alex.engine.store.save_pinned_terms(
        term_cid=pinned_bad.term_cid,
        terms=pinned_bad.terms,
        protocol_view=pinned_bad.protocol_view,
        all_in_total=str(all_in_total),
        carry_total=str(carry_total),
        hold_previews=previews,
        signed=True,
        source_account_id="alex",
        epoch=0,
    )
    for kind, pid, purpose, scope in (
        (ActionKind.PUBLISH, "r3-pub-i2-forged", "openstay:discover", ["openstay:region_coarse"]),
        (ActionKind.QUOTE_OFFER, "r3-quote-i2-forged", "openstay:quote", ["openstay:terms_summary"]),
    ):
        assert (
            cluster.alex.app_client.submit_draft(
                DraftIntentRequest(
                    proposal_id=pid,
                    action_kind=kind,
                    recipient_authority_id="sam",
                    purpose=purpose,
                    data_scope=scope,
                    proposed_params=DraftProposedParams(term_cid=pinned_bad.term_cid),
                    expires_at="200",
                ),
                idempotency_key=pid,
            ).decision
            is Decision.ALLOW
        )
    acc = cluster.sam.app_client.submit_draft(
        DraftIntentRequest(
            proposal_id="r3-i2-acc-bad",
            action_kind=ActionKind.QUOTE_ACCEPT,
            recipient_authority_id="alex",
            purpose="openstay:book",
            data_scope=["openstay:terms_summary"],
            proposed_params=DraftProposedParams(term_cid=pinned_bad.term_cid),
            expires_at="200",
        ),
        idempotency_key="r3-i2-acc-bad",
    )
    assert acc.decision is Decision.ALLOW

    signer_before = cluster.sam.delegate_sign_count()
    pay_bad = cluster.sam.app_client.submit_draft(
        DraftIntentRequest(
            proposal_id="r3-i2-pay-bad",
            action_kind=ActionKind.PAY_HOLD,
            recipient_authority_id="alex",
            purpose="openstay:book",
            data_scope=["openstay:terms_summary"],
            proposed_params=DraftProposedParams(term_cid=pinned_bad.term_cid),
            expires_at="200",
        ),
        idempotency_key="r3-i2-pay-bad",
    )
    assert pay_bad.decision is Decision.DENY
    assert ReasonCode.RECIPIENT_NOT_ALLOWED in pay_bad.reason_codes
    assert pay_bad.signer_invoked is False
    assert cluster.sam.delegate_sign_count() == signer_before


def test_r3_item2_budget_reservation_persists_term_cid_blocks_double_funding(cluster: NodeTestCluster) -> None:
    """Ledger: FakeLedgerSequencer. Persisted budget_reservation.term_cid blocks double-funding after restart."""
    cluster.ensure_alex_provider_mandate()
    cluster.ensure_sam_buyer_mandate()
    pinned = _pin_and_quote_terms(cluster, suffix="i2-double")
    assert (
        cluster.sam.app_client.submit_draft(
            DraftIntentRequest(
                proposal_id="r3-i2-dbl-acc",
                action_kind=ActionKind.QUOTE_ACCEPT,
                recipient_authority_id="alex",
                purpose="openstay:book",
                data_scope=["openstay:terms_summary"],
                proposed_params=DraftProposedParams(term_cid=pinned.term_cid),
                expires_at="200",
            ),
            idempotency_key="r3-i2-dbl-acc",
        ).decision
        is Decision.ALLOW
    )
    pay1 = cluster.sam.app_client.submit_draft(
        DraftIntentRequest(
            proposal_id="r3-i2-dbl-pay1",
            action_kind=ActionKind.PAY_HOLD,
            recipient_authority_id="alex",
            purpose="openstay:book",
            data_scope=["openstay:terms_summary"],
            proposed_params=DraftProposedParams(term_cid=pinned.term_cid),
            expires_at="200",
        ),
        idempotency_key="r3-i2-dbl-pay1",
    )
    assert pay1.decision is Decision.ALLOW
    assert pay1.stage is Stage.CONFIRMED

    # Restart Sam on the same SQLite directory to verify term_cid survives reload!
    cluster.restart_node("sam")
    signer_before = cluster.sam.delegate_sign_count()
    pay2 = cluster.sam.app_client.submit_draft(
        DraftIntentRequest(
            proposal_id="r3-i2-dbl-pay2",
            action_kind=ActionKind.PAY_HOLD,
            recipient_authority_id="alex",
            purpose="openstay:book",
            data_scope=["openstay:terms_summary"],
            proposed_params=DraftProposedParams(term_cid=pinned.term_cid),
            expires_at="200",
        ),
        idempotency_key="r3-i2-dbl-pay2",
    )
    assert pay2.decision is Decision.DENY
    assert ReasonCode.NONCE_REPLAY in pay2.reason_codes
    assert pay2.signer_invoked is False
    assert cluster.sam.delegate_sign_count() == signer_before


def test_r3_item2_root_mandate_delegate_key_id_and_per_action_limits(cluster: NodeTestCluster) -> None:
    """Ledger: FakeLedgerSequencer. Root mandate carries runtime delegate_key_id and enforces per_action_limits."""
    cluster.ensure_alex_provider_mandate()
    req = cluster.sam.app_client.request_mandate(
        MandateRequestInput(
            allowed_actions=[
                ActionKind.DISCOVER,
                ActionKind.QUOTE_ACCEPT,
                ActionKind.PAY_HOLD,
                ActionKind.OBSERVE,
            ],
            recipient_rules=["alex"],
            purpose_rules=["openstay:discover", "openstay:quote", "openstay:book"],
            data_scope=["openstay:region_coarse", "openstay:terms_summary"],
            per_asset_limits=[AssetLimitView(asset_id=FIXTURE_ASSET_ID, max_amount="600000000")],
            fee_limits=[],
            per_action_limits=[
                ActionLimitView(
                    action_kind=ActionKind.PAY_HOLD,
                    asset_id=FIXTURE_ASSET_ID,
                    max_amount="100000000",
                )
            ],
            window_epochs="240",
            expires_at="240",
        ),
        idempotency_key="r3-i2-mandate-caps",
    )
    ack = cluster.approve_on_console(cluster.sam, req.approval.approval_request_digest)
    assert ack.outcome == "APPROVED"

    expected_dkid = cluster.genesis.runtimes["sam"].delegate_key_id
    assert expected_dkid is not None
    mandates = cluster.sam.engine.store.list_mandates()
    assert len(mandates) == 1
    body = mandates[0]["body"]
    assert body.get("delegate_key_id") == expected_dkid
    assert body["delegate_id"] == expected_dkid.removeprefix("s512:")
    assert body.get("per_action_limits") == [
        {"action_kind": "PAY_HOLD", "asset_id": FIXTURE_ASSET_ID, "max_amount": "100000000"}
    ]
    principal = cluster.sam.app_client.get_principal()
    assert len(principal.mandates) == 1
    assert len(principal.mandates[0].per_action_limits) == 1
    assert principal.mandates[0].per_action_limits[0].max_amount == "100000000"

    pinned = _pin_and_quote_terms(cluster, suffix="i2-caps")
    assert (
        cluster.sam.app_client.submit_draft(
            DraftIntentRequest(
                proposal_id="r3-i2-caps-acc",
                action_kind=ActionKind.QUOTE_ACCEPT,
                recipient_authority_id="alex",
                purpose="openstay:book",
                data_scope=["openstay:terms_summary"],
                proposed_params=DraftProposedParams(term_cid=pinned.term_cid),
                expires_at="200",
            ),
            idempotency_key="r3-i2-caps-acc",
        ).decision
        is Decision.ALLOW
    )
    signer_before = cluster.sam.delegate_sign_count()
    pay = cluster.sam.app_client.submit_draft(
        DraftIntentRequest(
            proposal_id="r3-i2-caps-pay",
            action_kind=ActionKind.PAY_HOLD,
            recipient_authority_id="alex",
            purpose="openstay:book",
            data_scope=["openstay:terms_summary"],
            proposed_params=DraftProposedParams(term_cid=pinned.term_cid),
            expires_at="200",
        ),
        idempotency_key="r3-i2-caps-pay",
    )
    assert pay.decision is Decision.DENY
    assert ReasonCode.BUDGET_EXCEEDED in pay.reason_codes
    assert pay.signer_invoked is False
    assert cluster.sam.delegate_sign_count() == signer_before


def test_r3_item3_mandate_registered_with_ledger_and_unregistered_refused(cluster: NodeTestCluster) -> None:
    """Ledger: FakeLedgerSequencer. Approved mandate registers on ledger; unregistered mandate refuses dispatch."""
    cluster.ensure_alex_provider_mandate()
    # 1. Inject ledger REJECTED on mandate registration -> stored as UNREGISTERED/REJECTED; dispatch refused!
    req1 = cluster.sam.app_client.request_mandate(
        MandateRequestInput(
            allowed_actions=[ActionKind.DISCOVER],
            recipient_rules=["alex"],
            purpose_rules=["openstay:discover"],
            data_scope=["openstay:region_coarse"],
            per_asset_limits=[AssetLimitView(asset_id=FIXTURE_ASSET_ID, max_amount="100000000")],
            fee_limits=[],
            window_epochs="240",
            expires_at="240",
        ),
        idempotency_key="r3-i3-m1",
    )
    cluster.ledger_backend.inject_next_op_status = "REJECTED"
    cluster.ledger_backend.inject_next_op_reasons = [ReasonCode.EVIDENCE_SIGNATURE_INVALID]
    ack1 = cluster.approve_on_console(cluster.sam, req1.approval.approval_request_digest)
    assert ack1.outcome == "APPROVED"

    m_rows = cluster.sam.engine.store.list_mandates()
    assert len(m_rows) == 1
    assert m_rows[0]["ledger_registered"] is False
    assert m_rows[0]["ledger_registration_status"] == "REJECTED"

    signer_before = cluster.sam.delegate_sign_count()
    refused = cluster.sam.app_client.submit_draft(
        DraftIntentRequest(
            proposal_id="r3-i3-unreg-disc",
            action_kind=ActionKind.DISCOVER,
            recipient_authority_id="alex",
            purpose="openstay:discover",
            data_scope=["openstay:region_coarse"],
            proposed_params=DraftProposedParams(),
            expires_at="200",
        ),
        idempotency_key="r3-i3-unreg-disc",
    )
    assert refused.decision is not Decision.ALLOW
    assert refused.signer_invoked is False
    assert cluster.sam.delegate_sign_count() == signer_before

    # 2. Normal approval registers mandate on ledger -> ledger_registered=True -> dispatch succeeds!
    req2 = cluster.sam.app_client.request_mandate(
        MandateRequestInput(
            allowed_actions=[ActionKind.DISCOVER],
            recipient_rules=["alex"],
            purpose_rules=["openstay:discover"],
            data_scope=["openstay:region_coarse"],
            per_asset_limits=[AssetLimitView(asset_id=FIXTURE_ASSET_ID, max_amount="100000000")],
            fee_limits=[],
            window_epochs="240",
            expires_at="240",
        ),
        idempotency_key="r3-i3-m2",
    )
    ack2 = cluster.approve_on_console(cluster.sam, req2.approval.approval_request_digest)
    assert ack2.outcome == "APPROVED"
    m_rows2 = [m for m in cluster.sam.engine.store.list_mandates() if m["ledger_registered"]]
    assert len(m_rows2) == 1
    assert m_rows2[0]["ledger_registration_status"] == "FINAL"
    assert m_rows2[0]["mandate_digest"] in cluster.ledger_backend.registered_mandates

    ok = cluster.sam.app_client.submit_draft(
        DraftIntentRequest(
            proposal_id="r3-i3-reg-disc",
            action_kind=ActionKind.DISCOVER,
            recipient_authority_id="alex",
            purpose="openstay:discover",
            data_scope=["openstay:region_coarse"],
            proposed_params=DraftProposedParams(),
            expires_at="200",
        ),
        idempotency_key="r3-i3-reg-disc",
    )
    assert ok.decision is Decision.ALLOW
    assert ok.stage is Stage.CONFIRMED


def test_r3_item3_mandate_registration_on_inprocess_ledger(fresh_real_cluster: NodeTestCluster) -> None:
    """Ledger: InProcessLedger. Verifies Ruling 18 + Ruling 21: auth.mandate registration answers FINAL."""
    req = fresh_real_cluster.sam.app_client.request_mandate(
        MandateRequestInput(
            allowed_actions=[ActionKind.DISCOVER],
            recipient_rules=["alex"],
            purpose_rules=["openstay:discover"],
            data_scope=["openstay:region_coarse"],
            per_asset_limits=[AssetLimitView(asset_id=FIXTURE_ASSET_ID, max_amount="100000000")],
            fee_limits=[],
            window_epochs="240",
            expires_at="240",
        ),
        idempotency_key="r3-i3-inproc",
    )
    fresh_real_cluster.approve_on_console(fresh_real_cluster.sam, req.approval.approval_request_digest)
    m_rows = fresh_real_cluster.sam.engine.store.list_mandates()
    assert len(m_rows) == 1
    assert m_rows[0]["ledger_registered"] is True
    assert m_rows[0]["ledger_registration_status"] == "FINAL"


def test_r3_item4_reconcile_three_verdict_and_real_deny_edge(cluster: NodeTestCluster) -> None:
    """Ledger: FakeLedgerSequencer. Reconcile uses wwap.reconcile (UNRESOLVED, REJECTION->OpEvent.DENY, FINAL)."""
    # Verify LEDGER_REJECTED workaround string is removed from gate_runner.py
    src = Path(gate_runner_mod.__file__).read_text(encoding="utf-8")
    assert "LEDGER_REJECTED" not in src

    cluster.ensure_alex_provider_mandate()
    cluster.ensure_sam_buyer_mandate()
    pinned = _pin_and_quote_terms(cluster, suffix="i4-rec")
    assert (
        cluster.sam.app_client.submit_draft(
            DraftIntentRequest(
                proposal_id="r3-i4-acc",
                action_kind=ActionKind.QUOTE_ACCEPT,
                recipient_authority_id="alex",
                purpose="openstay:book",
                data_scope=["openstay:terms_summary"],
                proposed_params=DraftProposedParams(term_cid=pinned.term_cid),
                expires_at="200",
            ),
            idempotency_key="r3-i4-acc",
        ).decision
        is Decision.ALLOW
    )
    # 1. ACCEPTED (non-final) -> UNKNOWN; reconcile UNRESOLVED keeps UNKNOWN; then REJECTED -> DENIED via DENY edge!
    cluster.ledger_backend.inject_next_op_status = "ACCEPTED"
    pay = cluster.sam.app_client.submit_draft(
        DraftIntentRequest(
            proposal_id="r3-i4-pay",
            action_kind=ActionKind.PAY_HOLD,
            recipient_authority_id="alex",
            purpose="openstay:book",
            data_scope=["openstay:terms_summary"],
            proposed_params=DraftProposedParams(term_cid=pinned.term_cid),
            expires_at="200",
        ),
        idempotency_key="r3-i4-pay",
    )
    assert pay.stage is Stage.UNKNOWN
    rec_pending = cluster.sam.app_client.reconcile_operation(pay.operation_id, idempotency_key="r3-i4-rec1")
    assert rec_pending.stage is Stage.UNKNOWN

    # Transition ledger op record to REJECTED -> reconcile transitions UNKNOWN -> DENIED via real OpEvent.DENY!
    cluster.ledger_backend._operations[pay.operation_id]["status"] = "REJECTED"
    cluster.ledger_backend._operations[pay.operation_id]["stage"] = Stage.DENIED
    cluster.ledger_backend._operations[pay.operation_id]["reason_codes"] = [ReasonCode.BUDGET_EXCEEDED]
    rec_denied = cluster.sam.app_client.reconcile_operation(pay.operation_id, idempotency_key="r3-i4-rec2")
    assert rec_denied.stage is Stage.DENIED
    assert rec_denied.decision is Decision.DENY
    assert ReasonCode.BUDGET_EXCEEDED in rec_denied.reason_codes
    history = cluster.sam.engine.store.get_operation_history(pay.operation_id)
    assert any(h["event_name"] == "DENY" and h["to_stage"] == Stage.DENIED.value for h in history)
    budgets = cluster.sam.app_client.get_principal().budgets
    assert budgets[0].held_amount == "0"
    assert budgets[0].remaining_amount == "600000000"


def test_r3_item4_border_verify_cosigned_enforces_epoch_audience_slots_and_replay(cluster: NodeTestCluster) -> None:
    """Ledger: FakeLedgerSequencer. Border verify_cosigned verifies Ruling-19 ledger-addressed pairs and rejects bad slots/verifier."""
    from wwaa_core.wwap import MemoryNonceStore, verify_cosigned

    cluster.ensure_alex_provider_mandate()
    cluster.ensure_sam_buyer_mandate()
    pinned = _pin_and_quote_terms(cluster, suffix="i4-cosign")
    slot = pinned.protocol_terms.observation_slots[0]

    assert hasattr(cluster.alex.engine.border, "_verify_cosigned_observation")

    sam_status = cluster.ledger_backend.get_account_status("sam")
    alex_status = cluster.ledger_backend.get_account_status("alex")
    # Pin terms on Sam via QUOTE_ACCEPT before OBSERVE.
    acc = cluster.sam.app_client.submit_draft(
        DraftIntentRequest(
            proposal_id="r3-i4-cosign-acc",
            action_kind=ActionKind.QUOTE_ACCEPT,
            recipient_authority_id="alex",
            purpose="openstay:book",
            data_scope=["openstay:terms_summary"],
            proposed_params=DraftProposedParams(term_cid=pinned.term_cid),
            expires_at="200",
        ),
        idempotency_key="r3-i4-cosign-acc",
    )
    assert acc.decision is Decision.ALLOW
    # Build real obs.statement envelopes from Sam and Alex via their real nodes (Ruling 19: audience == ledger).
    obs_sam = cluster.sam.app_client.submit_draft(
        DraftIntentRequest(
            proposal_id="r3-i4-obs-sam",
            action_kind=ActionKind.OBSERVE,
            recipient_authority_id="alex",
            purpose="openstay:checkout",
            data_scope=["openstay:terms_summary"],
            proposed_params=DraftProposedParams(term_cid=pinned.term_cid),
            expires_at="200",
        ),
        idempotency_key="r3-i4-obs-sam",
    )
    obs_alex = cluster.alex.app_client.submit_draft(
        DraftIntentRequest(
            proposal_id="r3-i4-obs-alex",
            action_kind=ActionKind.OBSERVE,
            recipient_authority_id="sam",
            purpose="openstay:checkout",
            data_scope=["openstay:terms_summary"],
            proposed_params=DraftProposedParams(term_cid=pinned.term_cid),
            expires_at="200",
        ),
        idempotency_key="r3-i4-obs-alex",
    )
    assert obs_sam.decision is Decision.ALLOW
    assert obs_alex.decision is Decision.ALLOW

    sam_op = cluster.sam.engine.store.get_operation(obs_sam.operation_id)
    alex_op = cluster.alex.engine.store.get_operation(obs_alex.operation_id)
    assert sam_op is not None and alex_op is not None
    sam_sig = sam_op["dispatched_envelope"]["att"][0]
    alex_sig = alex_op["dispatched_envelope"]["att"][0]
    stmt = sam_op["dispatched_envelope"]["payload"]
    # Ruling 19: both parties signed with audience == genesis.ledger_issuer(), so verify_cosigned succeeds!
    res = cluster.alex.engine.border._verify_cosigned_observation(
        statement=stmt,
        sig_blocks=[sam_sig, alex_sig],
        slot=slot,
        expected_key_ids=(sam_sig["key_id"], alex_sig["key_id"]),
        keys={**sam_status.keys, **alex_status.keys},
        ledger_epoch=10,
        declared_slots=tuple(pinned.protocol_terms.observation_slots),
    )
    assert res.ok is True

    # Also verify verify_cosigned rejects an undeclared slot and rejects wrong verifier_id cleanly.
    cosigned_wire = validate(
        "obs.cosigned",
        {"schema": "wwaa-poc/obs.cosigned/1", "statement": stmt, "att": [sam_sig, alex_sig]},
    )
    res_bad_slot = verify_cosigned(
        cosigned_wire,
        slot="undeclared:slot",
        expected_key_ids=(sam_sig["key_id"], alex_sig["key_id"]),
        keys={**sam_status.keys, **alex_status.keys},
        ledger_epoch=10,
        verifier_id=cluster.genesis.ledger_issuer(),
        nonce_store=MemoryNonceStore(),
        declared_slots=tuple(pinned.protocol_terms.observation_slots),
    )
    assert res_bad_slot.ok is False
    res_bad_aud = verify_cosigned(
        cosigned_wire,
        slot=slot,
        expected_key_ids=(sam_sig["key_id"], alex_sig["key_id"]),
        keys={**sam_status.keys, **alex_status.keys},
        ledger_epoch=10,
        verifier_id="alex",
        nonce_store=MemoryNonceStore(),
        declared_slots=tuple(pinned.protocol_terms.observation_slots),
    )
    assert res_bad_aud.ok is False
    assert res_bad_aud.reason_code is ReasonCode.RECIPIENT_NOT_ALLOWED


def test_r3_item5_spine_epoch_chain_head_and_owner_approval_to_signer(cluster: NodeTestCluster) -> None:
    """Ledger: FakeLedgerSequencer. SPINE uses ledger_epoch, anchors memory_chain_head in state_digest, forwards owner_approval."""
    cluster.advance_clock(12)
    head_before = cluster.sam.engine.memory_chain_head()
    digest_before = cluster.sam.engine.state_digest()

    schema = cluster.sam.app_client.register_app_schema(
        AppSchemaRegisterRequest(schema_document={"type": "object"}),
        idempotency_key="r3-i5-schema",
    )
    ep = cluster.sam.app_client._req(
        "POST",
        "/agent/v1/spine/episodes",
        json_body=EpisodeIngestRequest(
            object_id="r3-i5-proc",
            purpose="openstay:procedure",
            app_schema_cid=schema.app_schema_cid,
            payload={"rule": "confirm-before-publish", "epoch": 12},
        ).model_dump(mode="json"),
        idempotency_key="r3-i5-ep",
    )
    prop = cluster.sam.app_client.propose_promotion(
        PromotionProposalRequest(
            source_revision_digest=ep["revision_digest"],
            target_spine_class="PROCEDURES",
            target_object_id="r3-i5-proc",
        ),
        idempotency_key="r3-i5-prop",
    )
    assert prop.approval is not None
    ack = cluster.approve_on_console(cluster.sam, prop.approval.approval_request_digest)
    assert ack.outcome == "APPROVED"

    # Committed into PROCEDURES at ledger_epoch=12 and chain verifies cleanly!
    procs = cluster.sam.app_client.query_memory(memory_class="PROCEDURES", object_id="r3-i5-proc")
    assert len(procs.revisions) == 1
    assert procs.revisions[0].status == "PROMOTED"
    assert cluster.sam.engine.memory.spine.verify_chain().ok is True

    # memory_chain_head advanced AND state_digest changed to anchor it!
    head_after = cluster.sam.engine.memory_chain_head()
    assert head_after.position > head_before.position
    assert head_after.digest != head_before.digest
    assert cluster.sam.engine.state_digest() != digest_before


def test_r3_item6_promotion_card_none_and_denied_rights_minus_allowed(cluster: NodeTestCluster) -> None:
    """Ledger: FakeLedgerSequencer. PROMOTION_APPROVAL emits promotion_card=None; MANDATE denied_rights excludes allowed."""
    schema = cluster.sam.app_client.register_app_schema(
        AppSchemaRegisterRequest(schema_document={"type": "object"}),
        idempotency_key="r3-i6-schema",
    )
    # 1. PROMOTION_APPROVAL -> promotion_card is None & real OwnerConsoleService verifies card!
    ep = cluster.sam.app_client._req(
        "POST",
        "/agent/v1/spine/episodes",
        json_body=EpisodeIngestRequest(
            object_id="r3-i6-proc",
            purpose="openstay:procedure",
            app_schema_cid=schema.app_schema_cid,
            payload={"step": "check"},
        ).model_dump(mode="json"),
        idempotency_key="r3-i6-ep",
    )
    prop = cluster.sam.app_client.propose_promotion(
        PromotionProposalRequest(
            source_revision_digest=ep["revision_digest"],
            target_spine_class="PROCEDURES",
            target_object_id="r3-i6-proc",
        ),
        idempotency_key="r3-i6-prop",
    )
    assert prop.approval is not None
    promo_card_resp = cluster.sam.engine.get_approval_request_card(prop.approval.approval_request_digest)
    assert promo_card_resp.promotion_card is None

    # 2. MANDATE_ISSUE including AI_TRAINING (in DEFAULT_DENIED_RIGHTS_ACTIONS) -> excluded from denied_rights_actions!
    m_req = cluster.sam.app_client.request_mandate(
        MandateRequestInput(
            allowed_actions=[ActionKind.DISCOVER, ActionKind.AI_TRAINING],
            recipient_rules=["alex"],
            purpose_rules=["openstay:discover"],
            data_scope=["openstay:region_coarse"],
            per_asset_limits=[AssetLimitView(asset_id=FIXTURE_ASSET_ID, max_amount="100000000")],
            fee_limits=[],
            window_epochs="240",
            expires_at="240",
        ),
        idempotency_key="r3-i6-mandate",
    )
    m_card_resp = cluster.sam.engine.get_approval_request_card(m_req.approval.approval_request_digest)
    assert m_card_resp.mandate_card is not None
    assert ActionKind.AI_TRAINING not in m_card_resp.mandate_card.denied_rights_actions
    assert ActionKind.REDISTRIBUTE in m_card_resp.mandate_card.denied_rights_actions

    # Both cards verify cleanly through the real OwnerConsoleService!
    console = cluster.build_owner_console(with_sequencer=True)
    try:
        v_promo = console.fetch_verified_card(
            prop.approval.approval_request_digest,
            expected_owner="sam",
        )
        assert v_promo.kind == "PROMOTION_APPROVAL"
        v_mandate = console.fetch_verified_card(
            m_req.approval.approval_request_digest,
            expected_owner="sam",
        )
        assert v_mandate.kind == "MANDATE_ISSUE"
    finally:
        if console.sequencer_client is not None:
            console.sequencer_client.close()


def test_r3_item7_commerce_acceptance_omits_retired_digest_fields(real_cluster: NodeTestCluster) -> None:
    """Ledger: InProcessLedger. commerce.acceptance omits action_intent_digest, authorization_digest, dispatch_envelope_digest."""
    real_cluster.ensure_alex_provider_mandate()
    real_cluster.ensure_sam_buyer_mandate()
    pinned = _pin_and_quote_terms(real_cluster, suffix="i7")

    acc = real_cluster.sam.app_client.submit_draft(
        DraftIntentRequest(
            proposal_id="r3-i7-acc",
            action_kind=ActionKind.QUOTE_ACCEPT,
            recipient_authority_id="alex",
            purpose="openstay:book",
            data_scope=["openstay:terms_summary"],
            proposed_params=DraftProposedParams(term_cid=pinned.term_cid),
            expires_at="200",
        ),
        idempotency_key="r3-i7-acc",
    )
    assert acc.decision is Decision.ALLOW
    assert acc.stage is Stage.CONFIRMED
    op_row = real_cluster.sam.engine.store.get_operation(acc.operation_id)
    assert op_row is not None and op_row["dispatched_envelope"] is not None
    payload = op_row["dispatched_envelope"]["payload"]
    assert "action_intent_digest" not in payload
    assert "authorization_digest" not in payload
    assert "dispatch_envelope_digest" not in payload


def test_r3_item8_seeded_procedures_loaded_at_first_start_for_maya(
    tmp_path: Path,
    crypto_cluster: SessionCryptoCluster,
) -> None:
    """Ledger: none (first-start local genesis load). Maya loads seeded procedure with 0 blocks and 0 signatures."""
    genesis = load_genesis(crypto_cluster.genesis_128f_path)
    maya_signer = crypto_cluster.signers["maya-signer"]
    signed_before = int(maya_signer.client.get_stats(account_id="maya").stats["signed_count"])
    expected_seeded = genesis.seeded_procedures_for_account("maya")
    assert len(expected_seeded) == 1

    data_dir = tmp_path / "maya_data"
    tok_file = tmp_path / "maya_tok" / "app.token"
    cfg = AgentNodeConfig(
        runtime_id="maya",
        node_id="maya-node",
        account_id="maya",
        app_id="maya-app",
        genesis_path=crypto_cluster.genesis_128f_path,
        data_dir=data_dir,
        signer_sock_dir=maya_signer.socket_dir,
        ledger_url="http://ledger-sequencer:7200",
        console_origin="http://owner.localhost:8088",
        api_bind=parse_bind("127.0.0.1:8101", field_name="api_bind"),
        border_bind=parse_bind("127.0.0.1:7101", field_name="border_bind"),
        hooks_bind=parse_bind("127.0.0.1:9101", field_name="hooks_bind"),
        app_token_file=tok_file,
    )
    engine = AgentNodeEngine(config=cfg, genesis=genesis, signer_client=maya_signer.client)
    try:
        # 1. Seeded procedure is present in PROCEDURES with 0 signer calls and valid SPINE chain.
        assert int(maya_signer.client.get_stats(account_id="maya").stats["signed_count"]) == signed_before
        assert engine.memory.spine.verify_chain().ok is True
        q = engine.memory.query_spine(spine_class="PROCEDURES")
        assert len(q.revisions) == 1
        seeded_rev = q.revisions[0]
        assert seeded_rev.object_id == expected_seeded[0].revision_header["object_id"]
        assert seeded_rev.status == "GENESIS_SEEDED"
        assert seeded_rev.source_label == "genesis:seeded"
        bom = engine.memory.get_bom(expected_seeded[0].bom_revision_digest)
        assert bom.bom_revision_digest == expected_seeded[0].bom_revision_digest
    finally:
        engine.close()

    # 2. Restarting on the exact same data_dir is idempotent (no duplicate seeded procedure, 0 sigs).
    engine2 = AgentNodeEngine(config=cfg, genesis=genesis, signer_client=maya_signer.client)
    try:
        assert int(maya_signer.client.get_stats(account_id="maya").stats["signed_count"]) == signed_before
        q2 = engine2.memory.query_spine(spine_class="PROCEDURES")
        assert len(q2.revisions) == 1
        assert q2.revisions[0].object_id == expected_seeded[0].revision_header["object_id"]
    finally:
        engine2.close()


def test_r3_act1_end_to_end_and_ruling15_counters(cluster: NodeTestCluster) -> None:
    """Ledger: FakeLedgerSequencer. Act 1 golden numbers and 1-to-1 signer_accept == ALLOW counters per node."""
    cluster.ensure_alex_provider_mandate()
    cluster.ensure_sam_buyer_mandate()
    pinned = _pin_and_quote_terms(cluster, suffix="act1-r3")

    # Sam DISCOVER -> Alex QUOTE_ACCEPT -> PAY_HOLD (golden lock 500_391_598) -> Alex SEALED -> Sam OPEN -> OBSERVE pair.
    disc = cluster.sam.app_client.submit_draft(
        DraftIntentRequest(
            proposal_id="r3-act1-disc",
            action_kind=ActionKind.DISCOVER,
            recipient_authority_id="alex",
            purpose="openstay:discover",
            data_scope=["openstay:region_coarse"],
            proposed_params=DraftProposedParams(),
            expires_at="200",
        ),
        idempotency_key="r3-act1-disc",
    )
    assert disc.decision is Decision.ALLOW

    acc = cluster.sam.app_client.submit_draft(
        DraftIntentRequest(
            proposal_id="r3-act1-acc",
            action_kind=ActionKind.QUOTE_ACCEPT,
            recipient_authority_id="alex",
            purpose="openstay:book",
            data_scope=["openstay:terms_summary"],
            proposed_params=DraftProposedParams(term_cid=pinned.term_cid),
            expires_at="200",
        ),
        idempotency_key="r3-act1-acc",
    )
    assert acc.decision is Decision.ALLOW

    pay = cluster.sam.app_client.submit_draft(
        DraftIntentRequest(
            proposal_id="r3-act1-pay",
            action_kind=ActionKind.PAY_HOLD,
            recipient_authority_id="alex",
            purpose="openstay:book",
            data_scope=["openstay:terms_summary"],
            proposed_params=DraftProposedParams(term_cid=pinned.term_cid),
            expires_at="200",
        ),
        idempotency_key="r3-act1-pay",
    )
    assert pay.decision is Decision.ALLOW
    assert pay.stage is Stage.CONFIRMED
    holds = {h.hold_id: h for h in cluster.sam.app_client.list_holds().holds}
    assert parse_amount(holds["hold-act1-primary"].locked_amount) == 400_313_278
    assert parse_amount(holds["hold-act1-secondary"].locked_amount) == 100_078_320
    assert (
        parse_amount(holds["hold-act1-primary"].locked_amount)
        + parse_amount(holds["hold-act1-secondary"].locked_amount)
        == 500_391_598
    )

    sealed = cluster.alex.app_client.create_sealed(
        SealedCreateRequest(
            recipient_authority_id="sam",
            term_cid=pinned.term_cid,
            valid_not_before="0",
            valid_expires_at="168",
            plaintext=dict(ACT1_SEALED_PLAINTEXT),
        ),
        idempotency_key="r3-act1-sealed",
    )
    assert sealed.decision is Decision.ALLOW
    assert sealed.sealed_id is not None
    opened = cluster.sam.app_client.open_sealed(
        sealed.sealed_id,
        purpose="openstay:checkin_code",
        idempotency_key="r3-act1-open",
    )
    assert opened.plaintext == ACT1_SEALED_PLAINTEXT

    cluster.advance_clock(72)
    obs_sam = cluster.sam.app_client.submit_draft(
        DraftIntentRequest(
            proposal_id="r3-act1-obs-sam",
            action_kind=ActionKind.OBSERVE,
            recipient_authority_id="alex",
            purpose="openstay:checkout",
            data_scope=["openstay:terms_summary"],
            proposed_params=DraftProposedParams(term_cid=pinned.term_cid),
            expires_at="200",
        ),
        idempotency_key="r3-act1-obs-sam",
    )
    obs_alex = cluster.alex.app_client.submit_draft(
        DraftIntentRequest(
            proposal_id="r3-act1-obs-alex",
            action_kind=ActionKind.OBSERVE,
            recipient_authority_id="sam",
            purpose="openstay:checkout",
            data_scope=["openstay:terms_summary"],
            proposed_params=DraftProposedParams(term_cid=pinned.term_cid),
            expires_at="200",
        ),
        idempotency_key="r3-act1-obs-alex",
    )
    assert obs_sam.decision is Decision.ALLOW
    assert obs_alex.decision is Decision.ALLOW
    # Ruling 19 + LedgerOpRequest.evidence: co-signed observation settles primary hold with 0 extra delegate sigs!
    holds_after_obs = {h.hold_id: h for h in cluster.sam.app_client.list_holds().holds}
    assert holds_after_obs["hold-act1-primary"].state == "SETTLED"
    assert holds_after_obs["hold-act1-secondary"].state == "OPEN"

    # +24h (total +96h) -> Alex releases secondary hold via gated HOLD_RELEASE draft (never on read!).
    cluster.advance_clock(24)
    rel = cluster.alex.app_client.submit_draft(
        DraftIntentRequest(
            proposal_id="r3-act1-release-sec",
            action_kind=ActionKind.HOLD_RELEASE,
            recipient_authority_id="sam",
            purpose="openstay:checkout",
            data_scope=["openstay:terms_summary"],
            proposed_params=DraftProposedParams(term_cid=pinned.term_cid),
            expires_at="200",
        ),
        idempotency_key="r3-act1-release-sec",
    )
    assert rel.decision is Decision.ALLOW
    assert rel.stage is Stage.CONFIRMED
    holds_after_rel = {h.hold_id: h for h in cluster.sam.app_client.list_holds().holds}
    assert holds_after_rel["hold-act1-secondary"].state == "RELEASED"

    # Ruling 15: exact 1-to-1 signer_accept_count == allow_decision_count on both nodes!
    # Sam: DISCOVER, QUOTE_ACCEPT, PAY_HOLD, OBSERVE -> 4
    # Alex: PUBLISH, QUOTE_OFFER, DELIVER_SEALED, OBSERVE, HOLD_RELEASE -> 5
    assert cluster.sam.engine.allow_decision_count == 4
    assert cluster.sam.engine.signer_accept_count == 4
    assert cluster.alex.engine.allow_decision_count == 5
    assert cluster.alex.engine.signer_accept_count == 5
    for node in (cluster.sam, cluster.alex):
        flow = node.inspect_client.get_inspect_flow(limit=200)
        assert int(flow.signer_accept_count) == node.engine.allow_decision_count

"""Round 2 reproduction tests: durable write-before-sign [14, 15, 16, 21] and one-draft-one-op [13, 23].

Includes crash-restart-retry tests at all three crash points:
after decision, after signature, and after send.
"""

from __future__ import annotations

import copy
from typing import Any

import pytest
from wwaa_core.actions import ActionKind
from wwaa_core.errors import Decision, ReasonCode, Stage
from wwaa_core.types.signing import SignerResult
from wwaa_services.agent_node.api_contract import (
    AppSchemaRegisterRequest,
    AppTermsObject,
    DraftIntentRequest,
    DraftProposedParams,
    ProtocolTermsInput,
    SealedCreateRequest,
    TermsDraftRequest,
)
from wwaa_services.isolated_signer.client import SignerCallResult
from wwaa_services.ledger_node.contract import LedgerClientError

from tests.protocol.node.conftest import NodeTestCluster
from tests.stubnode.act1 import (
    ACT1_DEFAULT_APP_TERMS,
    ACT1_SEALED_PLAINTEXT,
)


def _setup_terms_and_accept(cluster: NodeTestCluster, *, suffix: str) -> str:
    cluster.ensure_alex_provider_mandate()
    cluster.ensure_sam_buyer_mandate()
    schema = cluster.alex.app_client.register_app_schema(
        AppSchemaRegisterRequest(schema_document={"type": "object"}),
        idempotency_key=f"dur-schema-{suffix}",
    )
    app_terms = copy.deepcopy(ACT1_DEFAULT_APP_TERMS)
    app_terms["app_schema_cid"] = schema.app_schema_cid
    proto = cluster.alex.app_client.registered_act1_terms()
    if cluster.genesis.initial_bond_terms:
        proto["bond_ref"] = next(iter(cluster.genesis.initial_bond_terms))
    pinned = cluster.alex.app_client.submit_terms_draft(
        TermsDraftRequest(
            protocol_terms=ProtocolTermsInput.model_validate(proto),
            app_terms=AppTermsObject.model_validate(app_terms),
        ),
        idempotency_key=f"dur-terms-{suffix}",
    )
    assert (
        cluster.alex.app_client.submit_draft(
            DraftIntentRequest(
                proposal_id=f"dur-pub-{suffix}",
                action_kind=ActionKind.PUBLISH,
                recipient_authority_id="sam",
                purpose="openstay:discover",
                data_scope=["openstay:region_coarse"],
                proposed_params=DraftProposedParams(term_cid=pinned.term_cid),
                expires_at="200",
            ),
            idempotency_key=f"dur-pub-{suffix}",
        ).decision
        is Decision.ALLOW
    )
    assert (
        cluster.alex.app_client.submit_draft(
            DraftIntentRequest(
                proposal_id=f"dur-quote-{suffix}",
                action_kind=ActionKind.QUOTE_OFFER,
                recipient_authority_id="sam",
                purpose="openstay:quote",
                data_scope=["openstay:terms_summary"],
                proposed_params=DraftProposedParams(term_cid=pinned.term_cid),
                expires_at="200",
            ),
            idempotency_key=f"dur-quote-{suffix}",
        ).decision
        is Decision.ALLOW
    )
    assert (
        cluster.sam.app_client.submit_draft(
            DraftIntentRequest(
                proposal_id=f"dur-acc-{suffix}",
                action_kind=ActionKind.QUOTE_ACCEPT,
                recipient_authority_id="alex",
                purpose="openstay:book",
                data_scope=["openstay:terms_summary"],
                proposed_params=DraftProposedParams(term_cid=pinned.term_cid),
                expires_at="200",
            ),
            idempotency_key=f"dur-acc-{suffix}",
        ).decision
        is Decision.ALLOW
    )
    return pinned.term_cid


def test_r2_f13_same_draft_new_idem_key_single_op_and_sig(real_cluster: NodeTestCluster) -> None:
    """Ledger: InProcessLedger. Same draft under a second Idempotency-Key returns stored op with 0 extra sigs."""
    real_cluster.ensure_alex_provider_mandate()
    real_cluster.ensure_sam_buyer_mandate()
    draft = DraftIntentRequest(
        proposal_id="f13-same-draft",
        action_kind=ActionKind.DISCOVER,
        recipient_authority_id="alex",
        purpose="openstay:discover",
        data_scope=["openstay:region_coarse"],
        proposed_params=DraftProposedParams(),
        expires_at="200",
    )
    first = real_cluster.sam.app_client.submit_draft(draft, idempotency_key="f13-key-1")
    assert first.decision is Decision.ALLOW
    signer_after_first = int(real_cluster.sam.signer_stats()["signed_count"])
    allows_after_first = real_cluster.sam.engine.allow_decision_count

    # Replay the EXACT same draft with a DIFFERENT Idempotency-Key!
    second = real_cluster.sam.app_client.submit_draft(draft, idempotency_key="f13-key-2")
    assert second.operation_id == first.operation_id
    assert second.stage == first.stage
    assert int(real_cluster.sam.signer_stats()["signed_count"]) == signer_after_first
    assert real_cluster.sam.engine.allow_decision_count == allows_after_first


def test_r2_f14_crash_after_decision_restart_retry(fresh_real_cluster: NodeTestCluster) -> None:
    """Ledger: InProcessLedger. Crash right after gate ALLOW+reservation (before signer) -> restart+retry signs ONCE."""
    real_cluster = fresh_real_cluster
    term_cid = _setup_terms_and_accept(real_cluster, suffix="crash-dec")
    draft = DraftIntentRequest(
        proposal_id="f14-crash-dec",
        action_kind=ActionKind.PAY_HOLD,
        recipient_authority_id="alex",
        purpose="openstay:book",
        data_scope=["openstay:terms_summary"],
        proposed_params=DraftProposedParams(term_cid=term_cid),
        expires_at="200",
    )

    class _SimulatedCrash(RuntimeError):
        pass

    signer_before = real_cluster.sam.delegate_sign_count()
    real_sign = real_cluster.sam.engine.signer.sign_gated_send

    def _crash_before_sign(*args: Any, **kwargs: Any) -> Any:
        raise _SimulatedCrash("simulated power loss after decision before signing")

    real_cluster.sam.engine.signer.sign_gated_send = _crash_before_sign  # type: ignore[method-assign]
    with pytest.raises(_SimulatedCrash):
        real_cluster.sam.engine.submit_draft(
            real_cluster.sam.engine.authenticate_app(real_cluster.sam.app_token),  # type: ignore[arg-type]
            draft,
            idempotency_key="f14-crash-dec-1",
        )
    real_cluster.sam.engine.signer.sign_gated_send = real_sign  # type: ignore[method-assign]

    # Operation MUST already be persisted in SQLite BEFORE signer was called!
    ops_before_restart = real_cluster.sam.engine.store.list_operations(limit=50)
    pay_ops = [o for o in ops_before_restart if o["proposal_id"] == "f14-crash-dec"]
    assert len(pay_ops) == 1
    assert pay_ops[0]["stage"] == Stage.RESERVED.value
    assert pay_ops[0]["budget_reservation"] is not None
    assert real_cluster.sam.delegate_sign_count() == signer_before

    # Restart Sam on the exact same data_dir and retry -> completes with EXACTLY 1 signature & 1 reservation!
    real_cluster.restart_node("sam")
    retried = real_cluster.sam.app_client.submit_draft(draft, idempotency_key="f14-crash-dec-1")
    assert retried.stage is Stage.CONFIRMED
    assert retried.operation_id == pay_ops[0]["operation_id"]
    assert real_cluster.sam.delegate_sign_count() - signer_before == 1
    assert real_cluster.sam.engine.signer_accept_count == real_cluster.sam.engine.allow_decision_count


def test_r2_f14_crash_after_sign_restart_retry(fresh_real_cluster: NodeTestCluster) -> None:
    """Ledger: InProcessLedger. Crash right after signer returns (before dispatch) -> restart+retry never re-signs."""
    real_cluster = fresh_real_cluster
    term_cid = _setup_terms_and_accept(real_cluster, suffix="crash-sig")
    draft = DraftIntentRequest(
        proposal_id="f14-crash-sig",
        action_kind=ActionKind.PAY_HOLD,
        recipient_authority_id="alex",
        purpose="openstay:book",
        data_scope=["openstay:terms_summary"],
        proposed_params=DraftProposedParams(term_cid=term_cid),
        expires_at="200",
    )

    class _SimulatedCrash(RuntimeError):
        pass

    signer_before = real_cluster.sam.delegate_sign_count()

    def _crash_before_send(*args: Any, **kwargs: Any) -> Any:
        raise _SimulatedCrash("simulated power loss after signing before dispatch")

    real_cluster.sam.engine.gate_runner._dispatch_signed_envelope = _crash_before_send  # type: ignore[method-assign]
    with pytest.raises(_SimulatedCrash):
        real_cluster.sam.engine.submit_draft(
            real_cluster.sam.engine.authenticate_app(real_cluster.sam.app_token),  # type: ignore[arg-type]
            draft,
            idempotency_key="f14-crash-sig-1",
        )

    assert real_cluster.sam.delegate_sign_count() - signer_before == 1
    pay_ops = [
        o for o in real_cluster.sam.engine.store.list_operations(limit=50) if o["proposal_id"] == "f14-crash-sig"
    ]
    assert len(pay_ops) == 1
    assert pay_ops[0]["dispatched_envelope"] is not None
    op_id = pay_ops[0]["operation_id"]

    # A restart cannot prove whether the signed packet escaped. The duplicate
    # draft and both lookups must preserve its identity, bytes and exposure.
    real_cluster.restart_node("sam")
    retried = real_cluster.sam.app_client.submit_draft(draft, idempotency_key="f14-crash-sig-1")
    assert retried.operation_id == op_id and retried.stage is Stage.UNKNOWN
    for attempt in range(2):
        lookup = real_cluster.sam.app_client.reconcile_operation(
            op_id, idempotency_key=f"f14-crash-sig-rec-{attempt}",
        )
        assert lookup.stage is Stage.UNKNOWN
    with pytest.raises(LedgerClientError) as missing:
        real_cluster.ledger_client.get_ledger_operation(op_id, account_id="sam")
    assert missing.value.status_code == 404
    current = real_cluster.sam.engine.store.get_operation(op_id)
    assert current is not None and current["dispatched_envelope"] == pay_ops[0]["dispatched_envelope"]
    assert current["budget_reservation"] == pay_ops[0]["budget_reservation"]
    assert any(int(b.unknown_amount) > 0 for b in real_cluster.sam.app_client.get_principal().budgets)
    assert real_cluster.sam.delegate_sign_count() - signer_before == 1


def test_r2_f14_f16_crash_after_send_restart_retry(cluster: NodeTestCluster) -> None:
    """Ledger: FakeLedgerSequencer (drop-after-apply). Transport error after send -> UNKNOWN, restart+reconcile confirms with 0 extra sigs."""
    term_cid = _setup_terms_and_accept(cluster, suffix="crash-send")
    draft = DraftIntentRequest(
        proposal_id="f14-crash-send",
        action_kind=ActionKind.PAY_HOLD,
        recipient_authority_id="alex",
        purpose="openstay:book",
        data_scope=["openstay:terms_summary"],
        proposed_params=DraftProposedParams(term_cid=term_cid),
        expires_at="200",
    )

    signer_before = cluster.sam.delegate_sign_count()
    cluster.ledger_backend.drop_next_op_after_apply = True

    resp = cluster.sam.app_client.submit_draft(draft, idempotency_key="f14-crash-send-1")
    assert resp.stage is Stage.UNKNOWN
    assert resp.decision is Decision.INDETERMINATE
    assert ReasonCode.EFFECT_UNKNOWN in resp.reason_codes
    assert cluster.sam.delegate_sign_count() - signer_before == 1

    # Restart Sam on same data_dir -> reconcile finds the applied op on ledger with 0 extra signatures!
    cluster.restart_node("sam")
    reconciled = cluster.sam.app_client.reconcile_operation(
        resp.operation_id, idempotency_key="f14-crash-send-rec"
    )
    assert reconciled.stage is Stage.CONFIRMED
    assert reconciled.reconciled is True
    assert cluster.sam.delegate_sign_count() - signer_before == 1


def test_r2_f15_signer_refusal_releases_reservation(cluster: NodeTestCluster) -> None:
    """Ledger: FakeLedgerSequencer. Signer refusal releases budget reservation and caches idempotency response."""
    term_cid = _setup_terms_and_accept(cluster, suffix="f15")
    draft = DraftIntentRequest(
        proposal_id="f15-signer-refuse",
        action_kind=ActionKind.PAY_HOLD,
        recipient_authority_id="alex",
        purpose="openstay:book",
        data_scope=["openstay:terms_summary"],
        proposed_params=DraftProposedParams(term_cid=term_cid),
        expires_at="200",
    )

    real_sign = cluster.sam.engine.signer.sign_gated_send

    def _refuse_once(*args: Any, **kwargs: Any) -> SignerCallResult:
        return SignerCallResult(
            req_id="f15-refuse",
            result=SignerResult.REFUSED,
            code=ReasonCode.POLICY_EPOCH_SUPERSEDED,
            key_id=None,
            signature=None,
            audit_seq=0,
            shared_secret=None,
            public_key=None,
        )

    cluster.sam.engine.signer.sign_gated_send = _refuse_once  # type: ignore[method-assign]
    try:
        resp = cluster.sam.app_client.submit_draft(draft, idempotency_key="f15-refuse-1")
    finally:
        cluster.sam.engine.signer.sign_gated_send = real_sign  # type: ignore[method-assign]

    assert resp.decision is Decision.DENY
    assert resp.stage is Stage.DENIED
    # Budget reservation must be released (not permanently leaked)!
    budgets = cluster.sam.app_client.get_principal().budgets
    assert budgets[0].held_amount == "0"
    assert budgets[0].remaining_amount == "600000000"
    # Retrying with same Idempotency-Key returns the cached DENY without calling signer again!
    signer_before_retry = int(cluster.sam.signer_stats()["signed_count"])
    retry = cluster.sam.app_client.submit_draft(draft, idempotency_key="f15-refuse-1")
    assert retry.decision is Decision.DENY
    assert int(cluster.sam.signer_stats()["signed_count"]) == signer_before_retry


def test_r2_f21_sealed_durability_and_future_valid_interval(fresh_real_cluster: NodeTestCluster) -> None:
    """Ledger: InProcessLedger. Sealed delivery uses current ledger epoch for envelope ctx & persists op before dispatch."""
    real_cluster = fresh_real_cluster
    term_cid = _setup_terms_and_accept(real_cluster, suffix="f21")
    pay = real_cluster.sam.app_client.submit_draft(
        DraftIntentRequest(
            proposal_id="f21-pay",
            action_kind=ActionKind.PAY_HOLD,
            recipient_authority_id="alex",
            purpose="openstay:book",
            data_scope=["openstay:terms_summary"],
            proposed_params=DraftProposedParams(term_cid=term_cid),
            expires_at="200",
        ),
        idempotency_key="f21-pay",
    )
    assert pay.stage is Stage.CONFIRMED

    # Delivery valid_not_before is in the FUTURE ("48" while current ledger epoch is 0).
    # Envelope signed.context.not_before must use current ledger epoch (0), NOT 48!
    sealed = real_cluster.alex.app_client.create_sealed(
        SealedCreateRequest(
            recipient_authority_id="sam",
            term_cid=term_cid,
            valid_not_before="48",
            valid_expires_at="168",
            plaintext=dict(ACT1_SEALED_PLAINTEXT),
        ),
        idempotency_key="f21-sealed-future",
    )
    assert sealed.decision is Decision.ALLOW
    assert sealed.stage is Stage.CONFIRMED
    assert sealed.sealed_id is not None
    # Operation row must exist in Alex's operations table with dispatched_envelope saved!
    op_row = real_cluster.alex.engine.store.get_operation(sealed.operation_id)
    assert op_row is not None
    assert op_row["dispatched_envelope"] is not None
    # And Sam can open it cleanly!
    opened = real_cluster.sam.app_client.open_sealed(
        sealed.sealed_id, purpose="openstay:checkin_code", idempotency_key="f21-open"
    )
    assert opened.plaintext == ACT1_SEALED_PLAINTEXT


def test_r2_f23_save_operation_forbids_stage_regression(real_cluster: NodeTestCluster) -> None:
    """Ledger: InProcessLedger. NodeStore.save_operation refuses to regress a CONFIRMED op back to DRAFT/DENIED."""
    store = real_cluster.sam.engine.store
    op = {
        "operation_id": "op-f23-monotone",
        "original_operation_id": "op-f23-monotone",
        "proposal_id": "prop-f23",
        "action_kind": ActionKind.DISCOVER.value,
        "decision": Decision.ALLOW.value,
        "sub_state": None,
        "reason_codes": [],
        "stage": Stage.CONFIRMED.value,
        "action_intent_digest": "s512:" + ("11" * 64),
        "term_cid": None,
        "exposure": [],
        "receipts": [],
        "approval": None,
        "signer_invoked": True,
        "reconciled": False,
        "bom_revision_digest": None,
        "budget_reservation": None,
        "dispatched_envelope": {"schema": "wwaa-poc/wwap.envelope/1", "type": "route.interest"},
        "target_kind": "border_interest",
        "target_endpoint": "alex",
        "recorded_epoch": 0,
    }
    store.save_operation(op)
    regressed = dict(op)
    regressed["stage"] = Stage.DENIED.value
    regressed["decision"] = Decision.DENY.value
    regressed["dispatched_envelope"] = None
    with pytest.raises(ValueError):
        store.save_operation(regressed)
    stored = store.get_operation("op-f23-monotone")
    assert stored is not None
    assert stored["stage"] == Stage.CONFIRMED.value
    assert stored["dispatched_envelope"] is not None


def test_a_stored_operation_names_the_evaluation_that_was_signed(real_cluster: NodeTestCluster) -> None:
    """Ledger: InProcessLedger. A later evaluation replaces digest and epoch only until the envelope is stored."""
    store = real_cluster.sam.engine.store
    envelope = {"schema": "wwaa-poc/wwap.envelope/1", "type": "route.interest"}
    for stage, digit, epoch, signed in (
        (Stage.RESERVED, "1", 1, None), (Stage.DISPATCHED, "2", 2, envelope), (Stage.UNKNOWN, "3", 3, envelope),
    ):
        store.save_operation({
            "operation_id": "op-signed-digest", "original_operation_id": "op-signed-digest",
            "proposal_id": "prop-signed-digest", "action_kind": ActionKind.DISCOVER.value,
            "decision": Decision.ALLOW.value, "stage": stage.value, "action_intent_digest": "s512:" + digit * 128,
            "dispatched_envelope": signed, "recorded_epoch": epoch,
        })
    stored = store.get_operation("op-signed-digest")
    assert stored is not None and stored["stage"] == Stage.UNKNOWN.value
    assert (stored["action_intent_digest"], stored["recorded_epoch"]) == ("s512:" + "2" * 128, 2)

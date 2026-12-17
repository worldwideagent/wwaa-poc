"""Round 2 reproduction tests: single delegate-signer path [1, 5, 6, 10, 22] and ledger answers [3, 17, 18].

Each test documents whether it uses the real ``InProcessLedger`` (sequencer + 3 validators)
or the fault-injectable ``FakeLedgerSequencer``.
"""

from __future__ import annotations

import copy
from typing import Any

import pytest
from wwaa_core.actions import ActionKind
from wwaa_core.errors import Decision, ReasonCode, Stage, SubState
from wwaa_services.agent_node.api_contract import (
    AppSchemaRegisterRequest,
    AppTermsObject,
    DraftIntentRequest,
    DraftProposedParams,
    ProtocolTermsInput,
    TermsDraftRequest,
)
from wwaa_services.agent_node.hooks_contract import NodeFaultRequest

from tests.protocol.node.conftest import NodeTestCluster
from tests.stubnode.act1 import ACT1_DEFAULT_APP_TERMS, ACT1_DEFAULT_PROTOCOL_TERMS


def _pin_and_quote_act1_terms(cluster: NodeTestCluster, *, suffix: str) -> Any:
    schema = cluster.alex.app_client.register_app_schema(
        AppSchemaRegisterRequest(schema_document={"type": "object"}),
        idempotency_key=f"r2-schema-{suffix}",
    )
    app_terms = copy.deepcopy(ACT1_DEFAULT_APP_TERMS)
    app_terms["app_schema_cid"] = schema.app_schema_cid
    proto = copy.deepcopy(ACT1_DEFAULT_PROTOCOL_TERMS)
    # Set real posted bond_ref from genesis so real InProcessLedger accepts PAY_HOLD.
    if cluster.genesis.initial_bond_terms:
        proto["bond_ref"] = next(iter(cluster.genesis.initial_bond_terms))
    pinned = cluster.alex.app_client.submit_terms_draft(
        TermsDraftRequest(
            protocol_terms=ProtocolTermsInput.model_validate(proto),
            app_terms=AppTermsObject.model_validate(app_terms),
        ),
        idempotency_key=f"r2-terms-{suffix}",
    )
    pub = cluster.alex.app_client.submit_draft(
        DraftIntentRequest(
            proposal_id=f"r2-pub-{suffix}",
            action_kind=ActionKind.PUBLISH,
            recipient_authority_id="sam",
            purpose="openstay:discover",
            data_scope=["openstay:region_coarse"],
            proposed_params=DraftProposedParams(term_cid=pinned.term_cid),
            expires_at="200",
        ),
        idempotency_key=f"r2-pub-{suffix}",
    )
    assert pub.decision is Decision.ALLOW
    quote = cluster.alex.app_client.submit_draft(
        DraftIntentRequest(
            proposal_id=f"r2-quote-{suffix}",
            action_kind=ActionKind.QUOTE_OFFER,
            recipient_authority_id="sam",
            purpose="openstay:quote",
            data_scope=["openstay:terms_summary"],
            proposed_params=DraftProposedParams(term_cid=pinned.term_cid),
            expires_at="200",
        ),
        idempotency_key=f"r2-quote-{suffix}",
    )
    assert quote.decision is Decision.ALLOW
    return pinned


def _open_act1_holds(cluster: NodeTestCluster, term_cid: str, *, suffix: str) -> Any:
    acc = cluster.sam.app_client.submit_draft(
        DraftIntentRequest(
            proposal_id=f"r2-acc-{suffix}",
            action_kind=ActionKind.QUOTE_ACCEPT,
            recipient_authority_id="alex",
            purpose="openstay:book",
            data_scope=["openstay:terms_summary"],
            proposed_params=DraftProposedParams(term_cid=term_cid),
            expires_at="200",
        ),
        idempotency_key=f"r2-acc-{suffix}",
    )
    assert acc.decision is Decision.ALLOW
    pay = cluster.sam.app_client.submit_draft(
        DraftIntentRequest(
            proposal_id=f"r2-pay-{suffix}",
            action_kind=ActionKind.PAY_HOLD,
            recipient_authority_id="alex",
            purpose="openstay:book",
            data_scope=["openstay:terms_summary"],
            proposed_params=DraftProposedParams(term_cid=term_cid),
            expires_at="200",
        ),
        idempotency_key=f"r2-pay-{suffix}",
    )
    assert pay.decision is Decision.ALLOW
    return pay


@pytest.mark.xfail(strict=True, reason="NODE-REVIEW-1 findings #1, #10, #22")
def test_r2_f01_f10_f22_border_cosign_no_delegate_sign(cluster: NodeTestCluster) -> None:
    """Ledger: FakeLedgerSequencer. Co-signed observation settles via self-auth evidence with 0 extra delegate sigs."""
    cluster.ensure_alex_provider_mandate()
    cluster.ensure_sam_buyer_mandate()
    pinned = _pin_and_quote_act1_terms(cluster, suffix="f01")
    _open_act1_holds(cluster, pinned.term_cid, suffix="f01")

    cluster.advance_clock(72)
    alex_delegate_before = int(cluster.alex.signer_stats()["signed_count"])
    alex_allows_before = cluster.alex.engine.allow_decision_count
    alex_accepts_before = cluster.alex.engine.signer_accept_count

    obs_sam = cluster.sam.app_client.submit_draft(
        DraftIntentRequest(
            proposal_id="f01-obs-sam",
            action_kind=ActionKind.OBSERVE,
            recipient_authority_id="alex",
            purpose="openstay:checkout",
            data_scope=["openstay:terms_summary"],
            proposed_params=DraftProposedParams(term_cid=pinned.term_cid),
            expires_at="200",
        ),
        idempotency_key="f01-obs-sam",
    )
    assert obs_sam.decision is Decision.ALLOW
    obs_alex = cluster.alex.app_client.submit_draft(
        DraftIntentRequest(
            proposal_id="f01-obs-alex",
            action_kind=ActionKind.OBSERVE,
            recipient_authority_id="sam",
            purpose="openstay:checkout",
            data_scope=["openstay:terms_summary"],
            proposed_params=DraftProposedParams(term_cid=pinned.term_cid),
            expires_at="200",
        ),
        idempotency_key="f01-obs-alex",
    )
    assert obs_alex.decision is Decision.ALLOW

    # Alex signed ONCE (for OBSERVE draft ALLOW), NEVER a second time for HOLD_SETTLE!
    assert int(cluster.alex.signer_stats()["signed_count"]) - alex_delegate_before == 1
    assert cluster.alex.engine.allow_decision_count - alex_allows_before == 1
    assert cluster.alex.engine.signer_accept_count - alex_accepts_before == 1
    assert cluster.alex.engine.signer_accept_count == cluster.alex.engine.allow_decision_count
    # And Alex recorded a durable operation row for the evidence settlement submission!
    settle_op = cluster.alex.engine.store.get_operation("settle-hold-act1-primary")
    assert settle_op is not None
    assert settle_op["signer_invoked"] is False


@pytest.mark.xfail(strict=True, reason="NODE-REVIEW-1 finding #10")
def test_r2_f10_settlement_checks_ledger_rejected_and_accepted(cluster: NodeTestCluster) -> None:
    """Ledger: FakeLedgerSequencer. Border settlement checks ledger answer: REJECTED/ACCEPTED does not mark settled."""
    cluster.ensure_alex_provider_mandate()
    cluster.ensure_sam_buyer_mandate()
    pinned = _pin_and_quote_act1_terms(cluster, suffix="f10")
    _open_act1_holds(cluster, pinned.term_cid, suffix="f10")

    cluster.advance_clock(72)
    # Inject REJECTED on the settlement op submitted to the ledger.
    cluster.ledger_backend.inject_next_op_status = "REJECTED"
    cluster.ledger_backend.inject_next_op_reasons = [ReasonCode.COSIGN_MISSING]

    cluster.sam.app_client.submit_draft(
        DraftIntentRequest(
            proposal_id="f10-obs-sam",
            action_kind=ActionKind.OBSERVE,
            recipient_authority_id="alex",
            purpose="openstay:checkout",
            data_scope=["openstay:terms_summary"],
            proposed_params=DraftProposedParams(term_cid=pinned.term_cid),
            expires_at="200",
        ),
        idempotency_key="f10-obs-sam",
    )
    cluster.alex.app_client.submit_draft(
        DraftIntentRequest(
            proposal_id="f10-obs-alex",
            action_kind=ActionKind.OBSERVE,
            recipient_authority_id="sam",
            purpose="openstay:checkout",
            data_scope=["openstay:terms_summary"],
            proposed_params=DraftProposedParams(term_cid=pinned.term_cid),
            expires_at="200",
        ),
        idempotency_key="f10-obs-alex",
    )
    slot = pinned.protocol_terms.observation_slots[0]
    obs_row = cluster.alex.engine.store.get_observation(f"{pinned.term_cid}:{slot}")
    assert obs_row is not None
    assert obs_row["settled"] is False
    settle_op = cluster.alex.engine.store.get_operation("settle-hold-act1-primary")
    assert settle_op is not None
    assert settle_op["stage"] == Stage.DENIED.value
    assert cluster.alex.engine.signer_accept_count == cluster.alex.engine.allow_decision_count


@pytest.mark.xfail(strict=True, reason="NODE-REVIEW-1 findings #5, #6, #22")
def test_r2_f05_f06_read_path_never_signs_or_releases(cluster: NodeTestCluster) -> None:
    """Ledger: FakeLedgerSequencer. Read routes (holds/balances/principal/events) never sign or release holds."""
    cluster.ensure_alex_provider_mandate()
    cluster.ensure_sam_buyer_mandate()
    pinned = _pin_and_quote_act1_terms(cluster, suffix="f05")
    _open_act1_holds(cluster, pinned.term_cid, suffix="f05")

    # Advance past the 168h hold limit WITHOUT calling any write route.
    cluster.ledger_backend.advance_clock(170)

    sam_signer_before = int(cluster.sam.signer_stats()["signed_count"])
    sam_accepts_before = cluster.sam.engine.signer_accept_count
    sam_allows_before = cluster.sam.engine.allow_decision_count

    # Call EVERY read route on Sam's Local Agent API.
    cluster.sam.app_client.get_principal()
    cluster.sam.app_client.get_balances()
    holds = cluster.sam.app_client.list_holds().holds
    cluster.sam.app_client.list_operations()
    cluster.sam.app_client.get_events(limit=50)

    # Zero signer calls on reads, holds still OPEN until gated draft or ledger limit release!
    assert int(cluster.sam.signer_stats()["signed_count"]) == sam_signer_before
    assert cluster.sam.engine.signer_accept_count == sam_accepts_before
    assert cluster.sam.engine.allow_decision_count == sam_allows_before
    assert all(h.state == "OPEN" for h in holds)


@pytest.mark.xfail(strict=True, reason="NODE-REVIEW-1 findings #1, #5, #6, #22 (all-routes invariant)")
def test_r2_all_routes_signer_accepts_equal_allows(cluster: NodeTestCluster) -> None:
    """Ledger: FakeLedgerSequencer. Walk routes across all 3 listeners and assert signer accepts == ALLOWs 1-to-1."""
    cluster.ensure_alex_provider_mandate()
    cluster.ensure_sam_buyer_mandate()
    pinned = _pin_and_quote_act1_terms(cluster, suffix="walk")
    _open_act1_holds(cluster, pinned.term_cid, suffix="walk")

    # Advance clock past hold limit and exercise API reads, inspect reads, border reads, hooks, co-sign.
    cluster.ledger_backend.advance_clock(170)
    cluster.sam.app_client.get_principal()
    cluster.sam.app_client.get_balances()
    cluster.sam.app_client.list_holds()
    cluster.sam.app_client.list_operations()
    cluster.sam.app_client.get_events(limit=50)
    cluster.sam.app_client.query_memory()
    cluster.sam.inspect_client.get_inspect_flow()
    cluster.sam.inspect_client.get_inspect_spine()
    cluster.sam.inspect_client.get_inspect_effects()
    cluster.sam.inspect_client.get_inspect_hooks()
    cluster.sam.border_client.get_healthz()
    cluster.sam.border_client.get_manifest()
    cluster.sam.border_client.get_notifications()
    cluster.sam.hooks_client.get_hooks_log()

    # Co-signed observation exchange.
    cluster.sam.app_client.submit_draft(
        DraftIntentRequest(
            proposal_id="walk-obs-sam",
            action_kind=ActionKind.OBSERVE,
            recipient_authority_id="alex",
            purpose="openstay:checkout",
            data_scope=["openstay:terms_summary"],
            proposed_params=DraftProposedParams(term_cid=pinned.term_cid),
            expires_at="200",
        ),
        idempotency_key="walk-obs-sam",
    )
    cluster.alex.app_client.submit_draft(
        DraftIntentRequest(
            proposal_id="walk-obs-alex",
            action_kind=ActionKind.OBSERVE,
            recipient_authority_id="sam",
            purpose="openstay:checkout",
            data_scope=["openstay:terms_summary"],
            proposed_params=DraftProposedParams(term_cid=pinned.term_cid),
            expires_at="200",
        ),
        idempotency_key="walk-obs-alex",
    )

    for node in (cluster.sam, cluster.alex):
        assert node.engine.signer_accept_count == node.engine.allow_decision_count
        flow = node.inspect_client.get_inspect_flow(limit=200)
        assert int(flow.signer_accept_count) == node.engine.allow_decision_count


@pytest.mark.xfail(strict=True, reason="NODE-REVIEW-1 findings #3, #17")
def test_r2_f03_f17_ledger_rejected_denies_and_releases_once(cluster: NodeTestCluster) -> None:
    """Ledger: FakeLedgerSequencer. HTTP 200 REJECTED from ledger denies op, releases budget once, writes no holds."""
    cluster.ensure_alex_provider_mandate()
    cluster.ensure_sam_buyer_mandate()
    pinned = _pin_and_quote_act1_terms(cluster, suffix="f03rej")

    acc = cluster.sam.app_client.submit_draft(
        DraftIntentRequest(
            proposal_id="f03rej-acc",
            action_kind=ActionKind.QUOTE_ACCEPT,
            recipient_authority_id="alex",
            purpose="openstay:book",
            data_scope=["openstay:terms_summary"],
            proposed_params=DraftProposedParams(term_cid=pinned.term_cid),
            expires_at="200",
        ),
        idempotency_key="f03rej-acc",
    )
    assert acc.decision is Decision.ALLOW

    cluster.ledger_backend.inject_next_op_status = "REJECTED"
    cluster.ledger_backend.inject_next_op_reasons = [ReasonCode.INSUFFICIENT_FUNDS]

    pay = cluster.sam.app_client.submit_draft(
        DraftIntentRequest(
            proposal_id="f03rej-pay",
            action_kind=ActionKind.PAY_HOLD,
            recipient_authority_id="alex",
            purpose="openstay:book",
            data_scope=["openstay:terms_summary"],
            proposed_params=DraftProposedParams(term_cid=pinned.term_cid),
            expires_at="200",
        ),
        idempotency_key="f03rej-pay",
    )
    assert pay.decision is Decision.DENY
    assert pay.stage is Stage.DENIED
    assert ReasonCode.INSUFFICIENT_FUNDS in pay.reason_codes
    assert pay.bom_revision_digest is None
    assert cluster.sam.app_client.list_holds().holds == []
    # Budget reservation must have been released so full 600_000_000 remains available.
    budgets = cluster.sam.app_client.get_principal().budgets
    assert budgets[0].held_amount == "0"
    assert budgets[0].remaining_amount == "600000000"


@pytest.mark.xfail(strict=True, reason="NODE-REVIEW-1 findings #3, #17")
def test_r2_f03_f17_ledger_accepted_not_final_stays_unknown(cluster: NodeTestCluster) -> None:
    """Ledger: FakeLedgerSequencer. HTTP 200 ACCEPTED (non-final) stays UNKNOWN until FINAL on reconcile."""
    cluster.ensure_alex_provider_mandate()
    cluster.ensure_sam_buyer_mandate()
    pinned = _pin_and_quote_act1_terms(cluster, suffix="f03acc")
    cluster.sam.app_client.submit_draft(
        DraftIntentRequest(
            proposal_id="f03acc-acc",
            action_kind=ActionKind.QUOTE_ACCEPT,
            recipient_authority_id="alex",
            purpose="openstay:book",
            data_scope=["openstay:terms_summary"],
            proposed_params=DraftProposedParams(term_cid=pinned.term_cid),
            expires_at="200",
        ),
        idempotency_key="f03acc-acc",
    )

    cluster.ledger_backend.inject_next_op_status = "ACCEPTED"
    pay = cluster.sam.app_client.submit_draft(
        DraftIntentRequest(
            proposal_id="f03acc-pay",
            action_kind=ActionKind.PAY_HOLD,
            recipient_authority_id="alex",
            purpose="openstay:book",
            data_scope=["openstay:terms_summary"],
            proposed_params=DraftProposedParams(term_cid=pinned.term_cid),
            expires_at="200",
        ),
        idempotency_key="f03acc-pay",
    )
    assert pay.stage is Stage.UNKNOWN
    assert pay.decision is Decision.INDETERMINATE
    assert pay.sub_state is SubState.PENDING
    assert cluster.sam.app_client.list_holds().holds == []

    # Reconciling while ledger still reports ACCEPTED must remain UNKNOWN!
    rec1 = cluster.sam.app_client.reconcile_operation(pay.operation_id, idempotency_key="f03acc-rec-1")
    assert rec1.stage is Stage.UNKNOWN

    # Once ledger marks the operation FINAL, reconcile advances to CONFIRMED!
    cp = cluster.ledger_backend.seal_checkpoint()
    cluster.ledger_backend._operations[pay.operation_id]["status"] = "FINAL"
    cluster.ledger_backend._operations[pay.operation_id]["stage"] = Stage.CONFIRMED
    cluster.ledger_backend._operations[pay.operation_id]["checkpoint_seq"] = cp.body["sequence"]
    cluster.ledger_backend._operations[pay.operation_id]["checkpoint_digest"] = cp.body_digest
    rec2 = cluster.sam.app_client.reconcile_operation(pay.operation_id, idempotency_key="f03acc-rec-2")
    assert rec2.stage is Stage.CONFIRMED
    assert rec2.reconciled is True


@pytest.mark.xfail(strict=True, reason="NODE-REVIEW-1 finding #17")
def test_r2_f17_reconcile_rejected_releases_budget_once(cluster: NodeTestCluster) -> None:
    """Ledger: FakeLedgerSequencer. Reconciling an UNKNOWN op whose ledger status is REJECTED denies and releases once."""
    cluster.ensure_alex_provider_mandate()
    cluster.ensure_sam_buyer_mandate()
    pinned = _pin_and_quote_act1_terms(cluster, suffix="f17rec")
    cluster.sam.app_client.submit_draft(
        DraftIntentRequest(
            proposal_id="f17rec-acc",
            action_kind=ActionKind.QUOTE_ACCEPT,
            recipient_authority_id="alex",
            purpose="openstay:book",
            data_scope=["openstay:terms_summary"],
            proposed_params=DraftProposedParams(term_cid=pinned.term_cid),
            expires_at="200",
        ),
        idempotency_key="f17rec-acc",
    )
    cluster.sam.hooks_client.trigger_node_fault(
        NodeFaultRequest(fault="drop_ack_once", active=True),
        idempotency_key="f17rec-drop",
    )
    cluster.ledger_backend.inject_next_op_status = "REJECTED"
    cluster.ledger_backend.inject_next_op_reasons = [ReasonCode.INSUFFICIENT_FUNDS]

    pay = cluster.sam.app_client.submit_draft(
        DraftIntentRequest(
            proposal_id="f17rec-pay",
            action_kind=ActionKind.PAY_HOLD,
            recipient_authority_id="alex",
            purpose="openstay:book",
            data_scope=["openstay:terms_summary"],
            proposed_params=DraftProposedParams(term_cid=pinned.term_cid),
            expires_at="200",
        ),
        idempotency_key="f17rec-pay",
    )
    assert pay.stage is Stage.UNKNOWN

    rec = cluster.sam.app_client.reconcile_operation(pay.operation_id, idempotency_key="f17rec-reconcile")
    assert rec.stage is Stage.DENIED
    assert rec.decision is Decision.DENY
    assert ReasonCode.INSUFFICIENT_FUNDS in rec.reason_codes
    budgets = cluster.sam.app_client.get_principal().budgets
    assert budgets[0].held_amount == "0"
    assert budgets[0].unknown_amount == "0"
    assert budgets[0].remaining_amount == "600000000"


@pytest.mark.xfail(strict=True, reason="NODE-REVIEW-1 finding #18")
def test_r2_f18_missing_peer_route_refused_before_sign(real_cluster: NodeTestCluster) -> None:
    """Ledger: InProcessLedger. Missing peer route refuses BEFORE calling signer, never signs and returns CONFIRMED."""
    real_cluster.ensure_sam_buyer_mandate()
    # Remove alex from Sam's peer directory.
    real_cluster.sam.engine._peer_clients.pop("alex", None)
    real_cluster.sam.engine._peer_transports.pop("alex", None)
    real_cluster.sam.engine.store._conn.execute("DELETE FROM peers WHERE account_id = 'alex'")
    real_cluster.sam.engine.store._conn.commit()

    signer_before = int(real_cluster.sam.signer_stats()["signed_count"])
    resp = real_cluster.sam.app_client.submit_draft(
        DraftIntentRequest(
            proposal_id="f18-no-peer",
            action_kind=ActionKind.DISCOVER,
            recipient_authority_id="alex",
            purpose="openstay:discover",
            data_scope=["openstay:region_coarse"],
            proposed_params=DraftProposedParams(),
            expires_at="200",
        ),
        idempotency_key="f18-no-peer",
    )
    assert resp.decision is not Decision.ALLOW
    assert resp.stage is not Stage.CONFIRMED
    assert resp.signer_invoked is False
    assert int(real_cluster.sam.signer_stats()["signed_count"]) == signer_before

"""Round 12 tests: reconcile events (BOOK-S01/ACCESS-9), booking-paid signal (ACCESS-6), and sealed events/idempotency (ACCESS-2/8)."""

from __future__ import annotations

import copy
from typing import Any

from wwaa_core.actions import ActionKind
from wwaa_core.canonical import format_display, parse_amount
from wwaa_core.dst import FIXTURE_ASSET_ID
from wwaa_core.errors import Decision, ReasonCode, Stage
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


def _setup_accepted_terms(cluster: NodeTestCluster, *, suffix: str) -> Any:
    """Provision mandates, pin terms with close fields, publish, quote, and accept (before PAY_HOLD)."""
    cluster.ensure_alex_provider_mandate()
    cluster.ensure_sam_buyer_mandate()
    schema = cluster.alex.app_client.register_app_schema(
        AppSchemaRegisterRequest(schema_document={"type": "object"}),
        idempotency_key=f"r12-schema-{suffix}",
    )
    app_terms = copy.deepcopy(ACT1_DEFAULT_APP_TERMS)
    app_terms["app_schema_cid"] = schema.app_schema_cid
    proto = copy.deepcopy(ACT1_DEFAULT_PROTOCOL_TERMS)
    if cluster.genesis.initial_bond_terms:
        proto["bond_ref"] = next(iter(cluster.genesis.initial_bond_terms))
    proto["holds"][0]["default_action"] = "settle"
    proto["holds"][0]["settle_slot"] = proto["observation_slots"][0]
    proto["holds"][1]["default_action"] = "release"
    proto["holds"][1]["claim_window_epochs"] = "24"
    pinned = cluster.alex.app_client.submit_terms_draft(
        TermsDraftRequest(
            protocol_terms=ProtocolTermsInput.model_validate(proto),
            app_terms=AppTermsObject.model_validate(app_terms),
        ),
        idempotency_key=f"r12-terms-{suffix}",
    )
    for node, prop_id, kind, recip, purpose, scope in (
        (cluster.alex, f"r12-pub-{suffix}", ActionKind.PUBLISH, "sam", "openstay:discover", ["openstay:region_coarse"]),
        (cluster.alex, f"r12-quote-{suffix}", ActionKind.QUOTE_OFFER, "sam", "openstay:quote", ["openstay:terms_summary"]),
        (cluster.sam, f"r12-acc-{suffix}", ActionKind.QUOTE_ACCEPT, "alex", "openstay:book", ["openstay:terms_summary"]),
    ):
        res = node.app_client.submit_draft(
            DraftIntentRequest(
                proposal_id=prop_id,
                action_kind=kind,
                recipient_authority_id=recip,
                purpose=purpose,
                data_scope=scope,
                proposed_params=DraftProposedParams(term_cid=pinned.term_cid),
                expires_at="200",
            ),
            idempotency_key=prop_id,
        )
        assert res.decision is Decision.ALLOW
        assert res.stage is Stage.CONFIRMED
    return pinned


def test_r12_reconcile_ledger_final_emits_one_operation_updated_event_zero_signer_calls(
    cluster: NodeTestCluster,
) -> None:
    """Ledger: FakeLedgerSequencer. Reconciling an UNKNOWN PAY_HOLD to CONFIRMED emits 1 operation.updated event with reconciled=True and 0 signer calls."""
    pinned = _setup_accepted_terms(cluster, suffix="rec-final")

    cluster.sam.hooks_client.trigger_node_fault(
        NodeFaultRequest(fault="drop_ack_once", active=True),
        idempotency_key="r12-drop-final",
    )
    signs_before_pay = cluster.sam.delegate_sign_count()
    pay = cluster.sam.app_client.submit_draft(
        DraftIntentRequest(
            proposal_id="r12-pay-final",
            action_kind=ActionKind.PAY_HOLD,
            recipient_authority_id="alex",
            purpose="openstay:book",
            data_scope=["openstay:terms_summary"],
            proposed_params=DraftProposedParams(term_cid=pinned.term_cid),
            expires_at="200",
        ),
        idempotency_key="r12-pay-final",
    )
    assert pay.stage is Stage.UNKNOWN
    assert cluster.sam.delegate_sign_count() - signs_before_pay == 1

    events_before = cluster.sam.app_client.get_events(limit=200).events
    signs_before_rec = cluster.sam.delegate_sign_count()

    reconciled = cluster.sam.app_client.reconcile_operation(
        pay.operation_id,
        idempotency_key="r12-rec-final-1",
    )
    assert reconciled.stage is Stage.CONFIRMED
    assert reconciled.reconciled is True
    assert cluster.sam.delegate_sign_count() == signs_before_rec

    events_after = cluster.sam.app_client.get_events(limit=200).events
    new_events = events_after[len(events_before) :]
    assert len(new_events) == 1
    ev = new_events[0]
    assert ev.kind == "operation.updated"
    assert ev.operation_id == pay.operation_id
    assert ev.term_cid == pinned.term_cid
    assert ev.verification.verified is True
    assert ev.verification.sender_authority_id == "sam"
    assert ev.verification.policy_epoch is not None
    assert ev.verification.checkpoint_seq is None
    assert ev.payload == {
        "operation_id": pay.operation_id,
        "action_kind": ActionKind.PAY_HOLD.value,
        "stage": Stage.CONFIRMED.value,
        "decision": Decision.ALLOW.value,
        "reconciled": True,
    }

    # Reconciling again (even with a new idempotency key) emits zero additional events and zero signer calls.
    reconciled_again = cluster.sam.app_client.reconcile_operation(
        pay.operation_id,
        idempotency_key="r12-rec-final-2",
    )
    assert reconciled_again.stage is Stage.CONFIRMED
    assert len(cluster.sam.app_client.get_events(limit=200).events) == len(events_after)
    assert cluster.sam.delegate_sign_count() == signs_before_rec


def test_r12_reconcile_ledger_rejected_emits_one_operation_updated_event_zero_signer_calls(
    cluster: NodeTestCluster,
) -> None:
    """Ledger: FakeLedgerSequencer. Reconciling an UNKNOWN ledger op to DENIED emits 1 operation.updated event with reconciled=True and 0 signer calls."""
    pinned = _setup_accepted_terms(cluster, suffix="rec-rej")

    cluster.ledger_backend.inject_next_op_status = "ACCEPTED"
    pay = cluster.sam.app_client.submit_draft(
        DraftIntentRequest(
            proposal_id="r12-pay-rej",
            action_kind=ActionKind.PAY_HOLD,
            recipient_authority_id="alex",
            purpose="openstay:book",
            data_scope=["openstay:terms_summary"],
            proposed_params=DraftProposedParams(term_cid=pinned.term_cid),
            expires_at="200",
        ),
        idempotency_key="r12-pay-rej",
    )
    assert pay.stage is Stage.UNKNOWN

    # Transition ledger operation to REJECTED before reconcile.
    cluster.ledger_backend._operations[pay.operation_id]["status"] = "REJECTED"
    cluster.ledger_backend._operations[pay.operation_id]["stage"] = Stage.DENIED
    cluster.ledger_backend._operations[pay.operation_id]["reason_codes"] = [ReasonCode.BUDGET_EXCEEDED]

    events_before = cluster.sam.app_client.get_events(limit=200).events
    signs_before_rec = cluster.sam.delegate_sign_count()

    reconciled = cluster.sam.app_client.reconcile_operation(
        pay.operation_id,
        idempotency_key="r12-rec-rej-1",
    )
    assert reconciled.stage is Stage.DENIED
    assert reconciled.decision is Decision.DENY
    assert reconciled.reconciled is True
    assert cluster.sam.delegate_sign_count() == signs_before_rec

    events_after = cluster.sam.app_client.get_events(limit=200).events
    new_events = events_after[len(events_before) :]
    assert len(new_events) == 1
    ev = new_events[0]
    assert ev.kind == "operation.updated"
    assert ev.operation_id == pay.operation_id
    assert ev.verification.verified is True
    assert ev.verification.sender_authority_id == "sam"
    assert ev.payload == {
        "operation_id": pay.operation_id,
        "action_kind": ActionKind.PAY_HOLD.value,
        "stage": Stage.DENIED.value,
        "decision": Decision.DENY.value,
        "reconciled": True,
    }


def test_r12_reconcile_peer_confirm_emits_one_operation_updated_event_zero_signer_calls(
    cluster: NodeTestCluster,
) -> None:
    """Ledger: FakeLedgerSequencer. Reconciling an UNKNOWN peer-targeted op to CONFIRMED emits 1 operation.updated event with reconciled=True and 0 signer calls."""
    cluster.ensure_alex_provider_mandate()
    cluster.ensure_sam_buyer_mandate()

    cluster.sam.hooks_client.trigger_node_fault(
        NodeFaultRequest(fault="drop_ack_once", active=True),
        idempotency_key="r12-drop-peer",
    )
    disc = cluster.sam.app_client.submit_draft(
        DraftIntentRequest(
            proposal_id="r12-disc-peer",
            action_kind=ActionKind.DISCOVER,
            recipient_authority_id="alex",
            purpose="openstay:discover",
            data_scope=["openstay:region_coarse"],
            proposed_params=DraftProposedParams(),
            expires_at="200",
        ),
        idempotency_key="r12-disc-peer",
    )
    assert disc.stage is Stage.UNKNOWN

    events_before = cluster.sam.app_client.get_events(limit=200).events
    signs_before_rec = cluster.sam.delegate_sign_count()

    reconciled = cluster.sam.app_client.reconcile_operation(
        disc.operation_id,
        idempotency_key="r12-rec-peer-1",
    )
    assert reconciled.stage is Stage.CONFIRMED
    assert reconciled.reconciled is True
    assert cluster.sam.delegate_sign_count() == signs_before_rec

    events_after = cluster.sam.app_client.get_events(limit=200).events
    new_events = events_after[len(events_before) :]
    assert len(new_events) == 1
    ev = new_events[0]
    assert ev.kind == "operation.updated"
    assert ev.operation_id == disc.operation_id
    assert ev.verification.verified is True
    assert ev.verification.sender_authority_id == "sam"
    assert ev.payload == {
        "operation_id": disc.operation_id,
        "action_kind": ActionKind.DISCOVER.value,
        "stage": Stage.CONFIRMED.value,
        "decision": Decision.ALLOW.value,
        "reconciled": True,
    }


def test_r12_booking_paid_signal_and_list_holds_omits_unpaid_provider_holds(
    cluster: NodeTestCluster,
) -> None:
    """Ledger: FakeLedgerSequencer. ACCESS-6: alex lists no holds after QUOTE_ACCEPT alone; after PAY_HOLD is FINAL, alex gets exactly one hold.updated OPEN per hold line and sam gets none."""
    pinned = _setup_accepted_terms(cluster, suffix="access6")

    # After QUOTE_ACCEPT alone (before PAY_HOLD): Alex must list ZERO holds and have ZERO hold.updated events.
    assert cluster.alex.app_client.list_holds().holds == []
    alex_hold_evs_before_pay = [
        ev for ev in cluster.alex.app_client.get_events(limit=200).events if ev.kind == "hold.updated"
    ]
    assert alex_hold_evs_before_pay == []

    # Now Sam submits PAY_HOLD and it reaches FINAL/CONFIRMED on the ledger.
    pay = cluster.sam.app_client.submit_draft(
        DraftIntentRequest(
            proposal_id="r12-a6-pay",
            action_kind=ActionKind.PAY_HOLD,
            recipient_authority_id="alex",
            purpose="openstay:book",
            data_scope=["openstay:terms_summary"],
            proposed_params=DraftProposedParams(term_cid=pinned.term_cid),
            expires_at="200",
        ),
        idempotency_key="r12-a6-pay",
    )
    assert pay.decision is Decision.ALLOW
    assert pay.stage is Stage.CONFIRMED

    # Alex now sees both OPEN holds in list_holds() and receives exactly one hold.updated OPEN per hold line.
    alex_holds = {h.hold_id: h for h in cluster.alex.app_client.list_holds().holds}
    assert set(alex_holds.keys()) == {"hold-act1-primary", "hold-act1-secondary"}
    assert all(h.state == "OPEN" for h in alex_holds.values())

    alex_open_evs = [
        ev
        for ev in cluster.alex.app_client.get_events(limit=200).events
        if ev.kind == "hold.updated" and ev.payload.get("state") == "OPEN"
    ]
    assert len(alex_open_evs) == 2
    by_hold_id = {ev.payload["hold_id"]: ev for ev in alex_open_evs}
    assert set(by_hold_id.keys()) == {"hold-act1-primary", "hold-act1-secondary"}
    for hid, ev in by_hold_id.items():
        assert ev.term_cid == pinned.term_cid
        assert ev.verification.verified is True
        assert ev.verification.sender_authority_id == cluster.genesis.ledger_issuer()
        assert ev.payload["term_cid"] == pinned.term_cid
        assert ev.payload["state"] == "OPEN"
        assert ev.payload["principal_amount"] == alex_holds[hid].principal_amount
        assert ev.payload["principal_amount_display"] == format_display(
            parse_amount(alex_holds[hid].principal_amount), FIXTURE_ASSET_ID
        )
        assert ev.payload["locked_amount"] == alex_holds[hid].locked_amount
        assert ev.payload["locked_amount_display"] == format_display(
            parse_amount(alex_holds[hid].locked_amount), FIXTURE_ASSET_ID
        )

    # Repeated polling / list_holds does NOT duplicate hold.updated OPEN events.
    cluster.alex.app_client.list_holds()
    alex_open_evs_again = [
        ev
        for ev in cluster.alex.app_client.get_events(limit=200).events
        if ev.kind == "hold.updated" and ev.payload.get("state") == "OPEN"
    ]
    assert len(alex_open_evs_again) == 2

    # Payer side (Sam) is unchanged: Sam gets ZERO hold.updated OPEN events.
    cluster.sam.app_client.list_holds()
    sam_open_evs = [
        ev
        for ev in cluster.sam.app_client.get_events(limit=200).events
        if ev.kind == "hold.updated" and ev.payload.get("state") == "OPEN"
    ]
    assert sam_open_evs == []

    # Terminal transitions still fire on Alex after OPEN was emitted.
    cluster.advance_clock(72)
    for node, pid, recip in (
        (cluster.sam, "r12-a6-obs-sam", "alex"),
        (cluster.alex, "r12-a6-obs-alex", "sam"),
    ):
        r = node.app_client.submit_draft(
            DraftIntentRequest(
                proposal_id=pid,
                action_kind=ActionKind.OBSERVE,
                recipient_authority_id=recip,
                purpose="openstay:checkout",
                data_scope=["openstay:terms_summary"],
                proposed_params=DraftProposedParams(term_cid=pinned.term_cid),
                expires_at="200",
            ),
            idempotency_key=pid,
        )
        assert r.decision is Decision.ALLOW

    alex_settled_evs = [
        ev
        for ev in cluster.alex.app_client.get_events(limit=200).events
        if ev.kind == "hold.updated"
        and ev.payload.get("hold_id") == "hold-act1-primary"
        and ev.payload.get("state") == "SETTLED"
    ]
    assert len(alex_settled_evs) == 1

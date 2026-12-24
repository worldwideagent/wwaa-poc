"""Round 12 tests: reconcile events (BOOK-S01/ACCESS-9), booking-paid signal (ACCESS-6), and sealed events/idempotency (ACCESS-2/8)."""

from __future__ import annotations

import copy
from typing import Any

import pytest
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
    SealedCreateRequest,
    TermsDraftRequest,
)
from wwaa_services.agent_node.hooks_contract import NodeFaultRequest

from tests.protocol.node.conftest import LocalApiError, NodeTestCluster
from tests.stubnode.act1 import (
    ACT1_DEFAULT_APP_TERMS,
    ACT1_SEALED_PLAINTEXT,
)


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
    proto = cluster.alex.app_client.registered_act1_terms()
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
        # OPEN has no checkpoint to check; the old value claimed a check that never happened.
        assert ev.verification.verified is False
        assert ev.verification.checkpoint_seq is None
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


def test_r12_sealed_unfinal_stable_idempotency_and_delivery_operation_updated_event(
    cluster: NodeTestCluster,
) -> None:
    """Ledger: FakeLedgerSequencer. ACCESS-8 stable unfinal sealed refusal + ACCESS-2 DELIVER_SEALED operation.updated event."""
    pinned = _setup_accepted_terms(cluster, suffix="sealed-ev")

    req_unfinal = SealedCreateRequest(
        recipient_authority_id="sam",
        term_cid=pinned.term_cid,
        valid_not_before="0",
        valid_expires_at="168",
        plaintext=dict(ACT1_SEALED_PLAINTEXT),
    )
    signs_before = cluster.alex.delegate_sign_count()

    # Before PAY_HOLD: refusal has stable operation_id and is stored under save_idempotency (ACCESS-8).
    ref1 = cluster.alex.app_client.create_sealed(req_unfinal, idempotency_key="r12-sealed-unfinal-k1")
    assert ref1.decision is Decision.DENY
    assert ref1.stage is Stage.DENIED
    assert ReasonCode.TERMS_NOT_PINNED in ref1.reason_codes
    assert ref1.sealed_id is None
    assert ref1.signer_invoked is False
    assert ref1.operation_id.startswith("sealed-unfinal-")
    assert cluster.alex.delegate_sign_count() == signs_before

    # Replay with same idempotency_key + same body returns the exact same stable operation_id.
    ref1_replay = cluster.alex.app_client.create_sealed(req_unfinal, idempotency_key="r12-sealed-unfinal-k1")
    assert ref1_replay.operation_id == ref1.operation_id
    assert ref1_replay.decision is Decision.DENY

    # Reusing the same idempotency_key with a different body gets 409 IDEMPOTENCY_KEY_REUSED.
    req_other_body = SealedCreateRequest(
        recipient_authority_id="sam",
        term_cid=pinned.term_cid,
        valid_not_before="0",
        valid_expires_at="160",
        plaintext=dict(ACT1_SEALED_PLAINTEXT),
    )
    with pytest.raises(LocalApiError) as conflict_exc:
        cluster.alex.app_client.create_sealed(req_other_body, idempotency_key="r12-sealed-unfinal-k1")
    assert conflict_exc.value.status_code == 409

    # Different idempotency_key derives a different stable operation_id.
    ref2 = cluster.alex.app_client.create_sealed(req_unfinal, idempotency_key="r12-sealed-unfinal-k2")
    assert ref2.operation_id.startswith("sealed-unfinal-")
    assert ref2.operation_id != ref1.operation_id

    # Now Sam pays the hold -> Alex DELIVER_SEALED succeeds and emits operation.updated (ACCESS-2).
    pay = cluster.sam.app_client.submit_draft(
        DraftIntentRequest(
            proposal_id="r12-sealed-pay",
            action_kind=ActionKind.PAY_HOLD,
            recipient_authority_id="alex",
            purpose="openstay:book",
            data_scope=["openstay:terms_summary"],
            proposed_params=DraftProposedParams(term_cid=pinned.term_cid),
            expires_at="200",
        ),
        idempotency_key="r12-sealed-pay",
    )
    assert pay.stage is Stage.CONFIRMED

    events_before_sealed = cluster.alex.app_client.get_events(limit=200).events
    sealed = cluster.alex.app_client.create_sealed(req_unfinal, idempotency_key="r12-sealed-ok")
    assert sealed.decision is Decision.ALLOW
    assert sealed.stage is Stage.CONFIRMED
    assert sealed.sealed_id is not None

    events_after_sealed = cluster.alex.app_client.get_events(limit=200).events
    new_sealed_ops = [
        ev
        for ev in events_after_sealed[len(events_before_sealed) :]
        if ev.kind == "operation.updated" and ev.operation_id == sealed.operation_id
    ]
    assert len(new_sealed_ops) == 1
    ev = new_sealed_ops[0]
    assert ev.term_cid == pinned.term_cid
    assert ev.verification.verified is True
    assert ev.verification.sender_authority_id == "alex"
    assert ev.payload == {
        "operation_id": sealed.operation_id,
        "action_kind": ActionKind.DELIVER_SEALED.value,
        "stage": Stage.CONFIRMED.value,
        "decision": Decision.ALLOW.value,
    }

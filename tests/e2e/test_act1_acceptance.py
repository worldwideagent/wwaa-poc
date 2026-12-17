"""Executable Act 1 acceptance story through only the Local Agent API SDK."""

from __future__ import annotations

import pytest
from wwaa_app_sdk import (
    ActionKind,
    AgentApiError,
    Decision,
    ReasonCode,
    SealedCreateRequest,
    Stage,
    SubState,
)

from tests.e2e.flow import (
    approved_mandate,
    budget_for,
    captured_revisions,
    checkpoint_sequence,
    live_by_kind,
    micro,
    pin_act1_terms,
    read_events,
    request_act1_mandate,
    story_act,
    story_string,
    submit_action,
)
from tests.e2e.stack_api import Act1Stack
from tests.stubnode.act1 import ACT1_SEALED_PLAINTEXT, act1_mandate_summary

ACT1_BLOCK_BUDGET = 2
ACT1_COLD_ROOT_BUDGET = 1
NARRATIVE_BLOCK_BUDGET = 9
NARRATIVE_COLD_ROOT_BUDGET = 6


def test_act1_acceptance(stack: Act1Stack) -> None:
    """Book once, reconcile a lost acknowledgement, deliver, settle and release."""
    act = story_act("act1")
    fixture_mandate = act["mandates"][0]
    primary_fixture, secondary_fixture = act["holds"]

    initial_sequence = checkpoint_sequence(stack.latest_checkpoint())
    initial_cold_signatures = stack.cold_root_signatures()
    approval = request_act1_mandate(stack.guest_app)
    assert approval.decision == Decision.INDETERMINATE.value
    assert approval.sub_state == SubState.NEEDS_APPROVAL.value
    assert approval.approval.kind == "MANDATE_ISSUE"
    stack.approve(approval.approval.approval_request_digest)
    assert stack.guest_app.get_approval(approval.approval.approval_request_digest).status == "APPROVED"

    principal = stack.guest_app.get_principal()
    mandate = approved_mandate(principal, act)
    assert mandate.expires_at == str(fixture_mandate["duration_hours"])
    assert ActionKind.OBSERVE in mandate.allowed_actions
    assert ActionKind.AI_TRAINING not in mandate.allowed_actions
    initial_payer_spendable = live_by_kind(stack.guest_app.get_balances().balances, "spendable")
    initial_host_liens = live_by_kind(stack.host_app.get_balances().balances, "lien")
    initial_host_spendable = live_by_kind(stack.host_app.get_balances().balances, "spendable")

    pinned = pin_act1_terms(stack.host_app)
    assert pinned.signed
    assert pinned.app_terms.body["title"] == story_string("listing_title")
    assert pinned.all_in_total.amount == micro(act, "locked_total")
    assert stack.guest_app.get_terms(pinned.term_cid).term_cid == pinned.term_cid
    for hold_fixture, preview in zip(act["holds"], pinned.hold_previews, strict=True):
        assert preview.principal_amount == micro(act, str(hold_fixture["principal"]))
        assert preview.carry_amount == micro(act, str(hold_fixture["carry"]))
        assert preview.locked_amount == micro(act, str(hold_fixture["locked"]))
        assert preview.max_hold_epochs == str(hold_fixture["time_limit_hours"])

    if stack.implementation == "services":
        published = submit_action(
            stack.host_app,
            ActionKind.PUBLISH,
            "acc-act1-publish",
            term_cid=pinned.term_cid,
            recipient_authority_id=principal.account_id,
        )
        offered = submit_action(
            stack.host_app,
            ActionKind.QUOTE_OFFER,
            "acc-act1-quote-offer",
            term_cid=pinned.term_cid,
            recipient_authority_id=principal.account_id,
        )
        assert published.decision is Decision.ALLOW
        assert offered.decision is Decision.ALLOW
    discovered = submit_action(
        stack.guest_app,
        ActionKind.DISCOVER,
        "acc-act1-discover",
    )
    assert discovered.decision is Decision.ALLOW
    assert discovered.signer_invoked
    episodes = captured_revisions(stack.guest_app)
    assert all(revision.status == "CAPTURED" for revision in episodes)
    memory_by_purpose = {revision.purpose: revision.revision_digest for revision in episodes}
    recorded = act1_mandate_summary()
    assert recorded["purpose_rules"][0] in memory_by_purpose
    assert recorded["purpose_rules"][1] in memory_by_purpose

    signer_before_accept = stack.signer_accepts("sam-node")
    accepted = submit_action(
        stack.guest_app,
        ActionKind.QUOTE_ACCEPT,
        "acc-act1-accept",
        term_cid=pinned.term_cid,
    )
    assert accepted.decision is Decision.ALLOW
    assert accepted.signer_invoked
    assert stack.signer_accepts("sam-node") - signer_before_accept == 1

    stack.drop_next_acknowledgement()
    paid = submit_action(
        stack.guest_app,
        ActionKind.PAY_HOLD,
        "acc-act1-pay",
        term_cid=pinned.term_cid,
    )
    assert paid.stage is Stage.UNKNOWN
    assert paid.decision is Decision.INDETERMINATE
    assert paid.sub_state is SubState.PENDING
    assert ReasonCode.EFFECT_UNKNOWN in paid.reason_codes
    assert paid.signer_invoked
    assert stack.signer_accepts("sam-node") - signer_before_accept == 2

    unknown = stack.guest_app.get_operation(paid.operation_id)
    assert unknown.stage is Stage.UNKNOWN
    assert [item.amount for item in unknown.exposure] == [micro(act, "locked_total")]
    signer_before_reconcile = stack.signer_accepts("sam-node")
    confirmed = stack.guest_app.reconcile_operation(
        paid.operation_id,
        idempotency_key="acc-act1-reconcile",
    )
    assert confirmed.stage is Stage.CONFIRMED
    assert confirmed.original_operation_id == paid.original_operation_id
    assert confirmed.reconciled
    assert stack.signer_accepts("sam-node") == signer_before_reconcile
    matching_operations = [
        operation
        for operation in stack.guest_app.list_operations(limit=200).operations
        if operation.original_operation_id == paid.original_operation_id
    ]
    assert len(matching_operations) == 1

    open_holds = stack.guest_app.list_holds().holds
    assert len(open_holds) == len(act["holds"])
    primary = next(row for row in open_holds if row.principal_amount == micro(act, "primary_principal"))
    secondary = next(row for row in open_holds if row.principal_amount == micro(act, "secondary_principal"))
    for hold_fixture, row in zip(act["holds"], (primary, secondary), strict=True):
        assert row.state == "OPEN"
        assert row.term_cid == pinned.term_cid
        assert row.locked_amount == micro(act, str(hold_fixture["locked"]))
        assert row.carry_amount == micro(act, str(hold_fixture["carry"]))
    locked_budget = budget_for(stack.guest_app.get_principal(), mandate)
    assert locked_budget.held_amount == micro(act, "locked_total")
    assert int(locked_budget.remaining_amount) == int(micro(act, "mandate_limit")) - int(
        micro(act, "locked_total")
    )
    if stack.implementation == "services":
        assert live_by_kind(stack.host_app.get_balances().balances, "lien") - initial_host_liens == int(
            micro(act, "liens_total")
        )
        assert checkpoint_sequence(stack.latest_checkpoint()) is not None

    sealed = stack.host_app.create_sealed(
        SealedCreateRequest(
            recipient_authority_id=principal.account_id,
            term_cid=pinned.term_cid,
            valid_not_before=str(act["steps"][0]["hour_offset"]),
            valid_expires_at=str(fixture_mandate["duration_hours"]),
            plaintext=dict(ACT1_SEALED_PLAINTEXT),
        ),
        idempotency_key="acc-act1-sealed",
    )
    assert sealed.decision is Decision.ALLOW
    assert sealed.sealed_id is not None
    opened = stack.guest_app.open_sealed(
        sealed.sealed_id,
        purpose=act1_mandate_summary()["purpose_rules"][3],
        idempotency_key="acc-act1-open-sealed",
    )
    assert opened.term_cid == pinned.term_cid
    assert opened.plaintext == ACT1_SEALED_PLAINTEXT
    if stack.implementation == "services":
        with pytest.raises(AgentApiError):
            stack.host_app.open_sealed(
                sealed.sealed_id or "",
                purpose=act1_mandate_summary()["purpose_rules"][3],
                idempotency_key="acc-act1-wrong-node-open",
            )

    stack.advance_clock(int(primary_fixture["terminal_hour_offset"]))
    observed_by_guest = submit_action(
        stack.guest_app,
        ActionKind.OBSERVE,
        "acc-act1-observe-guest",
        term_cid=pinned.term_cid,
    )
    observed_by_host = submit_action(
        stack.host_app,
        ActionKind.OBSERVE,
        "acc-act1-observe-host",
        term_cid=pinned.term_cid,
        recipient_authority_id=principal.account_id,
    )
    assert observed_by_guest.decision is Decision.ALLOW
    assert observed_by_host.decision is Decision.ALLOW
    assert stack.guest_app.get_operation(observed_by_guest.operation_id).exposure == []
    primary_events = [
        event
        for event in read_events(stack.guest_app)
        if event.kind == "hold.updated"
        and event.payload.get("hold_id") == primary.hold_id
        and event.payload.get("state") == "SETTLED"
    ]
    assert primary_events
    assert primary_events[-1].payload["payee_amount"] == micro(act, "primary_payee_amount")
    assert primary_events[-1].payload["demurrage"] == micro(act, "primary_hold_decay")
    assert primary_events[-1].payload["rebate"] == micro(act, "primary_payer_rebate")
    if stack.implementation == "services":
        at_checkout = {row.hold_id: row for row in stack.guest_app.list_holds().holds}
        assert at_checkout[primary.hold_id].state == "SETTLED"
        assert at_checkout[secondary.hold_id].state == "OPEN"

    assert confirmed.bom_revision_digest is not None
    bom = stack.guest_app.get_bom(confirmed.bom_revision_digest)
    assert bom.artifact.digest == pinned.term_cid
    dependency_digests = {dependency.ref.digest for dependency in bom.dependencies}
    assert {
        memory_by_purpose[recorded["purpose_rules"][0]],
        memory_by_purpose[recorded["purpose_rules"][1]],
    } <= dependency_digests
    if stack.implementation == "services":
        assert mandate.mandate_id in {dependency.ref.revision_id for dependency in bom.dependencies}

    stack.advance_clock(
        int(secondary_fixture["terminal_hour_offset"]) - int(primary_fixture["terminal_hour_offset"])
    )
    final_holds = {row.hold_id: row for row in stack.guest_app.list_holds().holds}
    assert final_holds[primary.hold_id].state == "SETTLED"
    assert final_holds[secondary.hold_id].state == "RELEASED"
    secondary_events = [
        event
        for event in read_events(stack.guest_app)
        if event.kind == "hold.updated"
        and event.payload.get("hold_id") == secondary.hold_id
        and event.payload.get("state") == "RELEASED"
    ]
    assert secondary_events
    assert secondary_events[-1].payload["demurrage"] == micro(act, "secondary_hold_decay")
    assert secondary_events[-1].payload["returned"] == micro(act, "secondary_payer_returned")

    final_principal = stack.guest_app.get_principal()
    final_budget = budget_for(final_principal, mandate)
    assert final_budget.spent_amount == micro(act, "payer_net_cost")
    assert final_budget.held_amount == "0"
    assert final_budget.unknown_amount == "0"
    assert final_budget.remaining_amount == micro(act, "mandate_remaining")
    final_payer_spendable = live_by_kind(stack.guest_app.get_balances().balances, "spendable")
    assert initial_payer_spendable - final_payer_spendable == int(micro(act, "payer_net_cost"))
    if stack.implementation == "services":
        host_balances = stack.host_app.get_balances().balances
        assert live_by_kind(host_balances, "spendable") - initial_host_spendable == int(
            micro(act, "primary_payee_amount")
        )
        assert live_by_kind(host_balances, "lien") == 0

    final_receipt_events = [
        event
        for event in read_events(stack.guest_app)
        if event.kind == "receipt.final" and event.payload.get("payer_net_cost") == micro(act, "payer_net_cost")
    ]
    assert final_receipt_events
    final_operation = stack.guest_app.get_operation(final_receipt_events[-1].operation_id or "")
    assert final_operation.bom_revision_digest == bom.bom_revision_digest
    receipt = next(row for row in final_operation.receipts if row.status == "ACCEPTED")
    assert receipt.accepted_contract_digest == pinned.term_cid
    assert receipt.checkpoint_seq is not None
    assert final_receipt_events[-1].payload["bom_revision_digest"] == bom.bom_revision_digest

    if stack.implementation == "services":
        latest = stack.latest_checkpoint()
        final_sequence = checkpoint_sequence(latest)
        assert initial_sequence is not None
        assert final_sequence is not None
        assert final_sequence - initial_sequence == ACT1_BLOCK_BUDGET
        assert final_sequence <= NARRATIVE_BLOCK_BUDGET
        cold_delta = stack.cold_root_signatures() - initial_cold_signatures
        assert cold_delta == ACT1_COLD_ROOT_BUDGET
        assert stack.cold_root_signatures() <= NARRATIVE_COLD_ROOT_BUDGET
        assert latest is not None
        assert latest["signing_profile"] == "production-128s"
        assert len(latest["signatures"]) >= int(latest["body"]["threshold"])

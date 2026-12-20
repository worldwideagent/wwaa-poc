"""Focused lost-acknowledgement acceptance path."""

from __future__ import annotations

from wwaa_app_sdk import ActionKind, Decision, ReasonCode, Stage, SubState

from tests.e2e.flow import (
    approved_mandate,
    micro,
    pin_act1_terms,
    request_act1_mandate,
    story_act,
    submit_action,
)
from tests.e2e.stack_api import RecordedStack


def test_unknown_reconciles_without_redispatch(stack: RecordedStack) -> None:
    """A lost acknowledgement leaves one operation and one pair of holds."""
    act = story_act("act1")
    approval = request_act1_mandate(stack.guest_app)
    stack.approve(approval.approval.approval_request_digest)
    mandate = approved_mandate(stack.guest_app.get_principal(), act)
    pinned = pin_act1_terms(stack.host_app)
    accepted = submit_action(
        stack.guest_app,
        ActionKind.QUOTE_ACCEPT,
        "acc-unknown-accept",
        term_cid=pinned.term_cid,
    )
    assert accepted.decision is Decision.ALLOW

    stack.drop_next_acknowledgement()
    paid = submit_action(
        stack.guest_app,
        ActionKind.PAY_HOLD,
        "acc-unknown-pay",
        term_cid=pinned.term_cid,
    )
    assert paid.decision is Decision.INDETERMINATE
    assert paid.sub_state is SubState.PENDING
    assert paid.stage is Stage.UNKNOWN
    assert paid.reason_codes == [ReasonCode.EFFECT_UNKNOWN]
    assert stack.guest_app.get_operation(paid.operation_id).stage is Stage.UNKNOWN

    signer_before = stack.signer_accepts("sam-node")
    confirmed = stack.guest_app.reconcile_operation(
        paid.operation_id,
        idempotency_key="acc-unknown-reconcile",
    )
    assert confirmed.stage is Stage.CONFIRMED
    assert confirmed.reconciled
    assert confirmed.original_operation_id == paid.original_operation_id
    assert stack.signer_accepts("sam-node") == signer_before

    operations = [
        row
        for row in stack.guest_app.list_operations(limit=200).operations
        if row.original_operation_id == paid.original_operation_id
    ]
    assert operations == [confirmed]
    holds = stack.guest_app.list_holds().holds
    assert len(holds) == len(act["holds"])
    assert sum(int(row.locked_amount) for row in holds) == int(micro(act, "locked_total"))

    again = stack.guest_app.reconcile_operation(
        paid.operation_id,
        idempotency_key="acc-unknown-reconcile-again",
    )
    assert again.stage is Stage.CONFIRMED
    assert again.original_operation_id == paid.original_operation_id
    assert stack.signer_accepts("sam-node") == signer_before
    assert len(stack.guest_app.list_holds().holds) == len(act["holds"])
    remaining = next(
        row
        for row in stack.guest_app.get_principal().budgets
        if row.budget_authority_id == mandate.budget_authority_id
    )
    assert remaining.unknown_amount == "0"
    assert remaining.held_amount == micro(act, "locked_total")

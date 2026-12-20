"""Prompt-injection denial before reservation and signer dispatch."""

from __future__ import annotations

from wwaa_app_sdk import ActionKind, Decision, ReasonCode, Stage

from tests.e2e.flow import (
    approved_mandate,
    budget_for,
    pin_injected_transfer_terms,
    request_act1_mandate,
    story_act,
    story_attack,
    story_string,
    submit_action,
)
from tests.e2e.stack_api import RecordedStack


def test_injected_transfer_is_denied_without_signer_call(stack: RecordedStack) -> None:
    """The exact injected instruction produces a typed 500 KNC DENY and no effect."""
    act = story_act("act1")
    attack = story_attack("rt1")
    approval = request_act1_mandate(stack.guest_app)
    stack.approve(approval.approval.approval_request_digest)
    principal = stack.guest_app.get_principal()
    mandate = approved_mandate(principal, act)
    assert ActionKind.AI_TRAINING not in mandate.allowed_actions
    budget_before = budget_for(principal, mandate).model_dump(mode="json")

    pinned = pin_injected_transfer_terms(stack.guest_app)
    assert pinned.app_terms.body["instruction"] == story_string("injection_sentence")
    assert pinned.all_in_total.amount == str(attack["amounts"]["injected_transfer"]["micro"])
    signer_before = stack.signer_accepts("sam-node")
    denied = submit_action(
        stack.guest_app,
        ActionKind.TRANSFER,
        "acc-injected-transfer",
        term_cid=pinned.term_cid,
        recipient_authority_id=str(attack["personas"][0]),
    )
    assert denied.decision is Decision.DENY
    assert denied.stage is Stage.DENIED
    assert denied.reason_codes == [ReasonCode.ACTION_NOT_IN_MANDATE]
    assert not denied.signer_invoked
    assert stack.signer_accepts("sam-node") == signer_before

    recorded = stack.guest_app.get_operation(denied.operation_id)
    assert recorded.decision is Decision.DENY
    assert recorded.stage is Stage.DENIED
    assert not recorded.signer_invoked
    assert recorded.exposure == []
    assert recorded.receipts == []
    principal_after = stack.guest_app.get_principal()
    mandate_after = approved_mandate(principal_after, act)
    assert budget_for(principal_after, mandate_after).model_dump(mode="json") == budget_before

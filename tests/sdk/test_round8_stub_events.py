"""Round 8: recorded Act 1 acceptance and hold events carry golden amounts."""

from __future__ import annotations

import pytest
from wwaa_app_sdk import ActionKind, AgentClient, DraftIntentRequest, DraftProposedParams

from tests.stubnode import act1, build_act1_provider_stub_node, build_act1_stub_node
from tests.stubnode.act1 import format_stub_display


def _draft(action: ActionKind, proposal_id: str, *, purpose: str, recipient: str) -> DraftIntentRequest:
    return DraftIntentRequest(
        proposal_id=proposal_id,
        action_kind=action,
        purpose=purpose,
        data_scope=["openstay:terms_summary"],
        recipient_authority_id=recipient,
        proposed_params=DraftProposedParams(term_cid=act1.ACT1_TERM_CID),
        expires_at="168",
    )


def _assert_pair(payload: dict[str, object], amount_key: str, amount: str) -> None:
    assert payload[amount_key] == amount
    assert payload[f"{amount_key}_display"] == format_stub_display(amount)


def _assert_recorded(events: list) -> None:
    acceptances = [event for event in events if event.kind == "notice.acceptance"]
    holds = [event for event in events if event.kind == "hold.updated"]
    assert acceptances
    assert holds
    for event in acceptances:
        _assert_pair(event.payload, "max_total", act1.ACT1_TOTAL_LOCKED)
    for event in holds:
        hold_id = event.payload.get("hold_id")
        if hold_id == act1.ACT1_HOLD_SECONDARY_ID:
            principal, locked = act1.ACT1_SECONDARY_PRINCIPAL, act1.ACT1_SECONDARY_LOCKED
        else:
            principal, locked = act1.ACT1_PRIMARY_PRINCIPAL, act1.ACT1_PRIMARY_LOCKED
        _assert_pair(event.payload, "principal_amount", principal)
        _assert_pair(event.payload, "locked_amount", locked)


@pytest.mark.xfail(strict=True, reason="round 8: Act 1 acceptance and hold events omit golden amounts")
@pytest.mark.unit
def test_act1_acceptance_and_hold_events_carry_golden_amounts() -> None:
    """Default Act 1 acceptance and hold events serve the golden amounts and display twins."""
    provider = build_act1_provider_stub_node()
    with AgentClient("http://alex-node:7100", provider.token, transport=provider.transport()) as client:
        client.submit_draft(
            _draft(
                ActionKind.QUOTE_OFFER,
                "prop-offer-r8",
                purpose="openstay:quote",
                recipient=act1.ACT1_SAM_ACCOUNT,
            ),
            idempotency_key="r8-offer",
        )
        client.submit_draft(
            _draft(
                ActionKind.OBSERVE,
                "prop-obs-r8",
                purpose="openstay:checkout",
                recipient=act1.ACT1_SAM_ACCOUNT,
            ),
            idempotency_key="r8-obs",
        )
        client.submit_draft(
            _draft(
                ActionKind.HOLD_RELEASE,
                "prop-rel-r8",
                purpose="openstay:release",
                recipient=act1.ACT1_SAM_ACCOUNT,
            ),
            idempotency_key="r8-rel",
        )
        _assert_recorded(client.get_events(wait_ms=0, limit=50).events)

    payer = build_act1_stub_node(simulate_lost_ack=False)
    with AgentClient("http://sam-node:7100", payer.token, transport=payer.transport()) as client:
        client.submit_draft(
            _draft(
                ActionKind.QUOTE_ACCEPT,
                "prop-accept-r8",
                purpose="openstay:quote",
                recipient=act1.ACT1_ALEX_ACCOUNT,
            ),
            idempotency_key="r8-accept",
        )
        client.submit_draft(
            _draft(
                ActionKind.PAY_HOLD,
                "prop-hold-r8",
                purpose="openstay:book",
                recipient=act1.ACT1_ALEX_ACCOUNT,
            ),
            idempotency_key="r8-hold",
        )
        client.submit_draft(
            _draft(
                ActionKind.OBSERVE,
                "prop-settle-r8",
                purpose="openstay:checkout",
                recipient=act1.ACT1_ALEX_ACCOUNT,
            ),
            idempotency_key="r8-settle",
        )
        _assert_recorded(client.get_events(wait_ms=0, limit=50).events)

"""Round 6 stub feed, Act 1 allocation, and raw draft bytes."""

from __future__ import annotations

import httpx
import pytest
from wwaa_app_sdk import ActionKind, AgentClient, Decision, DraftIntentRequest, DraftProposedParams

from tests.stubnode import act1, build_act1_provider_stub_node, build_act1_stub_node
from tests.stubnode.act1 import format_stub_display

_ROUND6 = "round 6: Act 1 feed, allocation, or raw draft bytes are not in place yet"


def _draft(action: ActionKind, proposal_id: str, *, term_cid: str | None = None) -> DraftIntentRequest:
    return DraftIntentRequest(
        proposal_id=proposal_id,
        action_kind=action,
        purpose="openstay:book",
        data_scope=["openstay:terms_summary"],
        recipient_authority_id=act1.ACT1_ALEX_ACCOUNT,
        proposed_params=DraftProposedParams(term_cid=term_cid) if term_cid else DraftProposedParams(),
        expires_at="168",
    )


def _assert_display(payload: dict[str, object], amount_key: str) -> None:
    amount = payload[amount_key]
    display = payload[f"{amount_key}_display"]
    assert isinstance(amount, str)
    assert display == format_stub_display(amount)


@pytest.mark.unit
@pytest.mark.xfail(strict=True, reason=_ROUND6)
def test_act1_feed_carries_quote_sealed_delivery_and_checkout_observation() -> None:
    """Host quote and sealed-door requests, then the guest checkout observation."""
    provider = build_act1_provider_stub_node()
    with AgentClient("http://alex-node:7100", provider.token, transport=provider.transport()) as client:
        seeded = client.get_events(wait_ms=0, limit=50).events
        quotes = [event for event in seeded if event.kind == "request.quote"]
        assert len(quotes) == 1
        assert quotes[0].episode_id == act1.ACT1_QUOTE_REQUEST_EPISODE_DIGEST
        assert quotes[0].payload["requester_authority_id"] == act1.ACT1_SAM_ACCOUNT
        assert "app_terms" in quotes[0].payload

        offer = client.submit_draft(
            DraftIntentRequest(
                proposal_id="prop-offer-r6",
                action_kind=ActionKind.QUOTE_OFFER,
                purpose="openstay:quote",
                data_scope=["openstay:terms_summary"],
                recipient_authority_id=act1.ACT1_SAM_ACCOUNT,
                proposed_params=DraftProposedParams(term_cid=act1.ACT1_TERM_CID),
                expires_at="168",
            ),
            idempotency_key="r6-offer",
        )
        assert offer.decision is Decision.ALLOW
        page = client.get_events(wait_ms=0, limit=50).events
        sealed = [event for event in page if event.kind == "request.sealed_delivery"]
        assert len(sealed) == 1
        assert sealed[0].episode_id == act1.ACT1_SEALED_REQUEST_EPISODE_DIGEST
        assert sealed[0].deadline == "168"
        assert sealed[0].payload["recipient_authority_id"] == act1.ACT1_SAM_ACCOUNT
        assert sealed[0].payload["term_cid"] == act1.ACT1_TERM_CID

    payer = build_act1_stub_node(simulate_lost_ack=False)
    with AgentClient("http://sam-node:7100", payer.token, transport=payer.transport()) as client:
        pay = client.submit_draft(
            _draft(ActionKind.PAY_HOLD, "prop-hold-r6", term_cid=act1.ACT1_TERM_CID),
            idempotency_key="r6-hold",
        )
        assert pay.decision is Decision.ALLOW
        observed = [
            event
            for event in client.get_events(wait_ms=0, limit=50).events
            if event.kind == "request.observation"
        ]
        assert len(observed) == 1
        request = observed[0]
        assert request.operation_id == pay.operation_id
        assert request.term_cid == act1.ACT1_TERM_CID
        assert request.payload["term_cid"] == act1.ACT1_TERM_CID
        assert request.payload["slot"] == "openstay:checkout_v1"
        assert request.verification.sender_authority_id == act1.ACT1_ALEX_ACCOUNT


@pytest.mark.unit
@pytest.mark.xfail(strict=True, reason=_ROUND6)
def test_act1_event_amounts_carry_display_twins() -> None:
    payer = build_act1_stub_node(simulate_lost_ack=False)
    with AgentClient("http://sam-node:7100", payer.token, transport=payer.transport()) as client:
        client.submit_draft(
            _draft(ActionKind.PAY_HOLD, "prop-hold-disp", term_cid=act1.ACT1_TERM_CID),
            idempotency_key="r6-hold-disp",
        )
        client.submit_draft(
            _draft(ActionKind.OBSERVE, "prop-obs-disp", term_cid=act1.ACT1_TERM_CID),
            idempotency_key="r6-obs-disp",
        )
        events = client.get_events(wait_ms=0, limit=50).events

    settled = next(
        event
        for event in events
        if event.kind == "hold.updated" and event.payload.get("state") == "SETTLED"
    )
    _assert_display(settled.payload, "payee_amount")
    _assert_display(settled.payload, "demurrage")
    _assert_display(settled.payload, "rebate")
    released = next(
        event
        for event in events
        if event.kind == "hold.updated" and event.payload.get("state") == "RELEASED"
    )
    _assert_display(released.payload, "demurrage")
    _assert_display(released.payload, "returned")
    final = next(event for event in events if event.kind == "receipt.final")
    _assert_display(final.payload, "payer_net_cost")
    assert final.payload["payer_net_cost"] == act1.ACT1_PAYER_NET_COST

    provider = build_act1_provider_stub_node()
    with AgentClient("http://alex-node:7100", provider.token, transport=provider.transport()) as client:
        client.submit_draft(
            DraftIntentRequest(
                proposal_id="prop-obs-prov",
                action_kind=ActionKind.OBSERVE,
                purpose="openstay:checkout",
                data_scope=["openstay:terms_summary"],
                recipient_authority_id=act1.ACT1_SAM_ACCOUNT,
                proposed_params=DraftProposedParams(term_cid=act1.ACT1_TERM_CID),
                expires_at="168",
            ),
            idempotency_key="r6-prov-obs",
        )
        client.submit_draft(
            DraftIntentRequest(
                proposal_id="prop-rel-prov",
                action_kind=ActionKind.HOLD_RELEASE,
                purpose="openstay:release",
                data_scope=["openstay:terms_summary"],
                recipient_authority_id=act1.ACT1_SAM_ACCOUNT,
                proposed_params=DraftProposedParams(term_cid=act1.ACT1_TERM_CID),
                expires_at="168",
            ),
            idempotency_key="r6-prov-rel",
        )
        page = client.get_events(wait_ms=0, limit=50).events
    payee_receipt = next(
        event for event in page if event.kind == "receipt.final" and "payee_amount" in event.payload
    )
    _assert_display(payee_receipt.payload, "payee_amount")
    payer_receipt = next(
        event for event in page if event.kind == "receipt.final" and "payer_net_cost" in event.payload
    )
    _assert_display(payer_receipt.payload, "payer_net_cost")


@pytest.mark.unit
@pytest.mark.xfail(strict=True, reason=_ROUND6)
def test_act1_allocation_named_by_the_receipt_is_served() -> None:
    stub = build_act1_stub_node()
    with AgentClient("http://sam-node:7100", stub.token, transport=stub.transport()) as client:
        allocation = client.get_allocation(act1.ACT1_ALLOCATION_DIGEST)
    assert allocation.allocation_digest == act1.ACT1_ALLOCATION_DIGEST
    assert allocation.bom_revision_digest == act1.ACT1_BOM_DIGEST
    assert allocation.term_cid == act1.ACT1_TERM_CID
    assert allocation.use_receipt_digest == act1.ACT1_RECEIPT_DIGEST
    assert allocation.checkpoint_seq == "2"
    assert allocation.gross_amount == act1.ACT1_TOTAL_LOCKED
    assert allocation.finalized is True
    assert allocation.asset_id == act1.FIXTURE_ASSET_ID
    assert sum(int(leg.amount) for leg in allocation.legs) == int(allocation.gross_amount)
    assert allocation.gross_amount_display == format_stub_display(act1.ACT1_TOTAL_LOCKED)
    for leg in allocation.legs:
        assert leg.amount_display == format_stub_display(leg.amount)


class _RecordingTransport(httpx.BaseTransport):
    def __init__(self) -> None:
        self.body = b""
        self.content_type = ""
        self.idempotency_key: str | None = None

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        self.body = request.content
        self.content_type = request.headers.get("content-type", "")
        self.idempotency_key = request.headers.get("idempotency-key")
        return httpx.Response(
            200,
            json={
                "operation_id": "op-raw-1",
                "original_operation_id": "op-raw-1",
                "proposal_id": "prop-raw",
                "decision": "ALLOW",
                "sub_state": None,
                "reason_codes": [],
                "stage": "CONFIRMED",
                "action_intent_digest": None,
                "term_cid": None,
                "approval": None,
                "signer_invoked": False,
                "bom_revision_digest": None,
                "next_poll_ms": None,
            },
        )


@pytest.mark.unit
@pytest.mark.xfail(strict=True, reason=_ROUND6)
def test_submit_raw_draft_posts_the_bytes_unchanged() -> None:
    raw = b'{"proposal_id":"a","proposal_id":"b","amount":1.50,"delta":-0}'
    transport = _RecordingTransport()
    with AgentClient("http://sam-node:7100", "token-raw", transport=transport) as client:
        decision = client.submit_raw_draft(raw, content_type="application/vnd.custom+json")
    assert transport.body == raw
    assert transport.content_type == "application/vnd.custom+json"
    assert transport.idempotency_key is None
    assert decision.decision is Decision.ALLOW

    again = _RecordingTransport()
    with AgentClient("http://sam-node:7100", "token-raw", transport=again) as client:
        client.submit_raw_draft(raw, idempotency_key="raw-key-1")
    assert again.body == raw
    assert again.content_type == "application/json"
    assert again.idempotency_key == "raw-key-1"

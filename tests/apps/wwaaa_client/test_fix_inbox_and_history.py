"""The inbox answers every request it can, and pages show the whole event feed."""

from __future__ import annotations

import json
import time
from collections.abc import Callable
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient
from wwaa_app_sdk import ActionKind, AgentClient, DraftIntentRequest, DraftProposedParams
from wwaaa_client.app import create_app
from wwaaa_client.sdk_port import DraftStatusUnknown, NodeAccessError, SdkLocalAgentPort
from wwaaa_client.settings import Settings

from tests.stubnode import StubNode, act1, build_act1_stub_node

_NODE = "http://sam-node:7100"


class _Scripted(httpx.BaseTransport):
    """Pass requests on, unless ``answer`` returns a response or raises."""

    def __init__(self, stub: StubNode, answer: Callable[[httpx.Request], httpx.Response | None]) -> None:
        self._inner = stub.transport()
        self._answer = answer
        self.drafts: list[dict[str, Any]] = []

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        if request.method == "POST" and request.url.path == "/agent/v1/drafts":
            self.drafts.append(json.loads(request.content))
        made = self._answer(request)
        return made if made is not None else self._inner.handle_request(request)


def _wait(done: Callable[[], bool], seconds: float = 20.0) -> None:
    limit = time.monotonic() + seconds
    while not done():
        assert time.monotonic() < limit, "the inbox did not get there in time"
        time.sleep(0.02)


def _refused(status: int) -> httpx.Response:
    return httpx.Response(status, json={"code": "HEAD_UNAVAILABLE", "detail": "busy", "retryable": status == 503})


def _quote_request(stub: StubNode) -> dict[str, Any]:
    return stub.push_event("request.quote", episode_id=act1.ACT1_QUOTE_EPISODE_DIGEST, payload={})


def _is_draft(request: httpx.Request) -> bool:
    return request.method == "POST" and request.url.path == "/agent/v1/drafts"


def test_request_is_answered_after_the_node_was_busy() -> None:
    stub = build_act1_stub_node()
    refusals = iter([_refused(503), _refused(503)])
    transport = _Scripted(stub, lambda request: next(refusals, None) if _is_draft(request) else None)
    port = SdkLocalAgentPort(_NODE, stub.token, transport=transport)
    assert port.inbox is not None
    _quote_request(stub)
    port.inbox.start()
    try:
        _wait(lambda: len(transport.drafts) >= 3)
        _wait(lambda: port.node_contact_succeeded)
        proposals = {draft["proposal_id"] for draft in transport.drafts}
        assert len(proposals) == 1
        assert port.inbox.unanswered == 0
    finally:
        port.close()


def test_unreadable_page_does_not_end_the_inbox() -> None:
    stub = build_act1_stub_node()
    broken = iter([httpx.Response(200, json={"events": "nonsense"})])

    def answer(request: httpx.Request) -> httpx.Response | None:
        return next(broken, None) if request.url.path == "/agent/v1/events" else None

    transport = _Scripted(stub, answer)
    port = SdkLocalAgentPort(_NODE, stub.token, transport=transport)
    assert port.inbox is not None
    _quote_request(stub)
    port.inbox.start()
    try:
        _wait(lambda: len(transport.drafts) == 1)
        assert port.inbox.running
    finally:
        port.close()


def test_request_that_always_fails_is_set_aside_and_shown() -> None:
    stub = build_act1_stub_node()
    first = _quote_request(stub)

    def answer(request: httpx.Request) -> httpx.Response | None:
        if _is_draft(request) and request.headers["Idempotency-Key"] == "reply-" + first["event_id"]:
            return _refused(422)
        return None

    transport = _Scripted(stub, answer)
    port = SdkLocalAgentPort(_NODE, stub.token, transport=transport)
    assert port.inbox is not None
    _quote_request(stub)
    port.inbox.start()
    try:
        _wait(lambda: port.inbox is not None and port.inbox.unanswered == 1)
        _wait(lambda: len({draft["proposal_id"] for draft in transport.drafts}) == 2)
        settings = Settings("127.0.0.1:8081", _NODE, stub.token, "http://testserver")
        page = TestClient(create_app(port, settings)).get("/trips")
        assert "This app could not answer 1 request(s) from your node. Restart the app" in page.text
    finally:
        port.close()


def test_events_beyond_the_first_page_are_read_with_true_positions() -> None:
    stub = build_act1_stub_node()
    for _ in range(230):
        stub.push_event("operation.updated", payload={})
    stub.push_event(
        "hold.updated",
        payload={"state": "SETTLED", "returned": "134292", "returned_display": "0.134292 KNC"},
    )
    port = SdkLocalAgentPort(_NODE, stub.token, transport=stub.transport())
    try:
        page = port.events(None)
        total = len(page.events)
        assert total >= 231
        last = page.events[-1]
        assert str(last.kind) == "hold.updated"
        assert last.returned_display == "0.134292 KNC"
        assert last.returned_pointer == f"/events/{total - 1}/payload/returned_display"
        assert port.notices == ()
    finally:
        port.close()


@pytest.mark.parametrize(
    ("failure", "expected"),
    [
        (httpx.ReadError, DraftStatusUnknown),
        (httpx.RemoteProtocolError, DraftStatusUnknown),
        (httpx.ConnectError, NodeAccessError),
    ],
)
def test_reconcile_write_failure_is_reported_for_what_it_is(
    failure: type[httpx.TransportError], expected: type[Exception]
) -> None:
    stub = build_act1_stub_node()

    def answer(request: httpx.Request) -> httpx.Response | None:
        if request.method == "POST" and request.url.path.endswith("/reconcile"):
            raise failure("lost", request=request)
        return None

    port = SdkLocalAgentPort(_NODE, stub.token, transport=_Scripted(stub, answer))
    try:
        with pytest.raises(expected) as caught:
            port.reconcile("op-1", idempotency_key="rec-1")
        if expected is NodeAccessError:
            assert "was not sent" in str(caught.value)
    finally:
        port.close()


def test_receipt_is_found_behind_many_earlier_events() -> None:
    stub = build_act1_stub_node(simulate_lost_ack=False)
    for _ in range(205):
        stub.push_event("operation.updated", payload={})
    port = SdkLocalAgentPort(_NODE, stub.token, transport=stub.transport())
    try:
        with AgentClient(_NODE, stub.token, transport=stub.transport()) as side:
            paid = side.submit_draft(_draft(ActionKind.PAY_HOLD), idempotency_key="pay-1")
            side.submit_draft(_draft(ActionKind.OBSERVE), idempotency_key="observe-1")
            feed = side.read_events().events
        final = next(event for event in feed if event.kind == "receipt.final")
        receipt = port.receipt(paid.operation_id)
        assert receipt is not None and receipt.net_cost is not None
        assert receipt.net_cost.display == final.payload["payer_net_cost_display"]
        assert receipt.net_cost.pointer == f"/events/{feed.index(final)}/payload/payer_net_cost_display"
        assert feed.index(final) > 200
    finally:
        port.close()


def _draft(action: ActionKind) -> DraftIntentRequest:
    return DraftIntentRequest(
        proposal_id="p" + action.value.lower().replace("_", ""),
        action_kind=action,
        purpose="action:" + action.value.lower(),
        data_scope=["action:unspecified"],
        recipient_authority_id=act1.ACT1_ALEX_ACCOUNT,
        proposed_params=DraftProposedParams(term_cid=act1.ACT1_TERM_CID),
        expires_at="168",
    )

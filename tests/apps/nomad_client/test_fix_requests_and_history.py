"""Nomad answers requests until they succeed, and reads the whole event feed."""

from __future__ import annotations

import asyncio
import json
from collections.abc import Callable
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient
from nomad_client import SdkNomadPort, create_app
from nomad_client.sdk_port import NodeConnectionError

from tests.stubnode import StubNode, act1, build_act1_stub_node

pytestmark = pytest.mark.apps


class _Gate(httpx.BaseTransport):
    """Let ``rule`` answer a request in place of the node."""

    def __init__(self, stub: StubNode, rule: Callable[[httpx.Request], httpx.Response | None]) -> None:
        self.stub = stub
        self.rule = rule
        self.sent: list[dict[str, Any]] = []

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        if request.method == "POST" and request.url.path == "/agent/v1/drafts":
            self.sent.append(json.loads(request.content))
        return self.rule(request) or self.stub.transport().handle_request(request)


def _nomad(stub: StubNode, rule: Callable[[httpx.Request], httpx.Response | None]) -> tuple[SdkNomadPort, _Gate]:
    gate = _Gate(stub, rule)
    return SdkNomadPort(node_url="http://sam-node:7100", app_token=stub.token, transport=gate), gate


def _busy(status: int = 503) -> httpx.Response:
    body = {"code": "HEAD_UNAVAILABLE", "detail": "busy", "retryable": status == 503}
    return httpx.Response(status, json=body, headers={"content-type": "application/problem+json"})


def _ask(stub: StubNode) -> None:
    stub.push_event("request.quote", episode_id=act1.ACT1_QUOTE_EPISODE_DIGEST, payload={"action_kind": "OBSERVE"})


def test_a_refused_answer_is_sent_again_in_the_next_poll() -> None:
    stub = build_act1_stub_node()
    left = [_busy()]
    port, gate = _nomad(stub, lambda request: left.pop() if left and request.url.path.endswith("/drafts") else None)
    _ask(stub)
    with pytest.raises(NodeConnectionError):
        port.poll_pending_events()
    port.poll_pending_events()
    port.poll_pending_events()
    assert len(gate.sent) == 2
    assert gate.sent[0]["proposal_id"] == gate.sent[1]["proposal_id"]
    asyncio.run(port.stop())


def test_a_request_that_never_works_is_named_on_the_page() -> None:
    stub = build_act1_stub_node()
    port, _ = _nomad(stub, lambda request: _busy(422) if request.url.path.endswith("/drafts") else None)
    _ask(stub)
    for _ in range(9):
        with pytest.raises(NodeConnectionError):
            port.poll_pending_events()
    port.poll_pending_events()
    page = TestClient(create_app(port)).get("/")
    assert "Requests from your node without an answer: 1 (request.quote). Restart Nomad" in page.text
    asyncio.run(port.stop())


def test_a_long_outage_costs_no_request() -> None:
    stub = build_act1_stub_node()
    left = [_busy() for _ in range(25)]
    port, gate = _nomad(stub, lambda request: left.pop() if left and request.url.path.endswith("/drafts") else None)
    _ask(stub)
    for _ in range(25):
        with pytest.raises(NodeConnectionError):
            port.poll_pending_events()
    port.poll_pending_events()
    assert len(gate.sent) == 26
    assert port.notices == []
    asyncio.run(port.stop())


def test_feed_is_read_past_the_first_page() -> None:
    stub = build_act1_stub_node()
    for _ in range(210):
        stub.push_event("operation.updated", payload={})
    latest = stub.push_event("receipt.final", payload={})
    port, _ = _nomad(stub, lambda request: None)
    feed = port.get_events()
    assert feed.events[-1].event_id == latest["event_id"]
    assert feed.has_more is False
    assert feed.stream_complete is True
    asyncio.run(port.stop())


@pytest.mark.parametrize(
    ("failure", "words"),
    [(httpx.ReadError, "may have been carried out"), (httpx.ConnectError, "Nothing was changed")],
)
def test_failed_write_is_described_truthfully(failure: type[httpx.TransportError], words: str) -> None:
    stub = build_act1_stub_node()

    def rule(request: httpx.Request) -> httpx.Response | None:
        if request.url.path.endswith("/reconcile"):
            raise failure("lost", request=request)
        return None

    port, _ = _nomad(stub, rule)
    with pytest.raises(NodeConnectionError) as caught:
        port.reconcile_operation("op-1", idempotency_key="rec-1")
    assert words in str(caught.value)
    asyncio.run(port.stop())

"""One failing evaluation request neither gets lost nor blocks the requests after it."""

from __future__ import annotations

import asyncio

import httpx
import pytest
from turnover_oracle import handler
from turnover_oracle.handler import ConsultationHandlerLoop, HandledConsultation
from turnover_oracle.models import (
    AgentEvent,
    EventFeedBatch,
    NodePortError,
    NodeUnreachableError,
)
from turnover_oracle.sdk_port import SdkPublisherDataPort

from tests.stubnode import StubNode, build_act1_stub_node


class _FeedOnly:
    """The part of the port that polling uses."""

    def __init__(self, count: int) -> None:
        self.events = tuple(
            AgentEvent(seq=number, event_id=f"evt-{number}", kind="request.evaluation")
            for number in range(1, count + 1)
        )

    def poll_events(self, *, cursor: str | None, wait_seconds: int, kinds: tuple[str, ...]) -> EventFeedBatch:
        after = int(cursor or "0")
        return EventFeedBatch(
            events=tuple(event for event in self.events if event.seq > after),
            next_cursor=str(len(self.events)),
        )


class _Loop(ConsultationHandlerLoop):
    """Record the events and fail for the chosen ones."""

    def __init__(self, port: _FeedOnly, failing: dict[str, int], *, retryable: bool = False) -> None:
        super().__init__(port)  # type: ignore[arg-type]
        self.failing = failing
        self.retryable = retryable
        self.seen: list[str] = []

    def handle_event(self, event: AgentEvent) -> HandledConsultation:
        self.seen.append(event.event_id)
        if self.failing.get(event.event_id, 0) > 0:
            self.failing[event.event_id] -= 1
            raise NodePortError(message="busy", node_label="node", retryable=self.retryable)
        return HandledConsultation(event.event_id, event.operation_id, None, None)


def test_handled_events_are_not_repeated_after_a_later_failure() -> None:
    loop = _Loop(_FeedOnly(3), {"evt-2": 1})
    with pytest.raises(NodePortError):
        loop.process_once()
    assert loop.cursor == "1"
    loop.process_once()
    assert loop.seen == ["evt-1", "evt-2", "evt-2", "evt-3"]
    assert loop.cursor == "3"


def test_request_that_always_fails_is_recorded_and_passed() -> None:
    loop = _Loop(_FeedOnly(2), {"evt-1": 1000})
    for _ in range(9):
        with pytest.raises(NodePortError):
            loop.process_once()
    loop.process_once()
    assert loop.seen[-1] == "evt-2"
    assert loop.cursor == "2"
    [record] = loop.handled_history
    assert record.event_id == "evt-1"
    assert record.error == "Not answered after 10 attempts. busy"


def test_a_busy_node_does_not_cost_a_request(monkeypatch: pytest.MonkeyPatch) -> None:
    loop = _Loop(_FeedOnly(1), {"evt-1": 30}, retryable=True)
    for _ in range(30):
        with pytest.raises(NodePortError):
            loop.process_once()
    assert loop.process_once()[0].error is None

    loop = _Loop(_FeedOnly(1), {"evt-1": 1000}, retryable=True)
    monkeypatch.setattr(handler, "_PATIENCE_SECONDS", 0.0)
    for _ in range(9):
        with pytest.raises(NodePortError):
            loop.process_once()
    assert loop.process_once()[0].error == "Not answered after 10 attempts. busy"


def test_background_loop_outlives_an_unexpected_failure() -> None:
    loop = _Loop(_FeedOnly(1), {})
    calls: list[int] = []

    def broken_once(*, wait_seconds: int = 0) -> list[HandledConsultation]:
        calls.append(wait_seconds)
        if len(calls) == 1:
            raise ValueError("a bug")
        stop.set()
        return []

    async def run() -> None:
        await asyncio.wait_for(loop.run_forever(stop_event=stop, poll_interval_seconds=0.01), timeout=20)

    stop = asyncio.Event()
    loop.process_once = broken_once  # type: ignore[method-assign]
    asyncio.run(run())
    assert len(calls) == 2
    assert loop.last_error == "Unexpected ValueError."


class _LoseReconcile(httpx.BaseTransport):
    def __init__(self, stub: StubNode, failure: type[httpx.TransportError]) -> None:
        self._inner = stub.transport()
        self._failure = failure

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/reconcile"):
            raise self._failure("lost", request=request)
        return self._inner.handle_request(request)


def _reconcile(failure: type[httpx.TransportError]) -> None:
    stub = build_act1_stub_node()
    port = SdkPublisherDataPort(
        node_url="http://maya-node:7100", app_token=stub.token, transport=_LoseReconcile(stub, failure)
    )
    port.reconcile_operation("op-1", idempotency_key="rec-1")


def test_lost_reply_and_unsent_request_are_told_apart() -> None:
    with pytest.raises(NodePortError) as lost:
        _reconcile(httpx.ReadError)
    assert not isinstance(lost.value, NodeUnreachableError)
    assert lost.value.retryable is False
    assert lost.value.status_code is None
    assert "may have been carried out" in lost.value.message
    with pytest.raises(NodeUnreachableError) as unsent:
        _reconcile(httpx.ConnectError)
    assert "was not sent" in unsent.value.message

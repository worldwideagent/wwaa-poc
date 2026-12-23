"""The feed cursor moves only after the application has handled an event."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

import httpx
import pytest
from wwaa_app_sdk import (
    AgentApiError,
    AgentEvent,
    EventFeedResponse,
    EventPoller,
    NodeUnreachable,
    OutcomeUnknown,
)


class _Feed:
    def __init__(self, count: int) -> None:
        self.events = [
            {"seq": str(n), "event_id": f"evt-{n}", "kind": "operation.updated", "verification": {"verified": True}}
            for n in range(1, count + 1)
        ]
        self.asked: list[str | None] = []

    def get_events(self, *, cursor=None, wait_ms=0, limit=50, kinds=None) -> EventFeedResponse:
        self.asked.append(cursor)
        after = int(cursor or 0)
        left = [event for event in self.events if int(event["seq"]) > after]
        page = left[:limit]
        body: dict[str, Any] = {
            "events": page, "next_cursor": page[-1]["seq"] if page else str(after), "has_more": len(left) > limit,
        }
        return EventFeedResponse.model_validate(body)


def _seqs(events: Any) -> list[str]:
    return [event.seq for event in events]


def test_stopping_inside_a_page_loses_nothing() -> None:
    poller = EventPoller(_Feed(3))
    handled = []
    for event in poller.iter_events(max_polls=1):
        if event.seq == "2":
            break
        handled.append(event.seq)
    assert handled == ["1"]
    assert poller.last_cursor == "1"
    assert _seqs(poller.iter_events(max_polls=1)) == ["2", "3"]


def test_an_event_that_failed_is_delivered_again() -> None:
    poller = EventPoller(_Feed(3))
    with pytest.raises(RuntimeError):
        for event in poller.iter_events(max_polls=1):
            if event.seq == "2":
                raise RuntimeError("fixture handler failed")
    assert _seqs(poller.iter_events(max_polls=1)) == ["2", "3"]


def test_the_saved_cursor_never_runs_ahead_of_the_work() -> None:
    poller = EventPoller(_Feed(3), limit=2)
    log: list[str] = []
    for event in poller.iter_events(max_polls=2, on_cursor=lambda cursor: log.append("saved " + cursor)):
        log.append("handled " + event.seq)
    assert log == ["handled 1", "saved 1", "handled 2", "saved 2", "handled 3", "saved 3"]


def test_one_poll_does_not_move_the_cursor_until_commit() -> None:
    feed = _Feed(2)
    poller = EventPoller(feed)
    page = poller.poll_once()
    assert poller.last_cursor is None
    assert _seqs(poller.poll_once().events) == ["1", "2"]
    poller.commit(page.next_cursor)
    assert poller.last_cursor == "2"
    assert poller.poll_once().events == []
    assert feed.asked == [None, None, "2"]


def test_a_restart_from_an_explicit_cursor_is_remembered() -> None:
    poller = EventPoller(_Feed(3))
    for _event in poller.iter_events(cursor="1", max_polls=1):
        break
    assert _seqs(poller.iter_events(max_polls=1)) == ["2", "3"]


def test_a_failing_event_is_tried_again_and_then_parked() -> None:
    poller = EventPoller(_Feed(3))
    handled: list[str] = []

    def handler(event: AgentEvent) -> None:
        if event.seq == "2":
            raise RuntimeError("fixture poison")
        handled.append(event.seq)

    for _attempt in range(2):
        with pytest.raises(RuntimeError, match="poison"):
            poller.handle_page(handler, max_attempts=3)
        assert poller.last_cursor == "1"
        assert not poller.parked
    assert poller.handle_page(handler, max_attempts=3) == 2
    assert handled == ["1", "3"]
    assert poller.last_cursor == "3"
    assert [(item.event.seq, item.reason) for item in poller.parked] == [("2", "RuntimeError: fixture poison")]


def _api_error(status: int, *, retryable: bool) -> AgentApiError:
    return AgentApiError(status_code=status, code="FIXTURE", title="Fixture", detail="busy", retryable=retryable)


class _AppError(Exception):
    """An application often wraps the SDK error in its own type."""


@pytest.mark.parametrize("wrapped", [False, True])
@pytest.mark.parametrize(
    ("make", "temporary"),
    [
        (lambda: _api_error(503, retryable=True), True),
        (lambda: _api_error(429, retryable=True), True),
        (lambda: _api_error(502, retryable=False), True),
        (lambda: NodeUnreachable(operation="submit_draft"), True),
        (lambda: OutcomeUnknown(operation="submit_draft", why="no answer"), True),
        (lambda: httpx.ReadTimeout("fixture"), True),
        (lambda: _api_error(422, retryable=False), False),
        (lambda: ValueError("fixture"), False),
    ],
)
def test_only_a_node_that_may_recover_gets_more_time(
    make: Callable[[], Exception], temporary: bool, wrapped: bool
) -> None:
    def handler(_event: AgentEvent) -> None:
        if wrapped:
            raise _AppError("not answered") from make()
        raise make()

    def polls_until_parked(limit: int, **options: Any) -> int:
        poller = EventPoller(_Feed(1))
        for number in range(1, limit + 1):
            try:
                poller.handle_page(handler, max_attempts=3, **options)
            except Exception:
                assert not poller.parked
            else:
                assert len(poller.parked) == 1
                return number
        return 0

    assert polls_until_parked(20) == (0 if temporary else 3)
    assert polls_until_parked(20, patience_seconds=0.0) == 3


def test_an_error_raised_from_itself_does_not_hang_the_loop() -> None:
    def handler(_event: AgentEvent) -> None:
        error = ValueError("fixture")
        raise error from error

    poller = EventPoller(_Feed(1))
    poller.handle_page(handler, max_attempts=1)
    assert len(poller.parked) == 1


def test_a_short_failure_does_not_lose_the_event() -> None:
    poller = EventPoller(_Feed(2))
    answers = iter([RuntimeError("busy"), None, None])
    handled: list[str] = []
    saved: list[str] = []

    def handler(event: AgentEvent) -> None:
        error = next(answers)
        if error is not None:
            raise error
        handled.append(event.seq)

    with pytest.raises(RuntimeError):
        poller.handle_page(handler, on_cursor=saved.append)
    assert poller.handle_page(handler, on_cursor=saved.append) == 2
    assert handled == saved == ["1", "2"]
    assert not poller.parked

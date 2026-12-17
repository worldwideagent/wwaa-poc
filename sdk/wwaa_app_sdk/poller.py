"""Long-polling helper for ``GET /agent/v1/events``.

The owner's node never calls an application (no webhooks). Applications pull
events using a durable cursor and leave cursor persistence to the caller so
the SDK remains stateless and side-effect free.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator, Sequence
from typing import Literal, Protocol

from wwaa_app_sdk.models import AgentEvent, EventFeedResponse

EventKind = Literal[
    "request.quote",
    "request.sealed_delivery",
    "request.observation",
    "request.evaluation",
    "notice.acceptance",
    "notice.dispute",
    "operation.updated",
    "approval.resolved",
    "hold.updated",
    "receipt.final",
    "sealed.received",
    "episode.captured",
    "spine.status_changed",
    "policy.epoch_changed",
    "writer.fenced",
    "bundle.updated",
]


class _EventsSource(Protocol):
    def get_events(
        self,
        *,
        cursor: str | None = None,
        wait_ms: int = 0,
        limit: int = 50,
        kinds: list[EventKind] | None = None,
    ) -> EventFeedResponse: ...


class EventPoller:
    """Stateless-persistence long-poller over the Local Agent API event feed.

    Callers pass their persisted ``cursor`` in and store ``page.next_cursor``
    (or supply an ``on_cursor`` callback to ``iter_events``).
    """

    def __init__(
        self,
        source: _EventsSource,
        *,
        wait_ms: int = 5000,
        limit: int = 50,
        kinds: Sequence[EventKind] | None = None,
    ) -> None:
        self._source = source
        self._wait_ms = wait_ms
        self._limit = limit
        self._kinds = list(kinds) if kinds is not None else None
        self.last_cursor: str | None = None

    def poll_once(
        self,
        *,
        cursor: str | None = None,
        wait_ms: int | None = None,
        limit: int | None = None,
        kinds: Sequence[EventKind] | None = None,
    ) -> EventFeedResponse:
        """Fetch one page from ``GET /agent/v1/events`` and return it with ``next_cursor``."""
        effective_cursor = cursor if cursor is not None else self.last_cursor
        effective_kinds = list(kinds) if kinds is not None else self._kinds
        page = self._source.get_events(
            cursor=effective_cursor,
            wait_ms=self._wait_ms if wait_ms is None else wait_ms,
            limit=self._limit if limit is None else limit,
            kinds=effective_kinds,
        )
        self.last_cursor = page.next_cursor
        return page

    def iter_events(
        self,
        *,
        cursor: str | None = None,
        max_polls: int | None = None,
        stop_when_empty: bool = False,
        on_cursor: Callable[[str], None] | None = None,
    ) -> Iterator[AgentEvent]:
        """Yield events across successive polls, notifying ``on_cursor`` after each page."""
        current_cursor = cursor if cursor is not None else self.last_cursor
        polls = 0
        while max_polls is None or polls < max_polls:
            page = self.poll_once(cursor=current_cursor)
            polls += 1
            yield from page.events
            current_cursor = page.next_cursor
            if on_cursor is not None:
                on_cursor(current_cursor)
            if stop_when_empty and not page.events and not page.has_more:
                break


__all__ = ["EventKind", "EventPoller"]

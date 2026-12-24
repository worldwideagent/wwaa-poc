"""Long-polling helper for ``GET /agent/v1/events``.

The owner's node never calls an application (no webhooks). Applications pull
events using a durable cursor and keep that cursor themselves.

An event is delivered at least once. The cursor moves past an event only after
the application has handled it, so an event that was being handled when the
application stopped comes again. Make each handler idempotent by ``event_id``.
"""

from __future__ import annotations

import logging
import time
from collections import deque
from collections.abc import Callable, Iterator, Sequence
from typing import NamedTuple, Protocol

import httpx

from wwaa_app_sdk.errors import AgentApiError, OutcomeUnknown
from wwaa_app_sdk.models import AgentEvent, EventFeedResponse, EventKind

_log = logging.getLogger(__name__)


class ParkedEvent(NamedTuple):
    """An event whose handler kept failing. The feed went on without it."""

    event: AgentEvent
    reason: str


class _Failing(NamedTuple):
    event_id: str
    attempts: int
    since: float


def _is_temporary(error: BaseException | None) -> bool:
    """Tell a busy or unreachable node from an event that the handler cannot deal with."""
    seen: set[int] = set()  # An application may raise an error from itself.
    while error is not None and id(error) not in seen:
        seen.add(id(error))
        if isinstance(error, AgentApiError):
            return error.retryable or error.status_code >= 500 or isinstance(error, OutcomeUnknown)
        if isinstance(error, httpx.TransportError):
            return True
        error = error.__cause__
    return False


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
    """Long-poller over the Local Agent API event feed.

    ``last_cursor`` marks the last handled event. ``handle_page`` and
    ``iter_events`` move it after each event. With ``poll_once`` the caller
    moves it, by calling ``commit``. To survive a restart, store the cursor that
    ``on_cursor`` receives and pass it back as ``cursor``.

    ``parked`` holds the latest events that ``handle_page`` gave up on. Show
    them to the owner: nothing else will act on them.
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
        self.parked: deque[ParkedEvent] = deque(maxlen=100)
        self._failing = _Failing("", 0, 0.0)

    def poll_once(
        self,
        *,
        cursor: str | None = None,
        wait_ms: int | None = None,
        limit: int | None = None,
        kinds: Sequence[EventKind] | None = None,
    ) -> EventFeedResponse:
        """Fetch one page. Call ``commit(page.next_cursor)`` once its events are handled."""
        effective_cursor = cursor if cursor is not None else self.last_cursor
        effective_kinds = list(kinds) if kinds is not None else self._kinds
        return self._source.get_events(
            cursor=effective_cursor,
            wait_ms=self._wait_ms if wait_ms is None else wait_ms,
            limit=self._limit if limit is None else limit,
            kinds=effective_kinds,
        )

    def commit(self, cursor: str) -> None:
        """Record that every event up to ``cursor`` is handled. Pass an event's ``seq`` or a ``next_cursor``."""
        self.last_cursor = cursor

    def _handled(self, position: str, on_cursor: Callable[[str], None] | None) -> None:
        if position == self.last_cursor:
            return
        self.commit(position)
        if on_cursor is not None:
            on_cursor(position)

    def handle_page(
        self,
        handler: Callable[[AgentEvent], None],
        *,
        max_attempts: int = 10,
        patience_seconds: float = 120.0,
        on_cursor: Callable[[str], None] | None = None,
    ) -> int:
        """Give each event of the next page to ``handler`` and return how many there were.

        An error from ``handler`` is raised to the caller, who waits and calls
        again. The same event then comes first. After ``max_attempts`` failures
        in a row the event is parked and the feed goes on, so that one bad event
        cannot stop all later ones. While the node is busy or out of reach, the
        event also gets at least ``patience_seconds``, so that a restart of the
        node costs no event.
        """
        page = self.poll_once()
        for event in page.events:
            try:
                handler(event)
            except Exception as exc:
                now = time.monotonic()
                if self._failing.event_id != event.event_id:
                    self._failing = _Failing(event.event_id, 0, now)
                self._failing = self._failing._replace(attempts=self._failing.attempts + 1)
                attempts, since = self._failing.attempts, self._failing.since
                if attempts < max_attempts or (_is_temporary(exc) and now - since < patience_seconds):
                    raise
                self.parked.append(ParkedEvent(event, f"{type(exc).__name__}: {exc}"))
                _log.warning("event %s (%s) parked after %d attempts: %s", event.event_id, event.kind, attempts, exc)
            self._handled(event.seq, on_cursor)
        self._handled(page.next_cursor, on_cursor)
        return len(page.events)

    def iter_events(
        self,
        *,
        cursor: str | None = None,
        max_polls: int | None = None,
        stop_when_empty: bool = False,
        on_cursor: Callable[[str], None] | None = None,
    ) -> Iterator[AgentEvent]:
        """Yield events across successive polls.

        The cursor moves past an event when the caller asks for the next one,
        and ``on_cursor`` then receives it. Leaving the loop, by ``break`` or by
        an exception, keeps the event in progress for the next call.
        """
        if cursor is not None:
            self.last_cursor = cursor

        polls = 0
        while max_polls is None or polls < max_polls:
            page = self.poll_once()
            polls += 1
            for event in page.events:
                yield event
                self._handled(event.seq, on_cursor)
            self._handled(page.next_cursor, on_cursor)
            if stop_when_empty and not page.events and not page.has_more:
                break


__all__ = ["EventKind", "EventPoller", "ParkedEvent"]

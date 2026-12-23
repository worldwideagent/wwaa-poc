"""Reading history follows the cursor to the end, or says that it stopped early."""

from __future__ import annotations

import httpx
import pytest
from wwaa_app_sdk import AgentClient


def _client(total: int, asked: list[httpx.URL], *, stuck: bool = False) -> AgentClient:
    def answer(request: httpx.Request) -> httpx.Response:
        asked.append(request.url)
        after = 0 if stuck else int(request.url.params.get("cursor", "0"))
        limit = int(request.url.params["limit"])
        page = [
            {
                "seq": str(n), "event_id": f"evt-{n}", "verification": {"verified": True},
                "kind": "receipt.final" if n == total else "operation.updated",
            }
            for n in range(after + 1, min(after + limit, total) + 1)
        ]
        if stuck:
            page = []
        return httpx.Response(200, json={
            "events": page, "next_cursor": page[-1]["seq"] if page else str(after),
            "has_more": stuck or after + limit < total,
        })
    return AgentClient("http://node.test", "fixture-token-not-a-secret", transport=httpx.MockTransport(answer))


def test_the_last_page_is_read() -> None:
    asked: list[httpx.URL] = []
    with _client(450, asked) as client:
        history = client.read_events()
    assert history.complete is True
    assert len(history.events) == 450
    assert history.events[-1].kind == "receipt.final"
    assert history.next_cursor == "450"
    assert len(asked) == 3
    assert "wait_ms=0" in str(asked[0])


def test_a_long_history_is_reported_as_incomplete_and_can_go_on() -> None:
    with _client(450, []) as client:
        first = client.read_events(max_events=300)
        rest = client.read_events(cursor=first.next_cursor)
    assert (len(first.events), first.complete) == (300, False)
    assert (len(rest.events), rest.complete) == (150, True)


def test_a_feed_that_does_not_move_ends_the_loop() -> None:
    asked: list[httpx.URL] = []
    with _client(10, asked, stuck=True) as client:
        history = client.read_events()
    assert history.complete is False
    assert len(asked) == 2


@pytest.mark.parametrize("wanted", [1, 200, 201])
def test_no_more_events_than_asked_for(wanted: int) -> None:
    with _client(450, []) as client:
        assert len(client.read_events(max_events=wanted).events) == wanted

"""Round 14: the trip page says which beat the stay has reached.

The Act 1 script still reads "Booked once", "Access code", and "Checkout" on
the pages it opens, and the lost-acknowledgement agent page still shows the
unsigned draft. Later beats replace that draft and the "what happens next" line.
The timeline is one row per node event, with that event's stage and the node's
display string when the event carried one.
"""

from __future__ import annotations

import re
from html import unescape

from conftest import client_at
from test_round12 import _HOST, _accept, _book, _Guest, _guest, _host, _links, _post
from test_round13 import _hold_display
from wwaa_app_sdk import ActionKind, AgentClient, SealedCreateRequest

from tests.stubnode import act1

_DRAFT = "Unsigned draft · UNSIGNED"
_NEXT_BOOKED = "Next: your host sends the door code"
_NEXT_DOOR = "Next: check out when you leave"
_NEXT_CHECKOUT = "Next: your host co-signs the checkout"
_NEXT_PAID = "Next: your host returns the refundable hold (by the 168 h limit)"
_NEXT_DONE = "This stay is complete. See the receipt."


def _door(guest: _Guest) -> None:
    provider = guest.provider
    with AgentClient(_HOST, provider.token, transport=provider.transport()) as host:
        host.create_sealed(
            SealedCreateRequest(
                term_cid=act1.ACT1_TERM_CID,
                recipient_authority_id="sam",
                plaintext={"secret": "code-184206", "disclosure": "static_not_person_bound"},
                valid_not_before="0",
                valid_expires_at="168",
            ),
            idempotency_key="r14-seal",
        )


def test_lost_ack_pages_keep_the_act1_script_strings() -> None:
    """The script's booking sentences stay on the agent page and the reconciled trip."""
    with _guest(quote=True) as guest:
        _accept(guest)
        guest.payer.arm_lost_ack()
        booking = _book(guest)
        agent = guest.client.get("/agent?op=" + booking).text
        assert "Unsigned draft" in agent
        assert "UNSIGNED" in agent
        assert "Decision INDETERMINATE" in agent
        assert "Sub-state PENDING" in agent
        assert "Stage UNKNOWN" in agent
        assert "Signer calls 1" in agent
        assert "The gate allowed this draft" in agent
        assert "Status unknown: checking, not retrying" in agent

        trip = guest.client.get("/trips/" + booking).text
        confirmed = _post(guest.client, "/trips/" + booking + "/reconcile", trip, follow=True)
        assert confirmed.status_code == 200
        assert "Booked once" in confirmed.text
        assert "Stage CONFIRMED" in confirmed.text
        assert "Signer calls 1" in confirmed.text
        assert "Status unknown" not in confirmed.text
        assert _NEXT_BOOKED in confirmed.text


def test_trip_next_step_follows_the_stage_reached() -> None:
    """Each stay beat names what happens next, and the unsigned draft leaves after booking."""
    with _guest(quote=True) as guest:
        _accept(guest)
        booking = _book(guest)
        booked = guest.client.get("/trips/" + booking).text
        assert _NEXT_BOOKED in booked
        assert "Booked once" in booked
        assert _DRAFT in booked
        assert _NEXT_DONE not in booked

        _door(guest)
        door = guest.client.get("/trips/" + booking).text
        assert _NEXT_DOOR in door
        assert "Booked once" in door
        assert "Access code" in _links(door)
        assert "Checkout" in _links(door)
        assert _DRAFT not in door
        assert _NEXT_BOOKED not in door

        form = guest.client.get("/checkout/" + booking)
        posted = _post(guest.client, "/checkout/" + booking, form.text, follow=True)
        assert posted.status_code == 200, posted.text
        waiting = guest.client.get("/trips/" + booking).text
        assert _NEXT_CHECKOUT in waiting
        assert "Booked once" not in waiting
        assert _DRAFT not in waiting

        _host(guest, ActionKind.OBSERVE, "action:observe", "r14-host-observe")
        paid = guest.client.get("/trips/" + booking).text
        assert _NEXT_PAID in paid
        assert "Booked once" not in paid
        assert _NEXT_CHECKOUT not in paid

        _host(guest, ActionKind.HOLD_RELEASE, "action:release", "r14-release")
        done = guest.client.get("/trips/" + booking).text
        assert _NEXT_DONE in done
        assert _DRAFT not in done
        assert "Booked once" not in done
        assert _NEXT_PAID not in done
        assert "Receipt" in _links(done)
        live = guest.client.get("/trips/" + booking + "/live")
        assert live.status_code == 200
        assert _NEXT_DONE in live.text
        assert _DRAFT not in live.text
        assert "Booked once" not in live.text


def _timeline(html: str) -> list[tuple[str, str, str]]:
    """Each timeline row: its own stage chip, the visible line, and the raw item."""
    match = re.search(r'<ol class="timeline">(.*?)</ol>', html, flags=re.DOTALL)
    assert match is not None, html
    rows: list[tuple[str, str, str]] = []
    for raw in re.findall(r"<li\b[^>]*>(.*?)</li>", match.group(1), flags=re.DOTALL):
        state_match = re.search(r'data-state="([^"]*)"', raw)
        state = state_match.group(1) if state_match else ""
        text = unescape(re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", raw)).strip())
        rows.append((state, text, raw))
    return rows


def test_trip_timeline_names_each_node_event() -> None:
    """A finished stay lists each node event in its own stage, with the node's amount."""
    with _guest(quote=True) as guest:
        _accept(guest)
        guest.payer.arm_lost_ack()
        booking = _book(guest)
        trip = guest.client.get("/trips/" + booking).text
        _post(guest.client, "/trips/" + booking + "/reconcile", trip, follow=True)
        _door(guest)
        form = guest.client.get("/checkout/" + booking)
        posted = _post(guest.client, "/checkout/" + booking, form.text, follow=True)
        assert posted.status_code == 200, posted.text
        _host(guest, ActionKind.OBSERVE, "action:observe", "r14-timeline-observe")
        payee, payee_pointer = _hold_display(guest.payer, "SETTLED", "payee_amount_display")
        _host(guest, ActionKind.HOLD_RELEASE, "action:release", "r14-timeline-release")
        returned, returned_pointer = _hold_display(guest.payer, "RELEASED", "returned_display")
        page = guest.client.get("/trips/" + booking).text
    rows = _timeline(page)
    expected = (
        ("UNKNOWN", "Booking sent; acknowledgement lost (status unknown, not retried)"),
        ("CONFIRMED", "Booking confirmed once after checking again"),
        ("", "Door code received"),
        ("CONFIRMED", "Checked out"),
        ("SETTLED", "Stay hold settled: " + payee + " to alex"),
        ("RELEASED", "Refundable hold returned: " + returned),
        ("", "Receipt ready"),
    )
    matched = _matching(rows, expected)
    assert len(rows) == len(expected)
    assert len(matched) == len(expected)
    settled = next(raw for state, text, raw in rows if state == "SETTLED" and payee in text)
    released = next(raw for state, text, raw in rows if state == "RELEASED" and returned in text)
    assert f'data-wwaa-amount="{payee}"' in settled
    assert 'data-wwaa-node-route="GET /agent/v1/events"' in settled
    assert f'data-wwaa-node-pointer="{payee_pointer}"' in settled
    assert f'data-wwaa-amount="{returned}"' in released
    assert f'data-wwaa-node-pointer="{returned_pointer}"' in released
    timeline = re.search(r'<ol class="timeline">(.*?)</ol>', page, flags=re.DOTALL)
    assert timeline is not None
    assert "Booking status changed" not in timeline.group(1)
    assert "Hold updated" not in timeline.group(1)
    assert {state for state, _text, _raw in rows} != {"SETTLED"}
    assert {state for state, _text, _raw in rows} != {"CONFIRMED"}


def _matching(
    rows: list[tuple[str, str, str]],
    expected: tuple[tuple[str, str], ...],
) -> list[tuple[str, str, str]]:
    found: list[tuple[str, str, str]] = []
    cursor = 0
    for state, sentence in expected:
        while cursor < len(rows) and not (rows[cursor][0] == state and sentence in rows[cursor][1]):
            cursor += 1
        assert cursor < len(rows), (state, sentence, [(item[0], item[1]) for item in rows])
        found.append(rows[cursor])
        cursor += 1
    return found


def test_timeline_omits_an_amount_without_a_display_twin() -> None:
    """A hold event with no display twin is named, and the page does not invent the figure."""
    client, _port = client_at("settled")
    page = client.get("/trips/op-1").text
    rows = _timeline(page)
    released = [text for state, text, _raw in rows if state == "RELEASED"]
    assert released
    assert any("Refundable hold returned" in text for text in released)
    assert all("100.044747" not in text for text in released)
    assert "Booking status changed" not in page
    assert "Hold updated" not in page

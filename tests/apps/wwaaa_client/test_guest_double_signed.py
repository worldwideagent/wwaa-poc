"""The guest is warned when the node has signed two different statements about one observation."""

from __future__ import annotations

import re
from dataclasses import replace

import httpx
import pytest
from conftest import demo_settings
from fastapi.testclient import TestClient
from test_hold_endings import _BREACH, _CLAIMS, _SECONDARY, _UNPAID, _checked_out, _close, _text
from test_round12 import _guest, _host, _settings
from wwaa_app_sdk import ActionKind
from wwaaa_client.app import create_app
from wwaaa_client.fixture import OPERATION_ID, TERM_CID, FixturePort, _receipt_checked_out
from wwaaa_client.port import EventPage, EventView, OperationView
from wwaaa_client.sdk_port import NodeAccessError, SdkLocalAgentPort

from tests.stubnode import act1, build_act1_stub_node

CODE = "EQUIVOCATION_PROVEN"
AFFECTED = "op-observe-twice"
OTHER = "op-observe-confirmed"
HOLD = "hold-" + "9" * 128
TITLE = "Warning: two different statements signed"
TERM_CID_NODE = "s512:" + "2" * 128


class MarkedPort(FixturePort):
    """The fixture at a confirmed booking, with one observation that the node has flagged."""

    def arrange(self, *, stage="CONFIRMED", code=True, event=False, readable=True, hold=HOLD, other=False):
        self.marked_stage = stage
        self.code, self.announced, self.readable, self.hold = code, event, readable, hold
        self.other = other
        return self

    def _marked(self) -> OperationView:
        booking = super().operation(OPERATION_ID)
        assert booking is not None
        return replace(
            booking, operation_id=AFFECTED, action="OBSERVE", stage=self.marked_stage,
            reason_codes=(CODE,) if self.code else (), amount=None,
        )

    def _other(self) -> OperationView:
        return replace(self._marked(), operation_id=OTHER, reason_codes=())

    def receipt(self, operation_id):
        return _receipt_checked_out() if operation_id == OPERATION_ID else None

    def operation(self, operation_id):
        if operation_id == AFFECTED:
            return self._marked() if self.readable else None
        if operation_id == OTHER and self.other:
            return self._other()
        return super().operation(operation_id)

    def list_operations(self):
        if not self.readable:
            raise NodeAccessError(503, "no answer")
        others = (self._other(),) if self.other else ()
        return (*super().list_operations(), self._marked(), *others)

    def events(self, cursor=None):
        page = super().events(cursor)
        confirmed = EventView(
            "90", "event-observed", "operation.updated", AFFECTED, None, self.marked_stage, None,
            self.marked_stage, term_cid=TERM_CID, action="OBSERVE",
        )
        rows = [*page.events, confirmed]
        if self.other:
            rows.append(EventView(
                "91", "event-other", "operation.updated", OTHER, None, "CONFIRMED", None,
                "CONFIRMED", term_cid=TERM_CID, action="OBSERVE",
            ))
        if self.announced:
            rows.append(EventView(
                "92", "event-twice", "operation.updated", AFFECTED, None, None, None, CODE,
                term_cid=TERM_CID, reason=CODE, hold_id=self.hold,
            ))
        return EventPage(tuple(rows), "92")


def _client(**how) -> TestClient:
    port = MarkedPort.at("confirmed").arrange(**how)
    return TestClient(create_app(port, demo_settings()))


def _get(client: TestClient, path: str) -> str:
    response = client.get(path)
    assert response.status_code == 200
    return response.text


PAGES = ("/search", "/trips", f"/trips/{OPERATION_ID}", f"/checkout/{OPERATION_ID}", f"/receipts/{OPERATION_ID}")


@pytest.mark.parametrize("stage", ["CONFIRMED", "UNKNOWN"])
def test_operation_with_the_code_warns_on_first_and_booking_pages(stage: str) -> None:
    client = _client(stage=stage)
    for path in PAGES:
        page = _get(client, path)
        assert page.count(TITLE) == 1, path
        assert f'operation <code class="long-id">{AFFECTED}</code>' in page
        assert "Your node signed two different statements about the same observation." in page
        assert "The statement of this operation is not sent again." in page
        assert "You can lose a bond" in page
        assert "Your node keeps to one of the two statements." in page
        assert "If you confirm the observation again, it does not sign a different one." in page
        assert "Keep the data of your node for a dispute." in page
        assert "the second statement" not in page
        assert "Do not confirm this observation again" not in page


def test_confirmed_operation_with_the_code_is_no_finished_step_but_checkout_stays() -> None:
    plain = _client(code=False)
    assert "Checked out" in _get(plain, f"/trips/{OPERATION_ID}")
    assert "Checked out" in _get(plain, "/trips")
    client = _client()
    trip = _get(client, f"/trips/{OPERATION_ID}")
    assert "Checked out" not in trip and "Checked out" not in _get(client, "/trips")
    assert f'href="/checkout/{OPERATION_ID}"' in trip and "check out when you leave" in trip
    checkout = _get(client, f"/checkout/{OPERATION_ID}")
    assert f'action="/checkout/{OPERATION_ID}"' in checkout
    assert "No checkout can be sent" not in checkout


def test_another_confirmed_observation_still_finishes_the_step() -> None:
    trip = _get(_client(other=True), f"/trips/{OPERATION_ID}")
    assert TITLE in trip
    assert "Checked out" in trip
    assert "Next: your host co-signs the checkout" in trip


def test_checkout_post_is_not_refused_because_of_the_code() -> None:
    port = MarkedPort.at("confirmed").arrange()
    client = TestClient(create_app(port, demo_settings()))
    page = _get(client, f"/checkout/{OPERATION_ID}")
    fields = {}
    for name in ("csrf", "idempotency_key"):
        match = re.search(rf'name="{name}" value="([^"]+)"', page)
        assert match is not None
        fields[name] = match.group(1)
    port.calls.clear()
    response = client.post(f"/checkout/{OPERATION_ID}", data=fields, follow_redirects=False)
    assert response.status_code == 303
    assert any(name == "submit_draft" for name, _payload in port.calls)


def test_receipt_gives_the_affected_checkout_no_success_badge_or_waiting_line() -> None:
    signed = "Checkout signed; waiting for the host to co-sign"
    path = f"/receipts/{OPERATION_ID}?checkout={AFFECTED}"
    assert signed in _get(_client(code=False), path)
    page = _get(_client(), path)
    assert signed not in page
    assert 'data-state="CONFIRMED">Stage CONFIRMED' not in page
    assert 'data-state="ALLOW">Decision ALLOW' not in page


def test_the_affected_operation_itself_shows_no_tick_or_success_colour() -> None:
    path = f"/agent?op={AFFECTED}"
    assert "\u2713" in _get(_client(code=False), path)
    page = _get(_client(), path)
    assert "\u2713" not in page
    assert 'data-state="ALLOW"' not in page
    assert 'data-state="CONFIRMED"' not in page


@pytest.mark.parametrize("readable", [False, True])
def test_the_event_alone_warns_on_pages_that_already_read_events(readable: bool) -> None:
    client = _client(code=False, event=True, readable=readable)
    for path in ("/trips", f"/trips/{OPERATION_ID}", f"/checkout/{OPERATION_ID}"):
        page = _get(client, path)
        assert page.count(TITLE) == 1, path
        assert f'hold <code class="long-id">{HOLD}</code>' in page
    trip = _get(client, f"/trips/{OPERATION_ID}")
    assert "Checked out" not in trip
    for path in ("/search", f"/receipts/{OPERATION_ID}"):
        assert TITLE not in _get(client, path)


def test_event_and_operation_give_one_warning_with_the_hold() -> None:
    page = _get(_client(event=True), "/trips")
    assert page.count(TITLE) == 1 and f'hold <code class="long-id">{HOLD}</code>' in page


def test_ids_are_escaped() -> None:
    page = _get(_client(event=True, hold="<script>x</script>"), "/search")
    assert "<script>x" not in page and "&lt;script&gt;x" in page


def test_ordinary_operation_gives_no_warning() -> None:
    client = _client(code=False)
    for path in PAGES:
        assert TITLE not in _get(client, path)


def test_pages_without_a_feed_read_events_only_for_an_affected_operation() -> None:
    port = MarkedPort.at("confirmed").arrange(code=False)
    client = TestClient(create_app(port, demo_settings()))
    for path in ("/search", f"/receipts/{OPERATION_ID}"):
        port.calls.clear()
        _get(client, path)
        assert "events" not in [name for name, _payload in port.calls]
    port.arrange(event=True)
    for path in ("/search", f"/receipts/{OPERATION_ID}"):
        port.calls.clear()
        _get(client, path)
        assert [name for name, _payload in port.calls].count("events") == 1
    port.calls.clear()
    _get(client, f"/checkout/{OPERATION_ID}")
    assert [name for name, _payload in port.calls].count("events") == 1


def _flag(guest, *, event: bool = False) -> str:
    """Mark the guest's checkout operation as the node does at its start."""
    [operation_id] = [key for key, row in guest.payer._operations.items() if row["action_kind"] == "OBSERVE"]
    guest.payer._operations[operation_id]["reason_codes"] = [CODE]
    if event:
        guest.payer.push_event(
            "operation.updated", operation_id=operation_id, term_cid=act1.ACT1_TERM_CID,
            payload={
                "operation_id": operation_id,
                "reason": CODE,
                "hold_id": "hold-act1-primary",
                "observation_slot": "checkout",
            },
        )
    return operation_id


@pytest.mark.parametrize("flagged", [False, True])
def test_the_unpaid_hold_notice_survives_the_warning(flagged: bool) -> None:
    with _guest(quote=True) as guest:
        booking = _checked_out(guest)
        _host(guest, ActionKind.OBSERVE, "action:observe", "end-observe")
        _close(guest, booking, _SECONDARY, "COVERAGE_BREACH", _BREACH, _CLAIMS)
        if flagged:
            _flag(guest)
        trip = _text(guest.client.get("/trips/" + booking).text)
        live = _text(guest.client.get("/trips/" + booking + "/live").text)
    assert (TITLE in trip) is flagged
    assert _UNPAID in trip
    assert _UNPAID in live


def test_the_stay_complete_line_survives_the_warning() -> None:
    with _guest(quote=True) as guest:
        booking = _checked_out(guest)
        _host(guest, ActionKind.OBSERVE, "action:observe", "end-observe")
        _host(guest, ActionKind.HOLD_RELEASE, "action:release", "end-release")
        plain = _text(guest.client.get("/trips/" + booking).text)
        _flag(guest)
        trip = _text(guest.client.get("/trips/" + booking).text)
    line = "This stay is complete. See the receipt."
    assert (line in plain, line in trip) == (True, True)


def test_the_trip_poll_brings_one_warning_without_a_reload() -> None:
    """The trip page is open while the node starts again and finds the two statements."""
    with _guest(quote=True) as guest:
        booking = _checked_out(guest)
        page = guest.client.get("/trips/" + booking).text
        cursor = page.split("/live?cursor=", 1)[1].split('"', 1)[0]
        _flag(guest, event=True)
        poll = guest.client.get(f"/trips/{booking}/live?cursor={cursor}")
        assert poll.status_code == 200
        after = poll.text.split("/live?cursor=", 1)[1].split('"', 1)[0]
        assert guest.client.get(f"/trips/{booking}/live?cursor={after}").status_code == 204
    assert poll.text.count(TITLE) == 1


class _Silent(httpx.BaseTransport):
    """A node that takes the connection and never answers."""

    def __init__(self) -> None:
        self.asked: list[str] = []

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        self.asked.append(request.url.path)
        raise httpx.ReadTimeout("no answer", request=request)


def test_search_asks_a_silent_node_once_and_says_the_check_failed() -> None:
    stub = build_act1_stub_node()
    silent = _Silent()
    port = SdkLocalAgentPort("http://sam-node:7100", stub.token, transport=silent)
    client = TestClient(create_app(port, _settings(stub.token)))
    try:
        page = client.get("/search")
    finally:
        port.close()
    assert page.status_code == 200
    assert len(silent.asked) == 1
    assert "The node could not be asked about two signed statements." in page.text


def test_the_sdk_port_reads_the_code_and_the_event_from_the_node() -> None:
    stub = build_act1_stub_node()
    record = stub._confirmed_record(
        op_id=AFFECTED, proposal_id="proposal-twice", action="OBSERVE",
        intent_digest="s512:" + "1" * 128, term_cid=TERM_CID_NODE,
    )
    stub._operations[AFFECTED] = {**record, "reason_codes": [CODE]}
    stub.push_event(
        "operation.updated", operation_id=AFFECTED, term_cid=TERM_CID_NODE,
        payload={"operation_id": AFFECTED, "reason": CODE, "hold_id": HOLD, "observation_slot": "checkout"},
    )
    port = SdkLocalAgentPort("http://sam-node:7100", stub.token, transport=stub.transport())
    try:
        assert [row.reason_codes for row in port.list_operations() if row.operation_id == AFFECTED] == [(CODE,)]
        announced = [row for row in port.events(None).events if row.reason == CODE]
        assert [(row.hold_id, row.stage, row.action) for row in announced] == [(HOLD, None, None)]
    finally:
        port.close()

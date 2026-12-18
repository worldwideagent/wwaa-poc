"""Host inbox story: door-code state, step order, and terminal controls."""

from conftest import ClientFactory
from test_act1_real_feed import _fresh, _hold

from tests.stubnode.act1 import fixture_digest

_MISSING_OPERATION = "ab" * 64
_SENT = "Door code sent · sealed to sam's key · static, not person-bound"


def _accept_and_seal(client_factory: ClientFactory, *, finalized_holds: bool):
    stub, _transport, port, client = _fresh(client_factory)
    term_cid = fixture_digest(31)
    episode = fixture_digest(32)
    stub.push_event(
        "notice.acceptance",
        operation_id=_MISSING_OPERATION,
        episode_id=episode,
        term_cid=term_cid,
        sender_authority_id="sam",
        payload={"max_total": "500391598"},
    )
    stub.push_event(
        "operation.updated",
        operation_id=_MISSING_OPERATION,
        term_cid=term_cid,
        sender_authority_id="alex",
        payload={
            "action_kind": "DELIVER_SEALED",
            "stage": "CONFIRMED",
            "decision": "ALLOW",
        },
    )
    if finalized_holds:
        stub._holds = [
            _hold("h1", term_cid, "OPEN", "400000000"),
            _hold("h2", term_cid, "OPEN", "100000000"),
        ]
    else:
        stub._holds = []
    port._poll_once()
    return client.get("/stays").text


def test_confirmed_sealed_delivery_replaces_the_access_form(client_factory: ClientFactory) -> None:
    page = _accept_and_seal(client_factory, finalized_holds=True)
    visible = page.split("<details", 1)[0]
    assert _SENT in visible
    assert "<h2>Send access code</h2>" not in page
    assert "Send a new code" in page
    assert "Send through node sealed delivery" in page
    assert 'name="recipient_authority_id" value="sam"' in page


_MISSING_STATUS = "The node supplied no operation status for this event."
_STORY = (
    "Quote request received (from sam, verified)",
    "Quote issued",
    "Accepted quote (",
    "Booking paid (both holds, from ledger, verified)",
    _SENT,
    "Checkout co-signed",
    "Stay hold settled:",
    "Refundable hold returned to sam",
)


def _story_page(client_factory: ClientFactory) -> str:
    stub, _transport, port, client = _fresh(client_factory)
    term_cid = fixture_digest(41)
    stub.push_event(
        "request.quote",
        episode_id=fixture_digest(42),
        sender_authority_id="sam",
        payload={"requester_authority_id": "sam"},
    )
    stub.push_event(
        "operation.updated",
        term_cid=term_cid,
        sender_authority_id="alex",
        payload={"action_kind": "QUOTE_OFFER", "stage": "CONFIRMED", "decision": "ALLOW"},
    )
    stub.push_event(
        "notice.acceptance",
        operation_id=_MISSING_OPERATION,
        episode_id=fixture_digest(43),
        term_cid=term_cid,
        sender_authority_id="sam",
        payload={"max_total": "500391598"},
    )
    for hold_id, principal in (("h1", "400000000"), ("h2", "100000000")):
        stub.push_event(
            "hold.updated",
            term_cid=term_cid,
            sender_authority_id="ledger-sequencer",
            payload={"state": "OPEN", "hold_id": hold_id, "term_cid": term_cid, "principal_amount": principal},
        )
    stub.push_event(
        "operation.updated",
        term_cid=term_cid,
        sender_authority_id="alex",
        payload={"action_kind": "DELIVER_SEALED", "stage": "CONFIRMED", "decision": "ALLOW"},
    )
    stub.push_event(
        "operation.updated",
        term_cid=term_cid,
        sender_authority_id="alex",
        payload={"action_kind": "OBSERVE", "stage": "CONFIRMED", "decision": "ALLOW"},
    )
    stub.push_event(
        "hold.updated",
        term_cid=term_cid,
        sender_authority_id="ledger-sequencer",
        payload={
            "state": "SETTLED",
            "hold_id": "h1",
            "term_cid": term_cid,
            "payee_amount": "400000000",
            "demurrage": "134292",
        },
    )
    stub.push_event(
        "hold.updated",
        term_cid=term_cid,
        sender_authority_id="ledger-sequencer",
        payload={"state": "RELEASED", "hold_id": "h2", "term_cid": term_cid, "returned": "100033558"},
    )
    stub.push_event(
        "episode.captured",
        episode_id=fixture_digest(44),
        sender_authority_id="alex",
        payload={"purpose": "openstay:discover"},
    )
    stub.push_event(
        "operation.updated",
        sender_authority_id="alex",
        payload={"action_kind": "PUBLISH", "stage": "CONFIRMED", "decision": "ALLOW"},
    )
    stub.push_event(
        "operation.updated",
        operation_id=_MISSING_OPERATION,
        sender_authority_id="alex",
        payload={},
    )
    port._poll_once()
    return client.get("/stays").text


def _outside_activity(page: str) -> str:
    return page.split('<details class="node-activity"', 1)[0]


def test_stay_card_tells_the_story_and_collapses_node_noise(client_factory: ClientFactory) -> None:
    page = _story_page(client_factory)
    visible = _outside_activity(page)
    cursor = 0
    for step in _STORY:
        found = visible.find(step, cursor)
        assert found != -1, step
        cursor = found + len(step)
    assert 'class="event-kind">Operation update' not in visible
    assert 'class="event-kind">Node event' not in visible
    assert _MISSING_STATUS not in visible
    assert 'data-wwaa-amount="500.391598 KNC"' in visible
    assert 'data-wwaa-amount="400.000000 KNC"' in visible
    assert 'data-wwaa-amount="0.134292 KNC"' in visible
    assert page.count(_SENT) == 1
    activity = page.split('<details class="node-activity"', 1)[1]
    assert "Node activity (" in page
    assert 'class="event-kind">Operation update' in activity
    assert 'class="event-kind">Node event' in activity
    assert activity.count(_MISSING_STATUS) == 1


def test_second_code_is_omitted_when_no_hold_is_finalized(client_factory: ClientFactory) -> None:
    page = _accept_and_seal(client_factory, finalized_holds=False)
    assert _SENT in page
    assert "Send a new code" not in page
    assert "<h2>Send access code</h2>" not in page
    assert "Send through node sealed delivery" not in page

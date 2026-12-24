"""Host inbox story: door-code state, step order, and terminal controls."""

from conftest import ClientFactory
from openstay_host import FixtureState
from openstay_host.inbox import _provenance, _shared_provenance
from openstay_host.models import Event
from test_act1_real_feed import _fresh, _hold, _published

from tests.stubnode.act1 import fixture_digest

_MISSING_OPERATION = "ab" * 64
_SENT = "Door code sent · sealed to sam's key · static, not person-bound"
_UNCHECKED_LEDGER = "reported by the ledger, not checked yet"


def _ledger_event(*, verified: bool) -> Event:
    return Event(
        seq=1,
        event_id="ledger-event",
        kind="hold.updated",
        operation_id=None,
        episode_id=None,
        verification="VERIFIED" if verified else "UNVERIFIED",
        app_schema_cid="fixture:app-schema:openstay-act1:v1",
        deadline=None,
        counterparty_authority_id="ledger-sequencer",
        counterparty_text="",
        sender_authority_id="ledger-sequencer",
        verified=verified,
    )


def test_ledger_provenance_reports_an_unchecked_event() -> None:
    assert _provenance(_ledger_event(verified=False), None) == _UNCHECKED_LEDGER


def test_ledger_provenance_keeps_the_checked_wording() -> None:
    assert _provenance(_ledger_event(verified=True), None) == "from ledger, verified"


def test_shared_ledger_provenance_uses_the_unchecked_wording_in_either_order() -> None:
    checked = _ledger_event(verified=True)
    unchecked = _ledger_event(verified=False)
    for events in ((unchecked, checked), (checked, unchecked)):
        assert _shared_provenance(events, None) == _UNCHECKED_LEDGER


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
        payload={"max_total": "500402792"},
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
    # Both OPEN events arrive before the node checks a checkpoint.
    "Booking paid (both holds, reported by the ledger, not checked yet)",
    _SENT,
    "Checkout co-signed",
    "Stay hold settled",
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
        payload={"max_total": "500402792"},
    )
    for hold_id, principal in (("h1", "400000000"), ("h2", "100000000")):
        stub.push_event(
            "hold.updated",
            term_cid=term_cid,
            sender_authority_id="ledger-sequencer",
            payload={"state": "OPEN", "hold_id": hold_id, "term_cid": term_cid, "principal_amount": principal},
        )
        # The node has not checked a checkpoint for either open hold.
        stub._events[-1]["verification"].update(verified=False, checkpoint_seq=None)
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
        payload={"state": "RELEASED", "hold_id": "h2", "term_cid": term_cid, "returned": "100044747"},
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
    assert 'data-wwaa-amount="500.402792 KNC"' in visible
    assert 'data-wwaa-amount="400.000000 KNC"' in visible
    assert 'data-wwaa-amount="0.134292 KNC"' in visible
    assert page.count(_SENT) == 1
    activity = page.split('<details class="node-activity"', 1)[1]
    assert "Node activity (" in page
    assert 'class="event-kind">Operation update' in activity
    assert 'class="event-kind">Node event' in activity
    assert activity.count(_MISSING_STATUS) == 1


def test_release_button_stays_hidden_when_the_hold_event_is_released(client_factory: ClientFactory) -> None:
    stub, _transport, port, client, listing = _published(client_factory)
    term_cid = listing.term_cid or ""
    stub.push_event(
        "notice.acceptance",
        operation_id=_MISSING_OPERATION,
        episode_id=fixture_digest(61),
        term_cid=term_cid,
        sender_authority_id="sam",
        payload={},
    )
    stub._holds = [
        _hold("h1", term_cid, "SETTLED", "400000000"),
        _hold("h2", term_cid, "OPEN", "100000000"),
    ]
    port._poll_once()
    ready = client.get("/stays").text
    assert ready.count("Draft refundable-hold release") == 1

    stub.push_event(
        "hold.updated",
        term_cid=term_cid,
        sender_authority_id="ledger-sequencer",
        payload={"state": "RELEASED", "hold_id": "h2", "term_cid": term_cid, "returned": "100044747"},
    )
    port._poll_once()
    released = client.get("/stays").text
    assert released.count("Draft refundable-hold release") == 0
    assert "<h2>Release the refundable hold</h2>" not in released
    assert "The refundable hold is already released" in released


def test_cosign_button_is_absent_after_checkout_or_settlement(client_factory: ClientFactory) -> None:
    waiting = client_factory(FixtureState.ACCESS_SENT).get("/stays").text
    assert waiting.count("Draft observation co-signature") == 1

    stub, _transport, port, client = _fresh(client_factory)
    term_cid = fixture_digest(62)
    stub.push_event(
        "notice.acceptance",
        operation_id=_MISSING_OPERATION,
        episode_id=fixture_digest(63),
        term_cid=term_cid,
        sender_authority_id="sam",
        payload={},
    )
    stub.push_event(
        "request.observation",
        episode_id=fixture_digest(64),
        term_cid=term_cid,
        sender_authority_id="sam",
        payload={"term_cid": term_cid, "slot": "openstay:checkout_v1"},
    )
    port._poll_once()
    assert client.get("/stays").text.count("Draft observation co-signature") == 1

    stub.push_event(
        "operation.updated",
        term_cid=term_cid,
        sender_authority_id="alex",
        payload={"action_kind": "OBSERVE", "stage": "CONFIRMED", "decision": "ALLOW"},
    )
    port._poll_once()
    assert client.get("/stays").text.count("Draft observation co-signature") == 0

    settled_stub, _transport, settled_port, settled_client = _fresh(client_factory)
    settled_stub.push_event(
        "notice.acceptance",
        operation_id=_MISSING_OPERATION,
        episode_id=fixture_digest(65),
        term_cid=term_cid,
        sender_authority_id="sam",
        payload={},
    )
    settled_stub.push_event(
        "request.observation",
        episode_id=fixture_digest(66),
        term_cid=term_cid,
        sender_authority_id="sam",
        payload={"term_cid": term_cid, "slot": "openstay:checkout_v1"},
    )
    settled_stub.push_event(
        "hold.updated",
        term_cid=term_cid,
        sender_authority_id="ledger-sequencer",
        payload={"state": "SETTLED", "hold_id": "h1", "term_cid": term_cid, "payee_amount": "400000000"},
    )
    settled_stub._holds = [_hold("h1", term_cid, "OPEN", "400000000")]
    settled_port._poll_once()
    assert settled_client.get("/stays").text.count("Draft observation co-signature") == 0


def test_second_code_is_omitted_when_no_hold_is_finalized(client_factory: ClientFactory) -> None:
    page = _accept_and_seal(client_factory, finalized_holds=False)
    assert _SENT in page
    assert "Send a new code" not in page
    assert "<h2>Send access code</h2>" not in page
    assert "Send through node sealed delivery" not in page

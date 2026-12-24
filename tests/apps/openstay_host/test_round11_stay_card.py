"""Finished-stay controls follow the real node's event order.

The payee node emits ``request.quote`` with no term, then a confirmed
``QUOTE_OFFER``. Holds open one ``hold.updated`` each, and a later event
moves each hold to ``SETTLED`` or ``RELEASED``. A block needs two of three
validator signatures, so these tests assert the feed, not a wall clock.
"""

from conftest import ClientFactory
from test_act1_real_feed import _hold, _published

from tests.stubnode.act1 import (
    ACT1_PRIMARY_BOND_LIEN_RELEASED,
    ACT1_PRIMARY_DEMURRAGE,
    ACT1_PRIMARY_LOCKED,
    ACT1_PRIMARY_PRINCIPAL,
    ACT1_PRIMARY_REBATE,
    ACT1_SECONDARY_DEMURRAGE,
    ACT1_SECONDARY_LOCKED,
    ACT1_SECONDARY_PRINCIPAL,
    ACT1_SECONDARY_RETURNED,
    fixture_digest,
    format_stub_display,
)

_QUOTE_BUTTON = "Issue quote with pinned terms"
_SECOND_CODE = "Send a new code"
_SEND_CODE = "Send through node sealed delivery"
_COSIGN = "Draft observation co-signature"
_RELEASE = "Draft refundable-hold release"
_RECONCILE = "Reconcile original operation"
_CONTROLS = (_QUOTE_BUTTON, _SECOND_CODE, _SEND_CODE, _COSIGN, _RELEASE, _RECONCILE)


def _page(port, client) -> str:
    port._poll_once()
    return client.get("/stays").text


def _quote_request(stub, episode: str, operation_id: str) -> None:
    """One ``route.interest`` as the host node records it: no term id."""
    stub.push_event(
        "request.quote",
        operation_id=operation_id,
        episode_id=episode,
        sender_authority_id="sam",
        payload={
            "topic_prefix": "offer",
            "coarse_scope": "lakes",
            "max_results": "10",
        },
    )


def _quote_offer(stub, term_cid: str) -> None:
    """Confirmed ``QUOTE_OFFER``. The event does not name the request it answers."""
    stub.push_event(
        "operation.updated",
        operation_id="op-quote-offer-1",
        term_cid=term_cid,
        sender_authority_id="alex",
        payload={"action_kind": "QUOTE_OFFER", "stage": "CONFIRMED", "decision": "ALLOW"},
    )


def _hold_open(stub, term_cid: str, hold_id: str, principal: str, locked: str) -> dict:
    """OPEN arrives before the node checks a checkpoint for the hold."""
    stub.push_event(
        "hold.updated",
        term_cid=term_cid,
        sender_authority_id="ledger-sequencer",
        payload={
            "hold_id": hold_id,
            "state": "OPEN",
            "term_cid": term_cid,
            "principal_amount": principal,
            "locked_amount": locked,
        },
    )
    event = stub._events[-1]
    event["verification"].update(verified=False, checkpoint_seq=None)
    return event


def _hold_settled(stub, term_cid: str, hold_id: str, principal: str, locked: str) -> dict:
    return stub.push_event(
        "hold.updated",
        term_cid=term_cid,
        sender_authority_id="ledger-sequencer",
        payload={
            "hold_id": hold_id,
            "state": "SETTLED",
            "term_cid": term_cid,
            "principal_amount": principal,
            "locked_amount": locked,
            "payee_amount": principal,
            "demurrage": ACT1_PRIMARY_DEMURRAGE,
            "rebate": ACT1_PRIMARY_REBATE,
            "bond_lien_released": ACT1_PRIMARY_BOND_LIEN_RELEASED,
        },
    )


def _hold_released(stub, term_cid: str, hold_id: str, principal: str, locked: str) -> dict:
    return stub.push_event(
        "hold.updated",
        term_cid=term_cid,
        sender_authority_id="ledger-sequencer",
        payload={
            "hold_id": hold_id,
            "state": "RELEASED",
            "term_cid": term_cid,
            "principal_amount": principal,
            "locked_amount": locked,
            "demurrage": ACT1_SECONDARY_DEMURRAGE,
            "returned": ACT1_SECONDARY_RETURNED,
        },
    )


def test_quote_button_tracks_each_request_in_node_order(client_factory: ClientFactory) -> None:
    stub, _transport, port, client, listing = _published(client_factory)
    term_cid = listing.term_cid or ""
    first = fixture_digest(82)
    second = fixture_digest(83)
    _quote_request(stub, first, "ab" * 64)
    asked = _page(port, client)
    assert asked.count(_QUOTE_BUTTON) == 1
    assert f'name="episode_id" value="{first}"' in asked

    _quote_offer(stub, term_cid)
    issued = _page(port, client)
    assert issued.count(_QUOTE_BUTTON) == 0
    assert "Quote issued" in issued

    _quote_request(stub, second, "cd" * 64)
    again = _page(port, client)
    assert again.count(_QUOTE_BUTTON) == 1
    assert f'name="episode_id" value="{second}"' in again
    assert f'name="episode_id" value="{first}"' not in again


def test_finished_stay_has_no_controls_and_second_code_needs_a_live_hold(
    client_factory: ClientFactory,
) -> None:
    stub, _transport, port, client, listing = _published(client_factory)
    term_cid = listing.term_cid or ""
    episode = fixture_digest(84)
    _quote_request(stub, fixture_digest(85), "ab" * 64)
    _quote_offer(stub, term_cid)
    _quote_request(stub, episode, "cd" * 64)
    stub.push_event(
        "notice.acceptance",
        operation_id="ef" * 64,
        episode_id=fixture_digest(86),
        term_cid=term_cid,
        sender_authority_id="sam",
        payload={"max_total": "500402792", "term_cid": term_cid},
    )
    _hold_open(stub, term_cid, "h1", ACT1_PRIMARY_PRINCIPAL, ACT1_PRIMARY_LOCKED)
    _hold_open(stub, term_cid, "h2", ACT1_SECONDARY_PRINCIPAL, ACT1_SECONDARY_LOCKED)
    stub._holds = [
        _hold("h1", term_cid, "OPEN", ACT1_PRIMARY_PRINCIPAL),
        _hold("h2", term_cid, "OPEN", ACT1_SECONDARY_PRINCIPAL),
    ]
    stub.push_event(
        "operation.updated",
        term_cid=term_cid,
        sender_authority_id="alex",
        payload={"action_kind": "DELIVER_SEALED", "stage": "CONFIRMED", "decision": "ALLOW"},
    )
    live = _page(port, client)
    assert live.count(_SECOND_CODE) == 1
    assert live.count(_SEND_CODE) == 1
    assert live.count(_QUOTE_BUTTON) == 1

    stub.push_event(
        "request.observation",
        episode_id=fixture_digest(87),
        term_cid=term_cid,
        sender_authority_id="sam",
        payload={"term_cid": term_cid, "slot": "openstay:checkout_v1"},
    )
    assert _page(port, client).count(_COSIGN) == 1

    _hold_settled(stub, term_cid, "h1", ACT1_PRIMARY_PRINCIPAL, ACT1_PRIMARY_LOCKED)
    stub._holds = [
        _hold("h1", term_cid, "SETTLED", ACT1_PRIMARY_PRINCIPAL),
        _hold("h2", term_cid, "OPEN", ACT1_SECONDARY_PRINCIPAL),
    ]
    settled = _page(port, client)
    assert settled.count(_SECOND_CODE) == 1
    assert settled.count(_COSIGN) == 0
    assert _RELEASE in settled

    _hold_released(stub, term_cid, "h2", ACT1_SECONDARY_PRINCIPAL, ACT1_SECONDARY_LOCKED)
    stub._holds = [
        _hold("h1", term_cid, "SETTLED", ACT1_PRIMARY_PRINCIPAL),
        _hold("h2", term_cid, "RELEASED", ACT1_SECONDARY_PRINCIPAL),
    ]
    finished = _page(port, client)
    for control in _CONTROLS:
        assert finished.count(control) == 0, control
    assert "Door code sent" in finished
    assert "Refundable hold returned to sam" in finished


def test_any_terminal_hold_pair_hides_actions(client_factory: ClientFactory) -> None:
    stub, _transport, port, client, listing = _published(client_factory)
    term_cid = listing.term_cid or ""
    stub.push_event(
        "notice.acceptance",
        operation_id="ab" * 64,
        episode_id=fixture_digest(88),
        term_cid=term_cid,
        sender_authority_id="sam",
        payload={"term_cid": term_cid},
    )
    _quote_request(stub, fixture_digest(89), "cd" * 64)
    _hold_open(stub, term_cid, "h1", ACT1_PRIMARY_PRINCIPAL, ACT1_PRIMARY_LOCKED)
    _hold_open(stub, term_cid, "h2", ACT1_SECONDARY_PRINCIPAL, ACT1_SECONDARY_LOCKED)
    stub.push_event(
        "operation.updated",
        term_cid=term_cid,
        sender_authority_id="alex",
        payload={"action_kind": "DELIVER_SEALED", "stage": "CONFIRMED", "decision": "ALLOW"},
    )
    assert _page(port, client).count(_SECOND_CODE) == 1

    _hold_settled(stub, term_cid, "h1", ACT1_PRIMARY_PRINCIPAL, ACT1_PRIMARY_LOCKED)
    _hold_settled(stub, term_cid, "h2", ACT1_SECONDARY_PRINCIPAL, ACT1_SECONDARY_LOCKED)
    finished = _page(port, client)
    for control in _CONTROLS:
        assert finished.count(control) == 0, control


def _pointer(event: dict, field: str) -> str:
    return f"/events/{int(event['seq']) - 1}/payload/{field}_display"


def _span(amount: str, pointer: str) -> str:
    return (
        f'data-wwaa-amount="{amount}" data-wwaa-node-route="GET /agent/v1/events" '
        f'data-wwaa-node-pointer="{pointer}"'
    )


def _section(page: str, caption: str) -> str:
    marker = f"<caption>{caption}</caption>"
    assert marker in page, caption
    return page.split(marker, 1)[1].split("</table>", 1)[0]


def _shown(html: str, amount: str) -> int:
    """Count rendered amounts. The visible text repeats the provenance attribute."""
    return html.count(f'data-wwaa-amount="{amount}"')


def test_finished_stay_lists_each_hold_and_settled_amount_once(client_factory: ClientFactory) -> None:
    """OPEN and terminal hold events repeat the same figures. The card shows each once."""
    stub, _transport, port, client, listing = _published(client_factory)
    term_cid = listing.term_cid or ""
    _quote_request(stub, fixture_digest(90), "ab" * 64)
    _quote_offer(stub, term_cid)
    stub.push_event(
        "notice.acceptance",
        operation_id="cd" * 64,
        episode_id=fixture_digest(91),
        term_cid=term_cid,
        sender_authority_id="sam",
        payload={"max_total": "500402792", "term_cid": term_cid},
    )
    opened_stay = _hold_open(stub, term_cid, "h1", ACT1_PRIMARY_PRINCIPAL, ACT1_PRIMARY_LOCKED)
    opened_bond = _hold_open(stub, term_cid, "h2", ACT1_SECONDARY_PRINCIPAL, ACT1_SECONDARY_LOCKED)
    stub.push_event(
        "operation.updated",
        term_cid=term_cid,
        sender_authority_id="alex",
        payload={"action_kind": "DELIVER_SEALED", "stage": "CONFIRMED", "decision": "ALLOW"},
    )
    settled = _hold_settled(stub, term_cid, "h1", ACT1_PRIMARY_PRINCIPAL, ACT1_PRIMARY_LOCKED)
    released = _hold_released(stub, term_cid, "h2", ACT1_SECONDARY_PRINCIPAL, ACT1_SECONDARY_LOCKED)
    stub._holds = [
        _hold("h1", term_cid, "SETTLED", ACT1_PRIMARY_PRINCIPAL),
        _hold("h2", term_cid, "RELEASED", ACT1_SECONDARY_PRINCIPAL),
    ]
    page = _page(port, client)
    visible = page.split('<details class="node-activity"', 1)[0]
    story = visible.split('<ol class="story">', 1)[1].split("</ol>", 1)[0]
    for line in (
        "Quote request received",
        "Quote issued",
        "Accepted quote",
        # OPEN holds have no checkpoint check yet; their closing events are verified.
        "Booking paid (both holds, reported by the ledger, not checked yet)",
        "Door code sent",
        "Stay hold settled",
        "Refundable hold returned to sam",
    ):
        assert line in story, line
    assert "Stay hold settled:" not in story
    assert "SETTLED" in story
    assert "RELEASED" in story

    primary = format_stub_display(ACT1_PRIMARY_PRINCIPAL)
    primary_locked = format_stub_display(ACT1_PRIMARY_LOCKED)
    secondary = format_stub_display(ACT1_SECONDARY_PRINCIPAL)
    secondary_locked = format_stub_display(ACT1_SECONDARY_LOCKED)
    stay_decay = format_stub_display(ACT1_PRIMARY_DEMURRAGE)
    bond_decay = format_stub_display(ACT1_SECONDARY_DEMURRAGE)
    carry = format_stub_display(ACT1_PRIMARY_REBATE)
    bond = format_stub_display(ACT1_PRIMARY_BOND_LIEN_RELEASED)
    returned = format_stub_display(ACT1_SECONDARY_RETURNED)
    accepted = format_stub_display("500402792")

    holds = _section(visible, "Holds")
    assert holds.find("Stay hold") < holds.find("Refundable hold")
    assert holds.count("Stay hold") == 1
    assert holds.count("Refundable hold") == 1
    assert ">SETTLED<" in holds or "SETTLED" in holds
    assert "RELEASED" in holds
    for amount in (primary, primary_locked, secondary, secondary_locked):
        assert _shown(holds, amount) == 1, amount
    assert _span(primary, _pointer(settled, "principal_amount")) in holds
    assert _span(primary_locked, _pointer(settled, "locked_amount")) in holds
    assert _span(secondary, _pointer(released, "principal_amount")) in holds
    assert _span(secondary_locked, _pointer(released, "locked_amount")) in holds
    assert _pointer(opened_stay, "principal_amount") not in page
    assert _pointer(opened_bond, "principal_amount") not in page

    settled_table = _section(visible, "Settled amounts")
    cursor = 0
    for needle in (
        "Paid to you",
        primary,
        "Demurrage to commons",
        stay_decay,
        "Demurrage to commons",
        bond_decay,
        "Carry returned to guest",
        carry,
        "Bond lien released",
        bond,
        "Refundable hold returned to sam",
        returned,
    ):
        found = settled_table.find(needle, cursor)
        assert found != -1, needle
        cursor = found + len(needle)
    assert _span(primary, _pointer(settled, "payee_amount")) in settled_table
    assert _span(stay_decay, _pointer(settled, "demurrage")) in settled_table
    assert _span(bond_decay, _pointer(released, "demurrage")) in settled_table
    assert _span(carry, _pointer(settled, "rebate")) in settled_table
    assert _span(bond, _pointer(settled, "bond_lien_released")) in settled_table
    assert _span(returned, _pointer(released, "returned")) in settled_table

    assert "Hold principal" not in page
    assert _shown(page, accepted) == 1
    assert _shown(page, primary_locked) == 1
    assert _shown(page, secondary) == 1
    assert _shown(page, secondary_locked) == 1
    assert _shown(page, stay_decay) == 1
    assert _shown(page, bond_decay) == 1
    assert _shown(page, carry) == 1
    assert _shown(page, bond) == 1
    assert _shown(page, returned) == 1
    # Principal and "Paid to you" are the same node string, in two labelled rows.
    assert _shown(page, primary) == 2

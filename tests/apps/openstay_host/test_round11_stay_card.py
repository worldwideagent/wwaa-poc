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


def _hold_open(stub, term_cid: str, hold_id: str, principal: str, locked: str) -> None:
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


def _hold_settled(stub, term_cid: str, hold_id: str, principal: str, locked: str) -> None:
    stub.push_event(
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


def _hold_released(stub, term_cid: str, hold_id: str, principal: str, locked: str) -> None:
    stub.push_event(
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
        payload={"max_total": "500391598", "term_cid": term_cid},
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

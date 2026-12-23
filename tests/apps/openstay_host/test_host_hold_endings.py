"""Holds that did not simply settle or go back.

A coverage breach closed with less money than it owed: the seller must see what is
still open, and the page must never call it settled or returned. A RELEASED hold that
names a payee amount was divided, so the whole of it did not go back to the guest.
"""

import html
from typing import Any

import pytest
from conftest import ClientFactory
from test_act1_real_feed import _hold, _published
from test_amount_provenance import assert_provenance
from test_round11_stay_card import _hold_open, _hold_released, _hold_settled, _page, _pointer, _section, _span
from test_round12_mobile import _parse

from tests.stubnode.act1 import (
    ACT1_PRIMARY_LOCKED,
    ACT1_PRIMARY_PRINCIPAL,
    ACT1_SECONDARY_LOCKED,
    ACT1_SECONDARY_PRINCIPAL,
    ACT1_SECONDARY_RETURNED,
    fixture_digest,
    format_stub_display,
)

_SHORT = "closed, but part of what it owed was not paid"
_RELEASE = "Draft refundable-hold release"
_PAID, _BACK, _DECAY, _LIEN = "39990000", "59985000", "114514", "89000"
_OWED_ALL, _OWED_ALEX, _OWED_SAM, _SECURED = "25000", "10000", "15000", "1000"


def _accepted(client_factory: ClientFactory):
    stub, _transport, port, client, listing = _published(client_factory)
    term_cid = listing.term_cid or ""
    stub.push_event(
        "notice.acceptance",
        operation_id="ab" * 64,
        episode_id=fixture_digest(95),
        term_cid=term_cid,
        sender_authority_id="sam",
        payload={"term_cid": term_cid},
    )
    _hold_open(stub, term_cid, "h1", ACT1_PRIMARY_PRINCIPAL, ACT1_PRIMARY_LOCKED)
    _hold_open(stub, term_cid, "h2", ACT1_SECONDARY_PRINCIPAL, ACT1_SECONDARY_LOCKED)
    return stub, port, client, term_cid


def _closed(stub: Any, term_cid: str, hold_id: str, state: str, **amounts: str) -> dict[str, Any]:
    """The node's closing event. Each amount carries the display string the node wrote."""
    figures = {**amounts, **{f"{key}_display": format_stub_display(value) for key, value in amounts.items()}}
    return stub.push_event(
        "hold.updated",
        term_cid=term_cid,
        sender_authority_id="ledger-sequencer",
        payload={"hold_id": hold_id, "state": state, "term_cid": term_cid, **figures},
    )


def _claim(account_ref: str, amount: str, secured: str) -> dict[str, str]:
    return {
        "account_ref": account_ref,
        "amount": amount,
        "amount_display": format_stub_display(amount),
        "secured_amount": secured,
        "secured_amount_display": format_stub_display(secured),
    }


def _breach(stub: Any, port: Any, term_cid: str, hold_id: str) -> tuple[dict[str, Any], dict[str, Any]]:
    event = _closed(
        stub,
        term_cid,
        hold_id,
        "COVERAGE_BREACH",
        payee_amount=_PAID,
        returned=_BACK,
        demurrage=_DECAY,
        bond_lien_released=_LIEN,
        breach_open=_OWED_ALL,
        breach_secured=_SECURED,
    )
    row = _hold(hold_id, term_cid, "COVERAGE_BREACH", ACT1_SECONDARY_PRINCIPAL)
    row["open_claims"] = [
        _claim(f"spendable:{port.account_id}", _OWED_ALEX, _SECURED),
        _claim("spendable:sam", _OWED_SAM, "0"),
    ]
    return event, row


def _story(page: str) -> str:
    return html.unescape(page.split('<ol class="story">', 1)[1].split("</ol>", 1)[0])


def _card(page: str, title_id: str) -> str:
    marker = f'<h2 id="{title_id}">'
    assert marker in page, title_id
    return page.split(marker, 1)[1].split("</section>", 1)[0]


def _amount_after(text: str, label: str) -> str:
    """The first marked amount after one label."""
    assert label in text, label
    return text.split(label, 1)[1].split('data-wwaa-amount="', 1)[1].split('"', 1)[0]


def test_a_breach_shows_the_seller_what_is_still_owed(client_factory: ClientFactory) -> None:
    stub, port, client, term_cid = _accepted(client_factory)
    _hold_settled(stub, term_cid, "h1", ACT1_PRIMARY_PRINCIPAL, ACT1_PRIMARY_LOCKED)
    event, row = _breach(stub, port, term_cid, "h2")
    stub._holds = [_hold("h1", term_cid, "SETTLED", ACT1_PRIMARY_PRINCIPAL), row]
    page = _page(port, client)

    story = _story(page)
    assert f"Refundable hold {_SHORT} COVERAGE_BREACH" in story
    assert "RELEASED" not in page
    assert "Refundable hold returned" not in page
    assert "COVERAGE_BREACH" in _section(page, "Holds")

    short = _section(page, "Not fully paid")
    for label, amount in (
        ("Still owed to you (refundable hold)", _OWED_ALEX),
        ("Still owed to sam (refundable hold)", _OWED_SAM),
        ("Still owed in total (refundable hold)", _OWED_ALL),
        ("Secured part of what is owed (refundable hold)", _SECURED),
        ("Paid to you (refundable hold)", _PAID),
        ("Returned to sam (refundable hold)", _BACK),
        ("Demurrage to commons (refundable hold)", _DECAY),
        ("Bond lien released (refundable hold)", _LIEN),
    ):
        assert _amount_after(short, label) == format_stub_display(amount), label
    assert _span(format_stub_display(_OWED_ALL), _pointer(event, "breach_open")) in short
    assert _span(format_stub_display(_SECURED), _pointer(event, "breach_secured")) in short
    assert 'data-wwaa-node-pointer="/holds/1/open_claims/0/amount_display"' in short

    settled = _section(page, "Settled amounts")
    assert "Paid to you" in settled
    assert "refundable hold" not in settled.casefold()
    for amount in (_PAID, _BACK, _DECAY, _LIEN, _OWED_ALL):
        assert format_stub_display(amount) not in settled

    for table in _parse(page).tables:
        assert "ledger-stack" in table.classes, table.caption
        assert all("ledger-block" in block.classes and block.labels for block in table.blocks), table.caption
    assert assert_provenance(client.get("/stays"), stub)


def test_a_breach_offers_no_release_and_is_not_called_released(client_factory: ClientFactory) -> None:
    """The event can arrive before the hold list. Either report ends the form."""
    stub, port, client, term_cid = _accepted(client_factory)
    _hold_settled(stub, term_cid, "h1", ACT1_PRIMARY_PRINCIPAL, ACT1_PRIMARY_LOCKED)
    settled = _hold("h1", term_cid, "SETTLED", ACT1_PRIMARY_PRINCIPAL)
    stub._holds = [settled, _hold("h2", term_cid, "OPEN", ACT1_SECONDARY_PRINCIPAL)]
    assert _RELEASE in _page(port, client)

    _event, row = _breach(stub, port, term_cid, "h2")
    for second in (stub._holds[1], row):
        stub._holds = [settled, second]
        page = _page(port, client)
        assert _RELEASE not in page
        assert f"The refundable hold {_SHORT}" in page
        assert "already released" not in page


def test_a_breach_known_only_from_the_hold_list_is_shown(client_factory: ClientFactory) -> None:
    stub, port, client, term_cid = _accepted(client_factory)
    _event, row = _breach(stub, port, term_cid, "h2")
    stub._events.pop()
    stub._holds = [_hold("h1", term_cid, "OPEN", ACT1_PRIMARY_PRINCIPAL), row]
    page = _page(port, client)
    assert "COVERAGE_BREACH" in _section(page, "Holds")
    short = _section(page, "Not fully paid")
    assert _amount_after(short, "Still owed to you (refundable hold)") == format_stub_display(_OWED_ALEX)
    assert _amount_after(short, "Secured part owed to you (refundable hold)") == format_stub_display(_SECURED)
    assert _amount_after(short, "Secured part owed to sam (refundable hold)") == format_stub_display("0")


def test_a_breached_stay_hold_is_not_awaiting_settlement(client_factory: ClientFactory) -> None:
    stub, port, client, term_cid = _accepted(client_factory)
    _event, row = _breach(stub, port, term_cid, "h1")
    second = _hold("h2", term_cid, "OPEN", ACT1_SECONDARY_PRINCIPAL)
    # The event can arrive before the hold list.
    for first in (_hold("h1", term_cid, "OPEN", ACT1_PRIMARY_PRINCIPAL), row):
        stub._holds = [first, second]
        page = _page(port, client)
        assert f"Stay hold {_SHORT} COVERAGE_BREACH" in _story(page)
        assert "Stay hold settled" not in page
        assert "Settled amounts" not in page
        assert "The stay hold is not settled yet" not in page
        assert "The stay hold closed without full payment" in page


@pytest.mark.parametrize(
    ("amounts", "reason"),
    [
        ({"returned": ACT1_PRIMARY_LOCKED}, "The stay hold is not settled yet"),
        ({"payee_amount": "300000000", "returned": "100000000"}, "The stay hold closed without a settlement"),
        ({"payee_amount": "400000000", "returned": "0"}, "The stay hold closed without a settlement"),
    ],
)
def test_a_released_stay_hold_is_not_called_unpaid(
    client_factory: ClientFactory, amounts: dict[str, str], reason: str
) -> None:
    """A decision can give the seller the whole hold. A plain release keeps its words."""
    stub, port, client, term_cid = _accepted(client_factory)
    _closed(stub, term_cid, "h1", "RELEASED", **amounts)
    stub._holds = [
        _hold("h1", term_cid, "RELEASED", ACT1_PRIMARY_PRINCIPAL),
        _hold("h2", term_cid, "OPEN", ACT1_SECONDARY_PRINCIPAL),
    ]
    page = _page(port, client)
    assert reason in page
    assert "without full payment" not in page
    assert _RELEASE not in page


def test_earnings_keep_a_breach_apart(client_factory: ClientFactory) -> None:
    stub, port, client, term_cid = _accepted(client_factory)
    _event, row = _breach(stub, port, term_cid, "h2")
    stub._holds = [_hold("h1", term_cid, "OPEN", ACT1_PRIMARY_PRINCIPAL), row]
    port._poll_once()
    response = client.get("/earnings")
    page = response.text

    # What a breached hold paid is no settled earning.
    assert "Not reported by node" in page.split("<span>Settled earnings</span>", 1)[1].split("</div>", 1)[0]
    assert "No settled amounts yet." in _card(page, "postings-title")
    assert "COVERAGE_BREACH" not in _card(page, "returned-title")

    holds = _card(page, "holds-title")
    assert f"Closed, but {_SHORT.split('but ', 1)[1]}." in holds
    assert _amount_after(holds, "Still owed to you") == format_stub_display(_OWED_ALEX)
    assert _amount_after(holds, "Secured part owed to you") == format_stub_display(_SECURED)
    assert _amount_after(holds, "Still owed to sam") == format_stub_display(_OWED_SAM)
    assert _amount_after(holds, "Secured part owed to sam") == format_stub_display("0")

    short = _card(page, "breach-title")
    for label, amount in (
        ("Still owed in total", _OWED_ALL),
        ("Secured part of what is owed", _SECURED),
        ("Paid to Alex from the hold", _PAID),
        ("Returned to guest from the hold", _BACK),
    ):
        assert _amount_after(short, f"{label} · COVERAGE_BREACH") == format_stub_display(amount), label
    assert assert_provenance(response, stub)

    _hold_settled(stub, term_cid, "h1", ACT1_PRIMARY_PRINCIPAL, ACT1_PRIMARY_LOCKED)
    port._poll_once()
    assert _amount_after(client.get("/earnings").text, "Settled earnings") == format_stub_display(
        ACT1_PRIMARY_PRINCIPAL
    )


def test_a_divided_release_shows_what_each_party_got(client_factory: ClientFactory) -> None:
    stub, port, client, term_cid = _accepted(client_factory)
    _closed(
        stub,
        term_cid,
        "h2",
        "RELEASED",
        payee_amount="30000000",
        returned="70040000",
        demurrage="49514",
        bond_lien_released=_LIEN,
    )
    _hold_settled(stub, term_cid, "h1", ACT1_PRIMARY_PRINCIPAL, ACT1_PRIMARY_LOCKED)
    stub._holds = [
        _hold("h1", term_cid, "SETTLED", ACT1_PRIMARY_PRINCIPAL),
        _hold("h2", term_cid, "RELEASED", ACT1_SECONDARY_PRINCIPAL),
    ]
    page = _page(port, client)
    assert "Refundable hold divided between you and sam RELEASED" in _story(page)
    assert "Refundable hold returned" not in page
    assert "Not fully paid" not in page
    settled = _section(page, "Settled amounts")
    assert _amount_after(settled, "Paid to you (refundable hold)") == format_stub_display("30000000")
    assert _amount_after(settled, "Returned to sam (refundable hold)") == format_stub_display("70040000")
    assert _amount_after(settled, "Bond lien released (refundable hold)") == format_stub_display(_LIEN)
    assert _amount_after(settled, ">Paid to you<") == format_stub_display(ACT1_PRIMARY_PRINCIPAL)

    earnings = client.get("/earnings").text
    assert "Refundable hold returned" not in earnings
    assert _amount_after(earnings, "Settled earnings") == format_stub_display(ACT1_PRIMARY_PRINCIPAL)
    paid = _amount_after(_card(earnings, "postings-title"), "Paid to Alex from the hold · RELEASED")
    assert paid == format_stub_display("30000000")
    back = _amount_after(_card(earnings, "returned-title"), "Returned to guest from the hold · RELEASED")
    assert back == format_stub_display("70040000")


def test_a_part_returned_before_the_settlement_is_no_carry(client_factory: ClientFactory) -> None:
    stub, port, client, term_cid = _accepted(client_factory)
    _closed(
        stub, term_cid, "h1", "SETTLED",
        payee_amount="370000000", returned="30000000", rebate="178986", demurrage="134292",
    )
    stub._holds = [_hold("h1", term_cid, "SETTLED", ACT1_PRIMARY_PRINCIPAL)]
    settled = _section(_page(port, client), "Settled amounts")
    assert _amount_after(settled, "Paid to you (stay hold)") == format_stub_display("370000000")
    assert _amount_after(settled, "Returned to sam (stay hold)") == format_stub_display("30000000")
    assert _amount_after(settled, "Carry returned to guest (stay hold)") == format_stub_display("178986")
    assert "Refundable hold returned" not in settled
    earnings = client.get("/earnings").text
    back = _amount_after(_card(earnings, "returned-title"), "Returned to guest from the hold · SETTLED")
    assert back == format_stub_display("30000000")
    assert "Refundable hold returned" not in earnings


@pytest.mark.parametrize(
    ("hold_id", "payee_amount", "returned", "text"),
    [
        ("h1", "0", ACT1_PRIMARY_LOCKED, "Stay hold returned to sam"),
        ("h2", "0", ACT1_SECONDARY_LOCKED, "Refundable hold returned to sam"),
        ("h2", "100000000", "0", "Refundable hold paid to you"),
    ],
)
def test_a_release_with_one_receiver_names_that_party(
    client_factory: ClientFactory, hold_id: str, payee_amount: str, returned: str, text: str
) -> None:
    stub, port, client, term_cid = _accepted(client_factory)
    _closed(stub, term_cid, hold_id, "RELEASED", payee_amount=payee_amount, returned=returned)
    page = _page(port, client)
    assert f"{text} RELEASED" in _story(page)
    assert "divided" not in page
    settled = _section(page, "Settled amounts")
    assert format_stub_display(payee_amount) in settled
    assert format_stub_display(returned) in settled


def test_ordinary_endings_keep_their_words(client_factory: ClientFactory) -> None:
    stub, port, client, term_cid = _accepted(client_factory)
    _hold_settled(stub, term_cid, "h1", ACT1_PRIMARY_PRINCIPAL, ACT1_PRIMARY_LOCKED)
    _hold_released(stub, term_cid, "h2", ACT1_SECONDARY_PRINCIPAL, ACT1_SECONDARY_LOCKED)
    stub._holds = [
        _hold("h1", term_cid, "SETTLED", ACT1_PRIMARY_PRINCIPAL),
        _hold("h2", term_cid, "RELEASED", ACT1_SECONDARY_PRINCIPAL),
    ]
    page = _page(port, client)
    story = _story(page)
    assert "Stay hold settled SETTLED" in story
    assert "Refundable hold returned to sam RELEASED" in story
    settled = _section(page, "Settled amounts")
    assert _amount_after(settled, ">Paid to you<") == format_stub_display(ACT1_PRIMARY_PRINCIPAL)
    returned = format_stub_display(ACT1_SECONDARY_RETURNED)
    assert _amount_after(settled, ">Refundable hold returned to sam<") == returned
    assert "The refundable hold is already released" in page

    earnings = client.get("/earnings").text
    assert "Stay settlement to Alex · SETTLED" in _card(earnings, "postings-title")
    assert _amount_after(_card(earnings, "returned-title"), "Refundable hold returned · RELEASED") == returned
    for text in (page, earnings):
        for word in ("Not fully paid", "Still owed", "Secured part", "from the hold", "divided"):
            assert word not in text, word

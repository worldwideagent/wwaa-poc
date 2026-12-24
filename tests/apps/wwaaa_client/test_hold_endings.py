"""Holds that did not simply settle or go back, as the guest sees them.

A coverage breach closed with less than it owed. No page calls it settled,
returned, still held or complete, and each page names what is still owed and
how much of that is secured. A divided hold shows both parts. Every amount is
the node's own display string at its own place in the node's answer.
"""

from __future__ import annotations

import re
from html import unescape
from typing import Any

import pytest
from test_display import _check_page
from test_forms import _post as _post_form
from test_portable_wallet import _wallet
from test_round12 import _accept, _book, _Guest, _guest, _host, _post
from test_round14 import _timeline
from wwaa_app_sdk import ActionKind, load_openapi_snapshot

from tests.stubnode import act1

_PRIMARY, _SECONDARY = act1.ACT1_HOLD_PRIMARY_ID, act1.ACT1_HOLD_SECONDARY_ID
_COMPLETE = "This stay is complete. See the receipt."
_UNPAID = (
    "A hold closed with too little money. The rest is not paid automatically. "
    "The receipt shows what is still owed."
)
_CLAIMS = (("spendable:alex", "10000", "0"), ("spendable:sam", "15000", "0"))
_BREACH = {
    "payee_amount": "39990000",
    "returned": "59985000",
    "demurrage": "114514",
    "bond_lien_released": "89000",
    "breach_open": "25000",
    "breach_secured": "0",
}
_BREACH_TEXT = (
    "Hold not fully covered Still owed 0.025000 KNC Secured part of it 0.000000 KNC "
    "Paid to alex 39.990000 KNC Paid back to you 59.985000 KNC"
)


def _with_displays(**amounts: str) -> dict[str, str]:
    shown = {name + "_display": act1.format_stub_display(digits) for name, digits in amounts.items()}
    return {**amounts, **shown}


def _close(
    guest: _Guest,
    booking: str,
    hold_id: str,
    state: str,
    figures: dict[str, str],
    claims: tuple[tuple[str, str, str], ...] = (),
) -> None:
    """Close one hold on the guest's node: the hold row, then the event."""
    row: dict[str, Any] = next(hold for hold in guest.payer._holds if hold["hold_id"] == hold_id)
    row.update(
        state=state,
        **_with_displays(live_amount="0"),
        open_claims=[
            {"account_ref": account, **_with_displays(amount=amount, secured_amount=secured)}
            for account, amount, secured in claims
        ],
    )
    guest.payer.push_event(
        "hold.updated",
        operation_id=booking,
        term_cid=act1.ACT1_TERM_CID,
        sender_authority_id="ledger-sequencer",
        payload={
            "hold_id": hold_id,
            "state": state,
            "term_cid": act1.ACT1_TERM_CID,
            "principal_amount": row["principal_amount"],
            "locked_amount": row["locked_amount"],
            **_with_displays(**figures),
        },
    )


def _checked_out(guest: _Guest) -> str:
    """Book and check out. The host has not signed yet."""
    _accept(guest)
    booking = _book(guest)
    form = guest.client.get("/checkout/" + booking)
    assert _post(guest.client, "/checkout/" + booking, form.text, follow=True).status_code == 200
    return booking


def _text(html: str) -> str:
    return unescape(re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", html)))


def _pages(guest: _Guest, booking: str) -> dict[str, str]:
    """The visible text of every page that speaks of the hold. Each amount is checked against the node."""
    snapshot = load_openapi_snapshot()
    pages: dict[str, str] = {}
    for name, path in (
        ("list", "/trips"),
        ("trip", "/trips/" + booking),
        ("live", "/trips/" + booking + "/live"),
        ("wallet", "/wallet"),
        ("receipt", "/receipts/" + booking),
        ("checkout", "/checkout/" + booking),
    ):
        response = guest.client.get(path)
        assert response.status_code == 200, path
        _check_page(response.text, guest.payer, snapshot)
        pages[name] = _text(response.text)
    return pages


def test_a_breach_names_the_open_and_the_secured_amount_on_every_page() -> None:
    with _guest(quote=True) as guest:
        booking = _checked_out(guest)
        _host(guest, ActionKind.OBSERVE, "action:observe", "end-observe")
        _close(guest, booking, _SECONDARY, "COVERAGE_BREACH", _BREACH, _CLAIMS)
        pages = _pages(guest, booking)
        rows = _timeline(guest.client.get("/trips/" + booking).text)

    assert (rows[-1][0], rows[-1][1]) == ("COVERAGE_BREACH", "! COVERAGE_BREACH " + _BREACH_TEXT)
    assert _BREACH_TEXT in pages["list"]
    for name in ("trip", "wallet"):
        assert (
            "! COVERAGE_BREACH Still owed to alex 0.010000 KNC Secured part of it 0.000000 KNC "
            "Still owed to sam 0.015000 KNC Secured part of it 0.000000 KNC"
        ) in pages[name]
    for name in ("trip", "live"):
        assert _UNPAID in pages[name]
        assert "Unsigned draft" not in pages[name]
    for line in (
        "hold not fully covered: still owed 0.025000 KNC",
        "hold not fully covered: secured part of what is owed 0.000000 KNC",
        "hold not fully covered: paid to counterparty 39.990000 KNC",
        "hold not fully covered: paid back to you 59.985000 KNC",
        "counterparty proceeds 400.000000 KNC",
    ):
        assert line in pages["receipt"]
    assert "Net cost" not in pages["receipt"]

    for name, text in pages.items():
        assert _COMPLETE not in text, name
        assert "refundable hold returned" not in text.casefold(), name
        assert "still held" not in text and "stays held" not in text, name
        assert "RELEASED" not in text, name
    assert "Stay paid to host" not in pages["list"]
    assert "The stay hold ( 400.000000 KNC ) is paid to the host." in pages["checkout"]


def test_a_breach_outlasts_the_return_of_the_other_hold() -> None:
    """The refundable hold comes back later. The stay is still not complete."""
    with _guest(quote=True) as guest:
        booking = _checked_out(guest)
        _close(guest, booking, _PRIMARY, "COVERAGE_BREACH", _BREACH, _CLAIMS)
        before = _pages(guest, booking)
        # The other hold is open: only that one is held, and nobody waits for the host's signature.
        assert "Held refundable hold still held 100.089514 KNC" in before["receipt"]
        assert "exposure" not in before["receipt"]
        waiting = guest.client.get("/trips/" + booking).text
        assert "Checked out (waiting for host)" not in _text(guest.client.get("/trips").text)
        assert "Next: your host co-signs the checkout" not in _text(waiting)
        assert "is paid to the host" not in before["checkout"]
        assert "The refundable hold stays held ( 100.000000 KNC )." in before["checkout"]

        _host(guest, ActionKind.HOLD_RELEASE, "action:release", "end-release")
        after = _pages(guest, booking)
    assert _BREACH_TEXT in after["list"]
    assert "Refundable hold returned" not in after["list"]
    assert _UNPAID in after["trip"] and _COMPLETE not in after["trip"]
    assert "✓ RELEASED Refundable hold returned: 100.044747 KNC" in after["trip"]
    assert "Stay hold settled" not in after["trip"]


def test_a_receipt_after_a_breach_does_not_wait_for_the_host() -> None:
    with _guest(quote=True) as guest:
        booking = _checked_out(guest)
        receipt = guest.port.receipt(booking)
        assert receipt is not None and receipt.awaiting_host
        assert [line.label for line in receipt.held] == ["refundable hold still held", "exposure"]
        for hold_id in (_PRIMARY, _SECONDARY):
            _close(guest, booking, hold_id, "COVERAGE_BREACH", _BREACH, _CLAIMS)
        receipt = guest.port.receipt(booking)
        listed = _text(guest.client.get("/trips").text)
    assert receipt is not None and not receipt.awaiting_host
    assert receipt.held == () and receipt.net_cost is None
    # Two holds, two open amounts. The app does not add them.
    assert listed.count("Still owed 0.025000 KNC") == 2
    assert f"{2 * 0.025:.6f}" not in listed


def test_a_divided_hold_shows_both_parts() -> None:
    with _guest(quote=True) as guest:
        booking = _checked_out(guest)
        _host(guest, ActionKind.OBSERVE, "action:observe", "end-observe")
        _close(
            guest,
            booking,
            _SECONDARY,
            "RELEASED",
            {"payee_amount": "30000000", "returned": "70040000", "demurrage": "49514", "bond_lien_released": "89554"},
        )
        pages = _pages(guest, booking)
        rows = _timeline(guest.client.get("/trips/" + booking).text)
    both = "Hold divided Returned to you 70.040000 KNC Paid to alex 30.000000 KNC"
    assert (rows[-1][0], rows[-1][1]) == ("RELEASED", "✓ RELEASED " + both)
    assert both in pages["list"]
    assert _COMPLETE in pages["trip"]
    for line in (
        "counterparty proceeds 400.000000 KNC",
        "divided hold: part paid to counterparty 30.000000 KNC",
        "divided hold: part returned to you 70.040000 KNC",
    ):
        assert line in pages["receipt"]
    for name, text in pages.items():
        assert "refundable hold returned" not in text.casefold(), name


def test_a_part_returned_before_the_settlement_is_no_carry() -> None:
    with _guest(quote=True) as guest:
        booking = _checked_out(guest)
        _close(
            guest,
            booking,
            _PRIMARY,
            "SETTLED",
            {"payee_amount": "370000000", "returned": "30000000", "rebate": "178986", "demurrage": "134292"},
        )
        pages = _pages(guest, booking)
        rows = _timeline(guest.client.get("/trips/" + booking).text)
    both = "Hold divided Returned to you 30.000000 KNC Paid to alex 370.000000 KNC"
    assert rows[-1][0] == "SETTLED" and both in rows[-1][1]
    assert both in pages["list"] and "Stay paid to host" not in pages["list"]
    assert "is paid to the host" not in pages["checkout"]
    for line in (
        "divided hold: part paid to counterparty 370.000000 KNC",
        "divided hold: part returned to you 30.000000 KNC",
        "carry rebate 0.178986 KNC",
    ):
        assert line in pages["receipt"]
    for name, text in pages.items():
        assert "refundable hold returned" not in text.casefold(), name


def test_checkout_keeps_silent_on_an_ending_that_only_the_feed_tells() -> None:
    """A divided refundable hold does not stay held, and the node can leave out a row that it cannot read."""
    for state, figures, listed in (
        ("RELEASED", {"payee_amount": "30000000", "returned": "70040000"}, True),
        ("COVERAGE_BREACH", _BREACH, False),
    ):
        with _guest(quote=True) as guest:
            booking = _checked_out(guest)
            _close(guest, booking, _SECONDARY, state, figures)
            if not listed:
                guest.payer._holds.clear()
            words = _text(guest.client.get("/checkout/" + booking).text)
        assert "is paid to the host" not in words and "stays held" not in words, state


def test_a_division_without_a_returned_figure_is_still_a_division() -> None:
    with _guest(quote=True) as guest:
        booking = _checked_out(guest)
        _close(guest, booking, _SECONDARY, "RELEASED", {"payee_amount": "30000000"})
        pages = _pages(guest, booking)
    for name in ("list", "trip"):
        assert "Hold divided Paid to alex 30.000000 KNC" in pages[name]
        assert "Refundable hold returned" not in pages[name]


def test_a_divided_stay_hold_does_not_finish_the_trip() -> None:
    """The dispute was about the stay hold. The refundable hold is still held."""
    with _guest(quote=True) as guest:
        booking = _checked_out(guest)
        _close(
            guest, booking, _PRIMARY, "RELEASED",
            {"payee_amount": "280000000", "returned": "120000000", "demurrage": "357972"},
        )
        before = _pages(guest, booking)
        _host(guest, ActionKind.HOLD_RELEASE, "action:release", "end-release")
        after = _pages(guest, booking)
    assert "Hold divided Returned to you 120.000000 KNC Paid to alex 280.000000 KNC" in before["list"]
    assert "refundable hold still held 100.089514 KNC" in before["receipt"]
    for name in ("trip", "live"):
        assert _COMPLETE not in before[name]
        assert "Next: your host returns the refundable hold" in before[name]
        assert _COMPLETE in after[name]
    assert "is paid to the host" not in before["checkout"]
    assert "The refundable hold stays held ( 100.000000 KNC )." in before["checkout"]
    # The final receipt names the same payment again. The page shows it once.
    assert "Net cost" in after["receipt"]
    assert "divided hold: part paid to counterparty 280.000000 KNC" in after["receipt"]
    assert "counterparty proceeds" not in after["receipt"]


def test_a_refunded_stay_hold_is_not_called_the_refundable_hold() -> None:
    """A refund after the seller's breach names a payee amount of zero. Nothing was divided."""
    with _guest(quote=True) as guest:
        booking = _checked_out(guest)
        _close(
            guest, booking, _PRIMARY, "RELEASED",
            {"payee_amount": "0", "returned": act1.ACT1_PRIMARY_LOCKED, "demurrage": "0"},
        )
        pages = _pages(guest, booking)
        rows = _timeline(guest.client.get("/trips/" + booking).text)
    refunded = "Hold refunded Returned to you " + act1.format_stub_display(act1.ACT1_PRIMARY_LOCKED)
    assert (rows[-1][0], rows[-1][1]) == ("RELEASED", "\u2713 RELEASED " + refunded)
    assert refunded in pages["list"]
    assert "hold refunded: returned to you" in pages["receipt"]
    assert "refundable hold still held 100.089514 KNC" in pages["receipt"]
    assert "is paid to the host" not in pages["checkout"]
    for name, text in pages.items():
        assert "refundable hold returned" not in text.casefold(), name
        assert _COMPLETE not in text and "divided" not in text, name


def test_a_refund_does_not_hide_the_later_payment() -> None:
    with _guest(quote=True) as guest:
        booking = _checked_out(guest)
        locked = act1.ACT1_SECONDARY_LOCKED
        _close(
            guest, booking, _SECONDARY, "RELEASED", {"payee_amount": "0", "returned": locked, "demurrage": "0"}
        )
        pages = _pages(guest, booking)
        assert "Hold refunded Returned to you 100.089514 KNC" in pages["list"]
        assert "counterparty proceeds" not in pages["receipt"]
        _host(guest, ActionKind.OBSERVE, "action:observe", "end-observe")
        receipt = _pages(guest, booking)["receipt"]
    assert "counterparty proceeds 400.000000 KNC" in receipt
    assert "divided" not in receipt


def test_plain_endings_keep_their_words() -> None:
    with _guest(quote=True) as guest:
        booking = _checked_out(guest)
        _host(guest, ActionKind.OBSERVE, "action:observe", "end-observe")
        assert "Stay paid to host 400.000000 KNC Host account alex" in _pages(guest, booking)["list"]
        _host(guest, ActionKind.HOLD_RELEASE, "action:release", "end-release")
        pages = _pages(guest, booking)
        rows = _timeline(guest.client.get("/trips/" + booking).text)
    assert [text for state, text, _raw in rows if state in {"SETTLED", "RELEASED"}] == [
        "■ SETTLED Stay hold settled: 400.000000 KNC to alex",
        "✓ RELEASED Refundable hold returned: 100.044747 KNC",
    ]
    assert "Refundable hold returned 100.044747 KNC Host account alex" in pages["list"]
    assert _COMPLETE in pages["trip"]
    for text in pages.values():
        for word in ("Still owed", "not fully covered", "divided", "refunded"):
            assert word not in text


@pytest.mark.parametrize("action", ["/wallet/dispute", "/wallet/export"])
def test_the_wallet_offers_nothing_for_a_breached_stay(action: str) -> None:
    stub, _recorder, client = _wallet()
    page = client.get("/wallet").text
    assert "Dispute part of the stay" in page
    stub._holds[0].update(state="COVERAGE_BREACH")
    shown = client.get("/wallet").text
    assert "Flexible stay" not in shown and "! COVERAGE_BREACH" in _text(shown)
    refused = _post_form(client, action, page, term_cid=act1.ACT1_TERM_CID, target_node_id="nomad-node")
    assert refused.status_code == 409

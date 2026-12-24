"""A hold that closed with less than it owed is shown as a coverage breach and as nothing else.

The operations are HOLD_SETTLE and HOLD_DISPOSE, as for a full payment. The journal, its postings
and the hold read are the real ledger code; only the transport is replaced.
"""

from __future__ import annotations

import re
import sqlite3
from collections.abc import Iterator
from dataclasses import dataclass, replace
from typing import Any

import pytest
from conftest import D1, D2, FakeLedger, FakeNode, ProtocolState, _operation
from fastapi.testclient import TestClient
from test_block_and_journal_views import _clock_operation
from wwaa_core.canonical import format_amount
from wwaa_core.demurrage_q64 import Account, value_at
from wwaa_ledger.journal import Journal
from wwaa_ledger.sql import SCHEMA_SQL
from wwaa_ledger.txtypes import LedgerOp
from wwaa_services.inspector import create_app
from wwaa_services.ledger_node.contract import LedgerClientError

LABEL = "COVERAGE BREACH"
PRINCIPAL = 100_000_000
# The transaction that ended each hold. hold-part was first paid around its frozen half, and half of
# hold-fault went back early with a named fault, which takes from the lien and leaves the hold open.
BREACHED = {
    "tx-end-divided": "hold-divided",
    "tx-end-fees": "hold-fees",
    "tx-end-part": "hold-part",
    "tx-end-fault": "hold-fault",
}
ORDINARY = ("tx-end-paid", "tx-end-back", "tx-end-award", "tx-part-first", "tx-fault-first")
GOOD_END = re.compile(r"\b(settled|returned|released|finished|complete|completed)\b", re.IGNORECASE)


@dataclass(frozen=True, slots=True)
class BreachedBook:
    journal: Journal
    effects: dict[str, dict[str, int]]


@pytest.fixture(scope="module")
def breached_book() -> Iterator[BreachedBook]:
    """Close four holds late and short, and three holds of the same operations in time."""
    connection = sqlite3.connect(":memory:", isolation_level=None, check_same_thread=False)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    connection.executescript(SCHEMA_SQL)
    book = Journal(connection)
    effects: dict[str, dict[str, int]] = {}

    def apply(tx_id: str, op: LedgerOp, fields: dict[str, Any], supplement: dict[str, Any] | None = None) -> None:
        transaction, payload = _operation(tx_id, op, "key-" + tx_id, fields)
        effects[tx_id] = dict(book.apply(transaction, payload, supplement).effects)

    def advance(to_epoch: int) -> None:
        for epoch in range(book.clock(), to_epoch):
            book.apply(*_clock_operation(epoch), None)

    def freeze(hold_id: str, amount: int, again: str = "") -> None:
        apply(
            "tx-freeze-" + hold_id + again,
            LedgerOp.HOLD_FREEZE_SLICE,
            {
                "hold_id": hold_id,
                "slice_id": "slice-" + hold_id,
                "hold_account": "hold:" + hold_id,
                "frozen_account": "lien:slice-" + hold_id,
                "amount": format_amount(amount),
            },
        )

    def settle(tx_id: str, hold_id: str, amount: int, supplement: dict[str, Any] | None = None) -> None:
        fields = {
            "hold_id": hold_id,
            "hold_account": "hold:" + hold_id,
            "payee_account": "spendable:payee-a",
            "amount": format_amount(amount),
            "basis_digest": D2,
        }
        apply(tx_id, LedgerOp.HOLD_SETTLE, fields, supplement)

    def dispose(tx_id: str, hold_id: str, payer: int, payee: int, **fault: str) -> None:
        fields = {
            "hold_id": hold_id,
            "disposition_digest": D2,
            "frozen_account": "lien:slice-" + hold_id,
            "amount": format_amount(payer + payee),
        }
        awards = {"payer_principal": str(payer), "payee_principal": str(payee), **fault}
        if payee:
            awards["payee_account"] = "spendable:payee-a"
        apply(tx_id, LedgerOp.HOLD_DISPOSE, fields, awards)

    try:
        apply(
            "tx-fund",
            LedgerOp.ISSUE_FIXTURE,
            {"beneficiary_account": "spendable:acct-a", "amount": format_amount(20 * PRINCIPAL)},
        )
        apply(
            "tx-cover",
            LedgerOp.BOND_POST,
            {
                "bond_terms_digest": D1,
                "payer_account": "spendable:acct-a",
                "bond_account": "bond_free:cover-a",
                "amount": format_amount(PRINCIPAL),
            },
            {"claimant_account": "spendable:payee-a"},
        )
        for name in ("divided", "fees", "part", "fault", "paid", "back", "award"):
            apply(
                "tx-open-" + name,
                LedgerOp.HOLD_OPEN,
                {
                    "hold_id": "hold-" + name,
                    "term_cid": D1,
                    "dispatch_digest": D2,
                    "payer_account": "spendable:acct-a",
                    "hold_account": "hold:hold-" + name,
                    "amount": format_amount(PRINCIPAL),
                    "max_hold_epochs": "24",
                },
                {"bond_account": "bond_free:cover-a", "default_action": "settle"},
            )
        for name in ("divided", "fees", "award"):
            freeze("hold-" + name, PRINCIPAL)
        freeze("hold-part", PRINCIPAL // 2)
        settle("tx-part-first", "hold-part", PRINCIPAL // 2)
        freeze("hold-fault", PRINCIPAL // 2)
        advance(12)
        fault = {"fault_bond_account": "bond_free:cover-a", "max_fault_cost": str(PRINCIPAL)}
        dispose("tx-fault-first", "hold-fault", PRINCIPAL // 2, 0, **fault)
        assert effects["tx-fault-first"]["fault_restitution"] > 0
        freeze("hold-fault", PRINCIPAL // 2, "-again")
        settle("tx-end-paid", "hold-paid", PRINCIPAL)
        dispose("tx-end-award", "hold-award", PRINCIPAL * 6 // 10, PRINCIPAL * 4 // 10)
        back = book.hold("hold-back")
        assert back is not None
        apply(
            "tx-end-back",
            LedgerOp.HOLD_RELEASE,
            {
                "hold_id": "hold-back",
                "hold_account": "hold:hold-back",
                "payer_account": "spendable:acct-a",
                "amount": format_amount(value_at(Account(back.booked, back.ref_epoch), 12)),
                "basis_digest": D2,
            },
        )
        advance(48)
        dispose("tx-end-divided", "hold-divided", PRINCIPAL * 6 // 10, PRINCIPAL * 4 // 10)
        fees = {"fee": "10000000", "weights": [{"beneficiary": "spendable:publisher", "weight": 1}]}
        settle("tx-end-fees", "hold-fees", PRINCIPAL, fees)
        advance(60)
        dispose("tx-end-part", "hold-part", PRINCIPAL // 4, PRINCIPAL // 4)
        dispose("tx-end-fault", "hold-fault", PRINCIPAL // 4, PRINCIPAL // 4)
        book.verify()
        yield BreachedBook(book, effects)
    finally:
        book.close()


@pytest.fixture
def breach_ledger(protocol_state: ProtocolState, breached_book: BreachedBook) -> FakeLedger:
    return FakeLedger(replace(protocol_state, journal=breached_book.journal))


@pytest.fixture
def breach_client(protocol_state: ProtocolState, breach_ledger: FakeLedger, node: FakeNode) -> Iterator[TestClient]:
    app = create_app(breach_ledger, {"node-a": node}, anchors=protocol_state.anchors)
    with TestClient(app) as client:
        yield client


def _money(value: int) -> str:
    return f"{value // 1_000_000}.{value % 1_000_000:06d}"


def _text(html: str) -> str:
    return re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", html))


def _cards(html: str) -> dict[str, str]:
    """Return the readable text of each transaction card, by transaction id."""
    cards: dict[str, str] = {}
    for article in re.findall(r"<article.*?</article>", html, re.S):
        found = re.search(r">(tx-[a-z-]+)( ·|<)", article)
        if found is not None:
            cards[found.group(1)] = _text(article)
    return cards


def _assert_breach(text: str, book: BreachedBook, tx_id: str) -> None:
    hold = book.journal.hold(BREACHED[tx_id])
    assert hold is not None and hold.open_claims
    effects = book.effects[tx_id]
    assert effects["coverage_breach_open"] == sum(amount for _, amount in hold.open_claims) > 0
    assert LABEL in text
    assert BREACHED[tx_id] in text
    assert f"Open amount {_money(effects['coverage_breach_open'])}" in text
    assert f"Secured part of it {_money(effects['coverage_breach_secured'])}" in text
    for account, amount in hold.open_claims:
        assert f"{account} · open {_money(amount)} · secured 0.000000" in text
    assert GOOD_END.search(text) is None, text


@pytest.mark.unit
@pytest.mark.parametrize("path", ["/ledger/journal", "/ledger/journal?order=oldest", "/blocks/1"])
def test_each_transaction_card_names_the_breach(
    breach_client: TestClient, breached_book: BreachedBook, path: str
) -> None:
    response = breach_client.get(path)
    assert response.status_code == 200, response.text
    cards = _cards(response.text)
    for tx_id in BREACHED:
        _assert_breach(cards[tx_id], breached_book, tx_id)
    # The same operations stay as they were when they paid in full, also the payout before the breach.
    for tx_id in ORDINARY:
        assert LABEL not in cards[tx_id]
        assert "Open amount" not in cards[tx_id]
    assert response.text.count(LABEL) == len(BREACHED)


@pytest.mark.unit
def test_lists_name_the_breach_beside_the_operation(breach_client: TestClient, breached_book: BreachedBook) -> None:
    labels = {
        tx_id: f"{LABEL} · open {_money(breached_book.effects[tx_id]['coverage_breach_open'])} · secured 0.000000"
        for tx_id in BREACHED
    }
    accounts = breach_client.get("/ledger/accounts")
    assert accounts.status_code == 200, accounts.text
    rows = [_text(row) for row in re.findall(r"<li>.*?</li>", accounts.text, re.S)]
    for tx_id, label in labels.items():
        assert [label in row for row in rows if f" {tx_id} " in row] == [True]
    for tx_id in ORDINARY:
        assert [LABEL in row for row in rows if f" {tx_id} " in row] == [False]

    blocks = breach_client.get("/blocks")
    assert blocks.status_code == 200, blocks.text
    by_height = {
        re.search(r'href="/blocks/(\d+)"', row).group(1): _text(row)  # type: ignore[union-attr]
        for row in re.findall(r"<tr>.*?</tr>", blocks.text, re.S)
        if "<td" in row
    }
    assert LABEL not in by_height["0"]
    assert by_height["1"].count(LABEL) == len(BREACHED)
    assert all(label in by_height["1"] for label in labels.values())


@pytest.mark.unit
def test_fee_split_page_names_the_breach(breach_client: TestClient, breached_book: BreachedBook) -> None:
    breached = breach_client.get("/royalty/key-tx-end-fees")
    assert breached.status_code == 200, breached.text
    _assert_breach(_cards(breached.text)["tx-end-fees"], breached_book, "tx-end-fees")
    assert "the ledger reports those with the hold" in breached.text
    paid = breach_client.get("/royalty/key-tx-end-paid")
    assert paid.status_code == 200
    assert LABEL not in paid.text
    assert "Every figure below comes directly from those postings.</p>" in paid.text
    # This payout came before the one that closed the hold, and it was paid in full.
    earlier = breach_client.get("/royalty/key-tx-fault-first")
    assert earlier.status_code == 200, earlier.text
    assert "tx-fault-first" in _cards(earlier.text) and LABEL not in earlier.text


@pytest.mark.unit
def test_effects_page_names_the_breach(
    breach_client: TestClient, breached_book: BreachedBook, node: FakeNode
) -> None:
    line = dict(node.effects.summary["holds"][0])
    for hold_id, state in (("hold-paid", "SETTLED"), ("hold-divided", "COVERAGE_BREACH")):
        summary = {**node.effects.summary, "holds": [{**line, "hold_id": hold_id, "state": state}]}
        node.effects = node.effects.model_copy(update={"summary": summary})
        response = breach_client.get("/effects")
        assert response.status_code == 200, response.text
        if state == "SETTLED":
            assert LABEL not in response.text
        else:
            section = _text(re.search(r"<section>.*?</section>", response.text, re.S).group())  # type: ignore[union-attr]
            _assert_breach(section, breached_book, "tx-end-divided")


@pytest.mark.unit
def test_every_operation_that_ends_a_hold_can_be_selected(breach_client: TestClient) -> None:
    page = breach_client.get("/ledger/journal")
    for op in ("HOLD_SETTLE", "HOLD_RELEASE", "HOLD_DISPOSE", "HOLD_REFUND_BREACH"):
        assert f'op={op}" >{op}</a>' in page.text
    disposed = _cards(breach_client.get("/ledger/journal?op=HOLD_DISPOSE").text)
    assert set(disposed) == {"tx-end-divided", "tx-end-award", "tx-end-part", "tx-end-fault", "tx-fault-first"}
    assert LABEL in disposed["tx-end-divided"]


@pytest.mark.unit
@pytest.mark.parametrize("status", [503, 404])
def test_a_hold_that_cannot_be_read_is_not_passed_off_as_paid(
    breach_client: TestClient, breach_ledger: FakeLedger, monkeypatch: pytest.MonkeyPatch, status: int
) -> None:
    def fail(hold_id: str) -> None:
        raise LedgerClientError(status_code=status, code="VERIFICATION_UNAVAILABLE", detail="no hold")

    monkeypatch.setattr(breach_ledger, "get_ledger_hold", fail)
    response = breach_client.get("/ledger/journal")
    assert response.status_code == 503
    assert response.headers["content-type"].startswith("application/problem+json")

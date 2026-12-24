"""A hold keeps the payer's reference through an early disposition and lasts through its claim window.

WWAA v5.6 IDX-014 and HLD-012 for the reference, HLD-017 for the window.
"""

from __future__ import annotations

import pytest
from wwaa_core.dst import FIXTURE_ASSET_ID
from wwaa_core.vouch.holds import MAX_FUNDED_EPOCHS
from wwaa_ledger.journal import Journal, JournalError
from wwaa_ledger.state import substate_digests

from tests.protocol.journal.conftest import Script, amount, index, marker

pytestmark = pytest.mark.ledger


def _open_with_slice(journal: Journal, figures: dict, *, freeze: bool = True) -> Script:
    script = Script(journal, "reference")
    for owner in ("payer", "payee"):
        script.apply(
            "ISSUE_FIXTURE", {"beneficiary_account": f"spendable:{owner}", "amount": amount(1_000_000_000)}
        )
    script.apply(
        "BOND_POST",
        {
            "bond_terms_digest": marker("reference-bond"),
            "payer_account": "spendable:payee",
            "bond_account": "bond_free:payee",
            "amount": amount(200_000_000),
        },
        {"claimant_account": "spendable:payer"},
    )
    journal.register_budget("payer", marker("reference-budget"), FIXTURE_ASSET_ID, 600_000_000)
    script.apply(
        "HOLD_OPEN",
        {
            "hold_id": "h",
            "term_cid": marker("reference-term"),
            "dispatch_digest": marker("reference-dispatch"),
            "payer_account": "spendable:payer",
            "hold_account": "hold:h",
            "amount": amount(figures["principal"]),
            "max_hold_epochs": index(figures["time_limit"]),
        },
        {
            "bond_account": "bond_free:payee",
            "default_action": "release",
            "budget_authority_id": marker("reference-budget"),
            **({"claim_window_epochs": index(figures["claim_window"])} if figures.get("claim_window") else {}),
        },
    )
    if not freeze:
        return script
    script.apply(
        "HOLD_FREEZE_SLICE",
        {
            "hold_id": "h",
            "slice_id": "s",
            "hold_account": "hold:h",
            "frozen_account": "lien:s",
            "amount": amount(figures["slice"]),
        },
    )
    return script


def test_breach_refund_after_an_early_disposition_restores_the_reference(journal: Journal, golden: dict) -> None:
    figures = golden["rule_checks"]["breach_after_slice"]
    script = _open_with_slice(journal, figures)
    opened = journal.hold("h")
    assert opened is not None and opened.reference == opened.principal + opened.carry
    locked = opened.reference

    script.advance(figures["slice_epoch"])
    script.apply(
        "HOLD_DISPOSE",
        {
            "hold_id": "h",
            "disposition_digest": marker("reference-disposition"),
            "frozen_account": "lien:s",
            "amount": amount(figures["slice"]),
        },
        {"payer_principal": str(figures["slice"]), "payee_principal": "0"},
    )
    left_open = journal.hold("h")
    assert left_open is not None and left_open.status == "open"
    assert left_open.reference == figures["reference_after_slice"]
    # Every replica decides the refund from this figure, so the state digest covers it.
    digests = substate_digests(journal)
    with journal.connection as connection:
        connection.execute("UPDATE holds SET reference = reference - 1 WHERE hold_id = 'h'")
    assert substate_digests(journal)["holds"] != digests["holds"]
    with journal.connection as connection:
        connection.execute("UPDATE holds SET reference = reference + 1 WHERE hold_id = 'h'")
    assert substate_digests(journal) == digests

    script.advance(figures["refund_epoch"] - figures["slice_epoch"])
    refund = script.apply(
        "HOLD_REFUND_BREACH",
        {
            "hold_id": "h",
            "hold_account": "hold:h",
            "payer_account": "spendable:payer",
            "amount": amount(figures["payer_refund"]),
            "basis_digest": marker("reference-breach"),
        },
    )
    assert refund.effects["payer_amount"] == figures["payer_refund"]
    assert refund.effects["bond_release"] == figures["bond_release"]
    assert refund.effects["restored_earlier_decay"] == 117_506
    closed = journal.hold("h")
    assert closed is not None and (closed.status, closed.reference) == ("refunded", 0)
    # The payer is left without the loss on the slice itself, which no breach caused, and the
    # budget shows exactly that as spent.
    assert locked - figures["slice"] - figures["payer_refund"] == 16_786
    budget = journal.budget_for("payer", marker("reference-budget"))
    assert budget is not None and (budget.spent, budget.in_flight) == (16_786, 0)


def _dispose(script: Script, amounts: dict, payer: int, payee: int) -> object:
    return script.apply(
        "HOLD_DISPOSE",
        {
            "hold_id": "h",
            "disposition_digest": marker("window-disposition"),
            "frozen_account": "lien:s",
            "amount": amount(amounts["slice"]),
        },
        {"payer_principal": str(payer), "payee_principal": str(payee), "payee_account": "spendable:payee"},
    )


def test_a_slice_is_paid_in_full_when_its_claim_window_ends(journal: Journal, golden: dict) -> None:
    """The default runs at the limit and never waits; the slice keeps what it needs for the window."""
    figures = golden["rule_checks"]["slice_through_window"]
    script = _open_with_slice(journal, figures)
    opened = journal.hold("h")
    assert opened is not None
    assert (opened.limit_epoch, opened.funded_epoch) == (168, 192)
    assert (opened.carry, opened.lien_booked) == (golden["act1"]["secondary"]["carry"], golden["act1"]["secondary"]["lien"])
    digests = substate_digests(journal)
    with journal.connection as connection:
        connection.execute("UPDATE holds SET funded_epoch = funded_epoch + 1 WHERE hold_id = 'h'")
    assert substate_digests(journal)["holds"] != digests["holds"]
    with journal.connection as connection:
        connection.execute("UPDATE holds SET funded_epoch = funded_epoch - 1 WHERE hold_id = 'h'")

    script.advance(figures["time_limit"])
    released = script.apply(
        "HOLD_RELEASE",
        {
            "hold_id": "h",
            "hold_account": "hold:h",
            "payer_account": "spendable:payer",
            "amount": amount(figures["payer_returned_at_limit"]),
            "basis_digest": marker("window-release"),
        },
    )
    assert released.effects["payer_amount"] == figures["payer_returned_at_limit"]
    alone = journal.hold("h")
    assert alone is not None and (alone.status, alone.booked) == ("open", figures["slice_booked"])
    script.advance(figures["claim_window"])
    closed = _dispose(script, figures, 0, figures["slice"])
    assert (closed.effects["payee_amount"], closed.effects["payer_amount"]) == (
        figures["payee_amount"],
        figures["payer_rest"],
    )
    assert "coverage_breach_open" not in closed.effects
    row = journal.hold("h")
    assert row is not None and (row.status, row.open_claims) == ("disposed", ())


@pytest.mark.parametrize(("limit", "window"), [(MAX_FUNDED_EPOCHS, 1), (MAX_FUNDED_EPOCHS + 1, 0)])
def test_the_ledger_opens_no_hold_that_it_cannot_fund(journal: Journal, limit: int, window: int) -> None:
    figures = {"principal": 100_000_000, "slice": 1, "time_limit": limit, "claim_window": window}
    with pytest.raises(JournalError, match="exceeds 8760 epochs"):
        _open_with_slice(journal, figures)
    assert journal.hold("h") is None


def test_a_posting_on_a_freeze_does_not_pass_the_check(journal: Journal, golden: dict) -> None:
    """No operation writes it. Whoever reads a damaged book must be told."""
    _open_with_slice(journal, golden["rule_checks"]["slice_through_window"])
    journal.verify()
    (freeze,) = [row.tx_id for row in journal.operations() if row.op == "HOLD_FREEZE_SLICE"]
    with journal.connection as connection:
        columns = [row["name"] for row in connection.execute("PRAGMA table_info(postings)")]
        copied = ", ".join("?" if name == "tx_id" else name for name in columns)
        connection.execute(
            f"INSERT INTO postings ({', '.join(columns)}) SELECT {copied} FROM postings "  # noqa: S608
            "WHERE tx_id = (SELECT MIN(tx_id) FROM postings)",
            (freeze,),
        )
    with pytest.raises(JournalError, match="zero-posting operation with postings"):
        journal.verify()


def test_a_closed_hold_that_still_has_a_reference_does_not_pass_the_check(journal: Journal, golden: dict) -> None:
    figures = golden["rule_checks"]["slice_through_window"]
    script = _open_with_slice(journal, {**figures, "slice": figures["principal"]})
    _dispose(script, {"slice": figures["principal"]}, 0, figures["principal"])
    journal.verify()
    with journal.connection as connection:
        connection.execute("UPDATE holds SET reference = '1' WHERE hold_id = 'h'")
    with pytest.raises(JournalError, match="still has a balance"):
        journal.verify()

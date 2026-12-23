"""A hold keeps the payer's reference through an early disposition (WWAA v5.6 IDX-014, HLD-012)."""

from __future__ import annotations

import pytest
from wwaa_core.dst import FIXTURE_ASSET_ID
from wwaa_ledger.journal import Journal
from wwaa_ledger.state import substate_digests

from tests.protocol.journal.conftest import Script, amount, index, marker

pytestmark = pytest.mark.ledger


def _open_with_slice(journal: Journal, figures: dict) -> Script:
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
        },
    )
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

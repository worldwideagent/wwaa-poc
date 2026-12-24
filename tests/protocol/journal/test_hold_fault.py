"""A disposition that names the payee's fault: the lien restores the payer's part of the loss (HLD-010)."""

from __future__ import annotations

import random
from typing import Any

import pytest
from wwaa_core.canonical import parse_amount
from wwaa_core.demurrage_q64 import Account, value_at
from wwaa_core.errors import ReasonCode
from wwaa_core.types import SchemaError
from wwaa_ledger.journal import Journal, JournalError

from tests.protocol.journal.conftest import Script, amount, marker
from tests.protocol.journal.test_hold_reference import _open_with_slice

pytestmark = pytest.mark.ledger

BOND = "bond_free:payee"
BUDGET = marker("reference-budget")


def _credits(result: Any, account: str) -> int:
    return sum(
        parse_amount(p["amount"]) for p in result.postings if (p["account_ref"], p["direction"]) == (account, "CREDIT")
    )


def _dispose(script: Script, frozen: int, payer: int, payee: int, **supplement: str) -> Any:
    if payee:
        supplement["payee_account"] = "spendable:payee"
    if "fault_bond_account" in supplement:
        supplement.setdefault("max_fault_cost", str(10**15))
    result = script.apply(
        "HOLD_DISPOSE",
        {
            "hold_id": "h",
            "disposition_digest": marker("fault-disposition"),
            "frozen_account": "lien:s",
            "amount": amount(frozen),
        },
        {"payer_principal": str(payer), "payee_principal": str(payee), **supplement},
    )
    script.journal.verify_conservation()
    return result


def _refund(script: Script, sum_back: int) -> Any:
    result = script.apply(
        "HOLD_REFUND_BREACH",
        {
            "hold_id": "h",
            "hold_account": "hold:h",
            "payer_account": "spendable:payer",
            "amount": amount(sum_back),
            "basis_digest": marker("fault-breach"),
        },
    )
    script.journal.verify_conservation()
    return result


@pytest.mark.parametrize(
    "name",
    [
        "whole_to_payer",
        "shared",
        "nothing_to_payer",
        "late_lien_covers_shortfall",
        "late_lien_below_shortfall",
        "late_shared",
    ],
)
def test_the_lien_pays_the_payers_part_and_the_rest_goes_back(journal: Journal, golden: dict, name: str) -> None:
    figures = golden["rule_checks"]["proven_fault"][name]
    script = _open_with_slice(journal, {**figures, "slice": figures["principal"]})
    script.advance(figures["epoch"])
    closed = _dispose(
        script, figures["principal"], figures["payer_award"], figures["payee_award"], fault_bond_account=BOND
    )
    assert _credits(closed, "spendable:payer") == closed.effects["payer_amount"] == figures["payer_amount"]
    assert _credits(closed, "spendable:payee") == closed.effects["payee_amount"] == figures["payee_amount"]
    assert _credits(closed, BOND) == closed.effects["bond_release"] == figures["bond_release"]
    assert closed.effects["fault_restitution"] == figures["paid_by_lien"]
    # What the lien could not pay stays on record as the payer's claim, and nothing secures it any more.
    open_claims = tuple(
        (account, figures[key])
        for account, key in (("spendable:payee", "payee_open"), ("spendable:payer", "payer_open"))
        if figures[key]
    )
    row = journal.hold("h")
    assert row is not None and row.open_claims == open_claims
    assert row.status == ("breached" if open_claims else "disposed")
    assert closed.effects.get("coverage_breach_open", 0) == sum(claim for _, claim in open_claims)
    assert closed.effects.get("coverage_breach_secured", 0) == 0
    assert row.bond_lien_released == figures["bond_release"]
    budget = journal.budget_for("payer", BUDGET)
    assert budget is not None and budget.in_flight == 0
    locked = figures["hold_live"] + closed.effects["hold_decay"]
    assert budget.spent == locked - figures["payer_amount"]


def test_the_same_fault_costs_the_seller_the_same_with_and_without_a_dispute(golden: dict) -> None:
    figures = golden["rule_checks"]["proven_fault"]["whole_to_payer"]
    ends = []
    for disputed in (True, False):
        with Journal.open(":memory:") as journal:
            script = _open_with_slice(journal, {**figures, "slice": figures["principal"]}, freeze=disputed)
            script.advance(figures["epoch"])
            if disputed:
                _dispose(script, figures["principal"], figures["principal"], 0, fault_bond_account=BOND)
            else:
                _refund(script, figures["payer_amount"])
            script.advance(1)
            accounts = {
                name: journal.account(name)
                for name in ("spendable:payer", "spendable:payee", BOND, "hold:h", "lien:h", "commons:collector")
            }
            budget = journal.budget_for("payer", BUDGET)
            assert budget is not None and (budget.spent, budget.in_flight) == (0, 0)
            ends.append(accounts)
    assert ends[0] == ends[1]


def test_without_a_named_fault_nothing_changes(golden: dict) -> None:
    """The lien goes back whole, and the effects do not mention a fault."""
    figures = golden["rule_checks"]["proven_fault"]["whole_to_payer"]
    with Journal.open(":memory:") as journal:
        script = _open_with_slice(journal, {**figures, "slice": figures["principal"]})
        script.advance(figures["epoch"])
        closed = _dispose(script, figures["principal"], figures["principal"], 0)
        assert (closed.effects["payer_amount"], closed.effects["bond_release"]) == (
            figures["hold_live"],
            figures["lien_live"],
        )
        assert "fault_restitution" not in closed.effects


def test_a_fault_on_a_part_then_a_breach_of_the_rest(journal: Journal, golden: dict) -> None:
    """The lien pays the part's share at once and still covers the part of the hold that stays open.

    With these figures no rounding falls on the payer. The next test shows that it can.
    """
    figures = golden["rule_checks"]["proven_fault"]["before_remainder"]
    script = _open_with_slice(journal, figures)
    script.advance(figures["slice_epoch"])
    first = _dispose(script, figures["slice"], figures["slice"], 0, fault_bond_account=BOND)
    assert first.effects["payer_amount"] == figures["payer_amount"]
    assert first.effects["fault_restitution"] == figures["paid_by_lien"]
    row = journal.hold("h")
    assert row is not None and (row.status, row.bond_lien_released) == ("open", None)
    assert (row.lien_booked, row.lien_ref) == (figures["lien_left"], figures["slice_epoch"])
    lien = journal.account("lien:h")
    assert lien is not None and (lien.booked, lien.ref_epoch) == (row.lien_booked, row.lien_ref)

    script.advance(figures["refund_epoch"] - figures["slice_epoch"])
    second = _refund(script, figures["payer_refund"])
    assert second.effects["bond_release"] == figures["bond_release"]
    assert first.effects["payer_amount"] + second.effects["payer_amount"] == figures["locked"]
    budget = journal.budget_for("payer", BUDGET)
    assert budget is not None and (budget.spent, budget.in_flight) == (0, 0)


def test_a_fault_on_a_part_leaves_the_payer_at_most_one_unit_short() -> None:
    """The documented departure from HLD-007, HLD-010 and HLD-012, over random dispositions on the books.

    What the payer lacks against the refund of the whole hold is one unit or nothing. The budget counts
    it as spent, the seller has it, and no claim is recorded.
    """
    draw, lacked = random.Random(20261223), []
    while len(lacked) < 40:
        principal = draw.choice((draw.randint(1_000, 10_000), draw.randint(1_000_000, 500_000_000)))
        limit = draw.choice((6, 24, 72))
        slice_epoch = draw.randint(1, limit - 2)
        figures = {
            "principal": principal, "slice": draw.randint(1, principal - 1), "time_limit": limit,
            "claim_window": draw.choice((0, 24, 96)),
        }
        refund_epoch = draw.randint(slice_epoch, limit - 1)
        with Journal.open(":memory:") as journal:
            script = _open_with_slice(journal, figures)
            opened = journal.hold("h")
            assert opened is not None
            script.advance(slice_epoch)
            try:
                first = _dispose(script, figures["slice"], figures["slice"], 0, fault_bond_account=BOND)
            except JournalError as refused:
                assert "short when its carry ends" in str(refused)
                continue
            script.advance(refund_epoch - slice_epoch)
            rest = journal.hold("h")
            assert rest is not None
            second = _refund(script, rest.reference)
            lacks = opened.reference - first.effects["payer_amount"] - second.effects["payer_amount"]
            assert lacks in (0, 1), figures
            closed, budget = journal.hold("h"), journal.budget_for("payer", BUDGET)
            assert closed is not None and (closed.status, closed.open_claims) == ("refunded", ())
            assert budget is not None and (budget.spent, budget.in_flight) == (lacks, 0)
            if refund_epoch == slice_epoch:
                live = value_at(Account(opened.lien_booked, opened.lien_ref), slice_epoch)
                loss = opened.reference - value_at(Account(opened.booked, opened.ref_epoch), slice_epoch)
                assert second.effects["bond_release"] == live - loss + lacks
            lacked.append(lacks)
    assert set(lacked) == {0, 1}


def test_a_fault_named_after_the_limit_restores_the_loss_from_before_it(journal: Journal, golden: dict) -> None:
    """The default at the limit gave the rest back. The slice kept its part of the loss up to then."""
    figures = golden["rule_checks"]["proven_fault"]["after_the_limit"]
    script = _open_with_slice(journal, figures)
    script.advance(figures["time_limit"])
    script.apply(
        "HOLD_RELEASE",
        {
            "hold_id": "h",
            "hold_account": "hold:h",
            "payer_account": "spendable:payer",
            "amount": amount(figures["payer_returned_at_limit"]),
            "basis_digest": marker("fault-release"),
        },
    )
    alone = journal.hold("h")
    assert alone is not None and (alone.status, alone.reference) == ("open", figures["slice_reference"])
    script.advance(figures["epoch"] - figures["time_limit"])
    closed = _dispose(script, figures["slice"], figures["slice"], 0, fault_bond_account=BOND)
    assert closed.effects["fault_restitution"] == figures["paid_by_lien"]
    assert _credits(closed, "spendable:payer") == figures["payer_amount"]
    assert _credits(closed, BOND) == closed.effects["bond_release"] == figures["bond_release"]
    row = journal.hold("h")
    assert row is not None and (row.status, row.open_claims) == ("disposed", ())
    budget = journal.budget_for("payer", BUDGET)
    locked = golden["act1"]["secondary"]["locked"]  # The same hold as in the story.
    assert budget is not None and budget.in_flight == 0
    assert budget.spent == locked - figures["payer_returned_at_limit"] - figures["payer_amount"]


@pytest.mark.parametrize("name", ["whole_to_payer", "shared", "late_lien_below_shortfall", "before_remainder"])
def test_a_fault_never_costs_more_than_both_parties_signed(journal: Journal, golden: dict, name: str) -> None:
    """The cost is the lien's payment and the claim that stays open. One unit too low, and nothing moves."""
    figures = golden["rule_checks"]["proven_fault"][name]
    part = "slice" in figures
    frozen = figures["slice"] if part else figures["principal"]
    script = _open_with_slice(journal, {**figures, "slice": frozen})
    script.advance(figures["slice_epoch"] if part else figures["epoch"])
    awards = (frozen, 0) if part else (figures["payer_award"], figures["payee_award"])
    cost = figures["paid_by_lien"] + figures.get("payer_open", 0)
    assert cost > 0
    before = (journal.hold("h"), journal.accounts())
    with pytest.raises(JournalError, match="only .* was signed") as refused:
        _dispose(script, frozen, *awards, fault_bond_account=BOND, max_fault_cost=str(cost - 1))
    assert refused.value.reason is ReasonCode.BUDGET_EXCEEDED
    assert (journal.hold("h"), journal.accounts()) == before
    closed = _dispose(script, frozen, *awards, fault_bond_account=BOND, max_fault_cost=str(cost))
    assert closed.effects["fault_cost"] == cost


def test_only_the_bond_of_this_hold_can_be_named(journal: Journal, golden: dict) -> None:
    figures = golden["rule_checks"]["proven_fault"]["whole_to_payer"]
    script = _open_with_slice(journal, {**figures, "slice": figures["principal"]})
    before = journal.hold("h")
    for account in ("bond_free:payer", "spendable:payer", "lien:h"):
        with pytest.raises(JournalError, match="fault is not the payee's"):
            _dispose(script, figures["principal"], figures["principal"], 0, fault_bond_account=account)
    with pytest.raises((JournalError, SchemaError)):
        _dispose(script, figures["principal"], figures["principal"], 0, fault_bond_account="payee")
    assert journal.hold("h") == before

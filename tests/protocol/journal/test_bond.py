"""Bond freeze, the response window, the quadratic schedule, and unfreeze."""

from __future__ import annotations

import pytest
from wwaa_core.demurrage_q64 import Account, value_at
from wwaa_core.vouch.bond import LOSS_UNIT
from wwaa_ledger.journal import Journal, JournalError

from tests.protocol.journal.conftest import Script, amount, marker

pytestmark = pytest.mark.ledger

PAYER = "spendable:payer-1"
CLAIMANT = "spendable:claimant-1"


def _ready(script: Script, posted: int) -> str:
    script.apply("ISSUE_FIXTURE", {"beneficiary_account": PAYER, "amount": amount(posted)})
    script.apply(
        "BOND_POST",
        {
            "bond_terms_digest": marker("bond-terms"),
            "payer_account": PAYER,
            "bond_account": "bond_free:cover-1",
            "amount": amount(posted),
        },
        {"claimant_account": CLAIMANT},
    )
    script.apply("DECISION_RECORD", {"decision_record_digest": marker("finding-1")})
    return marker("finding-1")


def test_freeze_window_and_schedule(journal: Journal, golden: dict) -> None:
    """The first finding is the loss unit; the second is four times that, after the window."""
    posted = 500_000_000
    script = Script(journal, "bond")
    decision = _ready(script, posted)
    with pytest.raises(JournalError):
        script.apply(
            "BOND_FREEZE",
            {
                "bond_account": "bond_free:cover-1",
                "frozen_account": "bond_frozen:cover-1",
                "amount": amount(LOSS_UNIT),
                "decision_digest": marker("missing-finding"),
            },
        )
    script.apply(
        "BOND_FREEZE",
        {
            "bond_account": "bond_free:cover-1",
            "frozen_account": "bond_frozen:cover-1",
            "amount": amount(LOSS_UNIT),
            "decision_digest": decision,
        },
    )
    assert journal.account("bond_frozen:cover-1").booked == LOSS_UNIT
    issuer = journal.account("issuer").booked
    with pytest.raises(JournalError):
        script.apply(
            "BOND_SLASH",
            {
                "frozen_account": "bond_frozen:cover-1",
                "payee_account": CLAIMANT,
                "amount": amount(golden["bond_schedule"]["first"]),
                "decision_digest": decision,
            },
        )
    script.advance(1)
    frozen = journal.account("bond_frozen:cover-1")
    live = value_at(Account(frozen.booked, frozen.ref_epoch), journal.clock())
    slashed = script.apply(
        "BOND_SLASH",
        {
            "frozen_account": "bond_frozen:cover-1",
            "payee_account": CLAIMANT,
            "amount": amount(golden["bond_schedule"]["first"]),
            "decision_digest": decision,
        },
    )
    assert slashed.effects["scheduled"] == golden["bond_schedule"]["first"]
    assert slashed.effects["forfeited"] == live
    assert slashed.effects["shortfall"] == golden["bond_schedule"]["first"] - live
    assert slashed.effects["restitution"] == live
    assert journal.account(CLAIMANT).booked == live
    assert journal.account("issuer").booked == issuer
    assert journal.bond("bond_free:cover-1").slashed_findings == 1
    assert journal.bond("bond_free:cover-1").freeze_decision is None
    free_live = value_at(
        Account(journal.account("bond_free:cover-1").booked, journal.account("bond_free:cover-1").ref_epoch),
        journal.clock(),
    )
    second_freeze = min(free_live, golden["bond_schedule"]["second"])
    script.apply("DECISION_RECORD", {"decision_record_digest": marker("finding-2")})
    script.apply(
        "BOND_FREEZE",
        {
            "bond_account": "bond_free:cover-1",
            "frozen_account": "bond_frozen:cover-1",
            "amount": amount(second_freeze),
            "decision_digest": marker("finding-2"),
        },
    )
    script.advance(1)
    again = script.apply(
        "BOND_SLASH",
        {
            "frozen_account": "bond_frozen:cover-1",
            "payee_account": CLAIMANT,
            "amount": amount(golden["bond_schedule"]["second"]),
            "decision_digest": marker("finding-2"),
        },
    )
    assert again.effects["scheduled"] == golden["bond_schedule"]["second"]
    assert again.effects["forfeited"] + again.effects["shortfall"] == golden["bond_schedule"]["second"]
    assert journal.account("issuer").booked == issuer
    journal.verify()


def test_unfreeze_returns_live_cover(journal: Journal) -> None:
    script = Script(journal, "thaw")
    decision = _ready(script, 80_000_000)
    script.apply(
        "BOND_FREEZE",
        {
            "bond_account": "bond_free:cover-1",
            "frozen_account": "bond_frozen:cover-1",
            "amount": amount(40_000_000),
            "decision_digest": decision,
        },
    )
    script.advance(2)
    frozen = journal.account("bond_frozen:cover-1")
    free = journal.account("bond_free:cover-1")
    frozen_live = value_at(Account(frozen.booked, frozen.ref_epoch), journal.clock())
    free_live = value_at(Account(free.booked, free.ref_epoch), journal.clock())
    returned = frozen_live // 2
    script.apply(
        "BOND_UNFREEZE",
        {
            "frozen_account": "bond_frozen:cover-1",
            "bond_account": "bond_free:cover-1",
            "amount": amount(returned),
            "decision_digest": decision,
        },
    )
    assert journal.account("bond_frozen:cover-1").booked == frozen_live - returned
    assert journal.account("bond_free:cover-1").booked == free_live + returned
    assert journal.account("bond_frozen:cover-1").ref_epoch == journal.clock()
    journal.verify()

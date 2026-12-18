"""Strict xfail reproduction tests for LEDGER-RECHECK-1 journal-layer findings (R1, R8, R13).

Each test reproduces a defect confirmed in ``docs/design/reviews/LEDGER-RECHECK-1.md``
directly against ``wwaa_ledger.journal.Journal`` before the Round 3 fixes are applied.
"""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest
from wwaa_ledger.journal import Journal, JournalError

from tests.protocol.journal.conftest import Script, amount, index, marker

pytestmark = pytest.mark.ledger

PAYER = "spendable:payer-1"
PAYEE = "spendable:payee-1"


@pytest.mark.xfail(
    strict=True,
    reason="LEDGER-RECHECK-1 [R1]: frozen-only hold stops clock at limit and cannot be disposed past limit",
)
def test_r1_frozen_slice_does_not_stop_clock_and_dispose_past_limit_conserves(
    journal: Journal,
) -> None:
    """Once only a frozen slice remains at limit_epoch, clock advances and past-limit dispose conserves."""
    script = Script(journal, "r1j")
    script.apply("ISSUE_FIXTURE", {"beneficiary_account": PAYER, "amount": amount(100_000_000)})
    script.apply(
        "BOND_POST",
        {
            "bond_terms_digest": marker("r1-bond"),
            "payer_account": PAYER,
            "bond_account": "bond_free:cover-r1",
            "amount": amount(20_000_000),
        },
        {"claimant_account": PAYEE},
    )
    script.apply(
        "HOLD_OPEN",
        {
            "hold_id": "hold-r1-j",
            "term_cid": marker("r1-term"),
            "dispatch_digest": marker("r1-disp"),
            "payer_account": PAYER,
            "hold_account": "hold:hold-r1-j",
            "amount": amount(10_000_000),
            "max_hold_epochs": index(2),
        },
        {"bond_account": "bond_free:cover-r1", "default_action": "release"},
    )
    script.apply(
        "HOLD_FREEZE_SLICE",
        {
            "hold_id": "hold-r1-j",
            "slice_id": "slice-r1-j",
            "hold_account": "hold:hold-r1-j",
            "frozen_account": "lien:slice-r1-j",
            "amount": amount(10_000_000),
        },
    )
    # Advance to limit (epoch 2) and PAST limit (epoch 3): frozen-only slice must not stop clock!
    script.advance(3)
    assert journal.clock() == 3

    # Disposing the frozen slice at epoch 3 (> limit_epoch=2, inside claim window) must succeed and conserve.
    script.apply(
        "HOLD_DISPOSE",
        {
            "hold_id": "hold-r1-j",
            "disposition_digest": marker("r1-dispose"),
            "frozen_account": "lien:slice-r1-j",
            "amount": amount(10_000_000),
        },
        {"payer_principal": amount(10_000_000), "payee_principal": amount(0)},
    )
    hold = journal.hold("hold-r1-j")
    assert hold is not None and hold.status == "disposed"
    journal.verify()


@pytest.mark.xfail(
    strict=True,
    reason="LEDGER-RECHECK-1 [R8]: HOLD_DISPOSE before settle-around returns undisputed principal to payer",
)
def test_r8_journal_dispose_before_settle_around_touches_only_slice(journal: Journal) -> None:
    """HOLD_DISPOSE on a partially frozen hold disposes ONLY the slice and leaves undisputed principal open."""
    script = Script(journal, "r8j")
    script.apply("ISSUE_FIXTURE", {"beneficiary_account": PAYER, "amount": amount(500_000_000)})
    script.apply(
        "BOND_POST",
        {
            "bond_terms_digest": marker("r8-bond"),
            "payer_account": PAYER,
            "bond_account": "bond_free:cover-r8",
            "amount": amount(50_000_000),
        },
        {"claimant_account": PAYEE},
    )
    script.apply(
        "HOLD_OPEN",
        {
            "hold_id": "hold-r8-j",
            "term_cid": marker("r8-term"),
            "dispatch_digest": marker("r8-disp"),
            "payer_account": PAYER,
            "hold_account": "hold:hold-r8-j",
            "amount": amount(400_000_000),
            "max_hold_epochs": index(168),
        },
        {"bond_account": "bond_free:cover-r8", "default_action": "settle"},
    )
    script.apply(
        "HOLD_FREEZE_SLICE",
        {
            "hold_id": "hold-r8-j",
            "slice_id": "slice-r8-j",
            "hold_account": "hold:hold-r8-j",
            "frozen_account": "lien:slice-r8-j",
            "amount": amount(50_000_000),
        },
    )
    payer_before = journal.account(PAYER).booked
    # Dispose ONLY the 50M frozen slice BEFORE settling the undisputed 350M.
    res = script.apply(
        "HOLD_DISPOSE",
        {
            "hold_id": "hold-r8-j",
            "disposition_digest": marker("r8-dispose"),
            "frozen_account": "lien:slice-r8-j",
            "amount": amount(50_000_000),
        },
        {"payer_principal": amount(50_000_000), "payee_principal": amount(0)},
    )
    assert res.effects["payer_amount"] == 50_000_000
    assert journal.account(PAYER).booked == payer_before + 50_000_000
    hold_after = journal.hold("hold-r8-j")
    assert hold_after is not None
    assert hold_after.status == "open"
    assert hold_after.principal == 350_000_000
    assert hold_after.frozen_slice == 0

    # Undisputed 350M still settles to payee cleanly!
    script.apply(
        "HOLD_SETTLE",
        {
            "hold_id": "hold-r8-j",
            "hold_account": "hold:hold-r8-j",
            "payee_account": PAYEE,
            "amount": amount(350_000_000),
            "basis_digest": marker("r8-settle"),
        },
    )
    assert journal.account(PAYEE).booked == 350_000_000
    journal.verify()


@pytest.mark.xfail(
    strict=True,
    reason="LEDGER-RECHECK-1 [R13]: Journal.open only checks ledger_clock table and accepts partial schema",
)
def test_r13_journal_partial_schema_file_rejected_on_reopen(tmp_path: Path) -> None:
    """An interrupted first open leaving only ledger_clock (missing tables/triggers) is refused on reopen."""
    db_path = tmp_path / "partial.sqlite3"
    conn = sqlite3.connect(str(db_path))
    conn.execute(
        "CREATE TABLE ledger_clock (singleton INTEGER PRIMARY KEY CHECK (singleton = 1), epoch INTEGER NOT NULL)"
    )
    conn.execute("INSERT INTO ledger_clock (singleton, epoch) VALUES (1, 0)")
    conn.commit()
    conn.close()

    with pytest.raises(JournalError, match="schema|incomplete|corrupt"):
        Journal.open(db_path)

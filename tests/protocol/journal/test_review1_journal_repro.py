"""Journal-layer reproduction tests for LEDGER-REVIEW-1 findings [1, 2, 4, 5]."""

from __future__ import annotations

from pathlib import Path

import pytest
from wwaa_ledger.journal import Journal, JournalError

from tests.protocol.journal.conftest import Script, amount, index, marker, pack

pytestmark = pytest.mark.ledger


def test_finding_1_2_journal_ownership_checks(journal: Journal) -> None:
    """Journal handlers independently refuse unauthorised bond release, unfreeze, and sweep."""
    script = Script(journal, "own")
    script.apply("ISSUE_FIXTURE", {"beneficiary_account": "spendable:alex", "amount": amount(200_000_000)})
    script.apply("ISSUE_FIXTURE", {"beneficiary_account": "spendable:sam", "amount": amount(200_000_000)})
    terms_digest = marker("alex-bond-terms")
    script.apply(
        "BOND_POST",
        {
            "bond_terms_digest": terms_digest,
            "payer_account": "spendable:alex",
            "bond_account": "bond_free:alex",
            "amount": amount(150_000_000),
        },
        {"claimant_account": "spendable:sam"},
    )

    # 1. Sam (non-owner) must NOT be able to release Alex's bond into spendable:sam.
    tx, payload = pack(
        "own-steal-bond",
        "BOND_RELEASE",
        {
            "bond_terms_digest": terms_digest,
            "bond_account": "bond_free:alex",
            "payee_account": "spendable:sam",
            "amount": amount(10_000_000),
        },
        principal="sam",
    )
    with pytest.raises(JournalError):
        journal.apply(tx, payload)

    # 2. Alex must NOT be able to release bond cover to a third party.
    tx_third, payload_third = pack(
        "own-third-payee",
        "BOND_RELEASE",
        {
            "bond_terms_digest": terms_digest,
            "bond_account": "bond_free:alex",
            "payee_account": "spendable:sam",
            "amount": amount(10_000_000),
        },
        principal="alex",
    )
    with pytest.raises(JournalError):
        journal.apply(tx_third, payload_third)

    # 3. Alex must NOT be able to release bond cover while an open hold names it.
    script.apply(
        "HOLD_OPEN",
        {
            "hold_id": "hold-open-1",
            "term_cid": marker("term-open-1"),
            "dispatch_digest": marker("disp-open-1"),
            "payer_account": "spendable:sam",
            "hold_account": "hold:hold-open-1",
            "amount": amount(10_000_000),
            "max_hold_epochs": index(24),
        },
        {"bond_account": "bond_free:alex", "default_action": "release"},
    )
    tx_while_hold, payload_while_hold = pack(
        "own-release-while-hold",
        "BOND_RELEASE",
        {
            "bond_terms_digest": terms_digest,
            "bond_account": "bond_free:alex",
            "payee_account": "spendable:alex",
            "amount": amount(10_000_000),
        },
        principal="alex",
    )
    with pytest.raises(JournalError):
        journal.apply(tx_while_hold, payload_while_hold)

    # 4. Obligor (Alex) must NOT be able to unfreeze their own frozen bond.
    decision_digest = marker("decision-equiv-1")
    script.apply("DECISION_RECORD", {"decision_record_digest": decision_digest})
    script.apply(
        "BOND_FREEZE",
        {
            "bond_account": "bond_free:alex",
            "frozen_account": "bond_frozen:alex",
            "amount": amount(50_000_000),
            "decision_digest": decision_digest,
        },
    )
    tx_unfreeze, payload_unfreeze = pack(
        "own-self-unfreeze",
        "BOND_UNFREEZE",
        {
            "frozen_account": "bond_frozen:alex",
            "bond_account": "bond_free:alex",
            "amount": amount(50_000_000),
            "decision_digest": decision_digest,
        },
        principal="alex",
    )
    with pytest.raises(JournalError):
        journal.apply(tx_unfreeze, payload_unfreeze)

    # 5. Enrolled account (Sam) must NOT be able to sweep Alex's spendable balance.
    script.advance(1)
    alex_row = journal.account("spendable:alex")
    assert alex_row is not None
    tx_bad_sweep, payload_bad_sweep = pack(
        "own-bad-sweep",
        "DEMURRAGE_SWEEP",
        {
            "source_account": "spendable:alex",
            "collector_account": "commons:collector",
            "amount": amount(1),
            "policy_digest": marker("sweep-pol"),
            "interval_epochs": index(1),
            "balance_version": index(alex_row.version),
            "accrual_key": "accrual-bad-1",
        },
        principal="sam",
    )
    with pytest.raises(JournalError):
        journal.apply(tx_bad_sweep, payload_bad_sweep)

    # 6. Commons account is accepted as a bond claimant under Amendment 2.
    j_commons = Journal.open()
    try:
        sc = Script(j_commons, "commons")
        sc.apply("ISSUE_FIXTURE", {"beneficiary_account": "spendable:alex", "amount": amount(100_000_000)})
        sc.apply(
            "BOND_POST",
            {
                "bond_terms_digest": marker("commons-bond"),
                "payer_account": "spendable:alex",
                "bond_account": "bond_free:alex",
                "amount": amount(100_000_000),
            },
            {"claimant_account": "commons:reserve"},
        )
        assert j_commons.bond("bond_free:alex").claimant_account == "commons:reserve"
        # Owner releasing unlocked free bond cover to own spendable account succeeds!
        tx_ok_rel, payload_ok_rel = pack(
            "own-ok-release",
            "BOND_RELEASE",
            {
                "bond_terms_digest": marker("commons-bond"),
                "bond_account": "bond_free:alex",
                "payee_account": "spendable:alex",
                "amount": amount(25_000_000),
            },
            principal="alex",
        )
        j_commons.apply(tx_ok_rel, payload_ok_rel)
        assert j_commons.account("spendable:alex").booked == 25_000_000
        j_commons.verify()
    finally:
        j_commons.close()


def test_finding_4_5_journal_reopen_existing_file(tmp_path: Path) -> None:
    """Journal.open can reopen an existing SQLite file without re-creating tables."""
    db_path = tmp_path / "persisted.sqlite3"
    j1 = Journal.open(db_path)
    try:
        Script(j1, "persist").apply(
            "ISSUE_FIXTURE",
            {"beneficiary_account": "spendable:sam", "amount": amount(42_000_000)},
        )
    finally:
        j1.close()

    j2 = Journal.open(db_path)
    try:
        row = j2.account("spendable:sam")
        assert row is not None
        assert row.booked == 42_000_000
        j2.verify()
    finally:
        j2.close()

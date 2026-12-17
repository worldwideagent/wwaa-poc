"""Random issue, advance, and sweep sequences keep the book at zero."""

from __future__ import annotations

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st
from wwaa_core.demurrage_q64 import Account, decay_at
from wwaa_ledger.journal import Journal

from tests.protocol.journal.conftest import Script, amount, index, marker

pytestmark = pytest.mark.ledger


@given(
    amounts=st.lists(st.integers(min_value=1, max_value=50_000), min_size=1, max_size=4),
    gaps=st.lists(st.integers(min_value=0, max_value=3), min_size=1, max_size=4),
)
@settings(max_examples=20, deadline=None, database=None)
def test_random_sequences_conserve(amounts: list[int], gaps: list[int]) -> None:
    journal = Journal.open()
    try:
        script = Script(journal, "random")
        payer = "spendable:payer-1"
        sweeps = 0
        for minted in amounts:
            script.apply("ISSUE_FIXTURE", {"beneficiary_account": payer, "amount": amount(minted)})
        for gap in gaps:
            if gap:
                script.advance(gap)
            row = journal.account(payer)
            assert row is not None
            decay = decay_at(Account(row.booked, row.ref_epoch), journal.clock())
            if decay <= 0:
                continue
            sweeps += 1
            script.apply(
                "DEMURRAGE_SWEEP",
                {
                    "source_account": payer,
                    "collector_account": "commons:collector",
                    "amount": amount(decay),
                    "policy_digest": marker("sweep-policy"),
                    "interval_epochs": index(gap),
                    "balance_version": index(row.version),
                    "accrual_key": f"accrual-{sweeps}",
                },
            )
        journal.verify()
    finally:
        journal.close()

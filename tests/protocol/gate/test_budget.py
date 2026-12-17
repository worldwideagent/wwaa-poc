"""Tests for pure integer budget helpers (``wwaa_core.broker.budget``)."""

from __future__ import annotations

import pytest
from wwaa_core.broker import (
    BudgetError,
    BudgetKey,
    BudgetLedger,
    BudgetReservation,
    confirm,
    in_flight_for,
    release,
    remaining_for,
    reserve,
    spent_for,
    summary_for,
)
from wwaa_core.dst import FIXTURE_ASSET_ID
from wwaa_core.errors import Decision, DecisionError, ReasonCode

pytestmark = [pytest.mark.unit, pytest.mark.broker]


def test_reserve_confirm_release_and_never_reset() -> None:
    key = BudgetKey("acct-owner", "budget-1", FIXTURE_ASSET_ID)
    limit = 600_000_000
    ledger0 = BudgetLedger.empty()

    assert spent_for(ledger0, key) == 0
    assert in_flight_for(ledger0, key) == 0
    assert remaining_for(ledger0, key, limit) == 600_000_000

    # Reserve 500.391598 (Act 1 golden locked_total)
    res1 = BudgetReservation("res-1", key, "op-1", 500_391_598)
    ledger1 = reserve(ledger0, res1, limit)
    # Pure: ledger0 unchanged
    assert in_flight_for(ledger0, key) == 0
    assert in_flight_for(ledger1, key) == 500_391_598
    assert remaining_for(ledger1, key, limit) == 99_608_402

    # Second reservation exceeding remaining is denied
    res_too_big = BudgetReservation("res-big", key, "op-big", 100_000_000)
    with pytest.raises(DecisionError) as exc_info:
        reserve(ledger1, res_too_big, limit)
    assert exc_info.value.decision is Decision.DENY
    assert exc_info.value.reason_codes == (ReasonCode.BUDGET_EXCEEDED,)

    # Reserve 50_000_000 alongside res1, then release it
    res2 = BudgetReservation("res-2", key, "op-2", 50_000_000)
    ledger2 = reserve(ledger1, res2, limit)
    assert in_flight_for(ledger2, key) == 550_391_598
    assert remaining_for(ledger2, key, limit) == 49_608_402

    ledger3 = release(ledger2, "res-2")
    assert in_flight_for(ledger3, key) == 500_391_598
    assert spent_for(ledger3, key) == 0

    # Confirm res1 at net settled cost 400_179_054
    ledger4 = confirm(ledger3, "res-1", settled_amount=400_179_054)
    assert in_flight_for(ledger4, key) == 0
    assert spent_for(ledger4, key) == 400_179_054
    summary = summary_for(ledger4, key, limit)
    assert summary.remaining == 199_820_946

    # Confirmed budget can NEVER be released, reset, or re-reserved with same id
    assert not hasattr(ledger4, "reset")
    with pytest.raises(BudgetError, match="never reset"):
        release(ledger4, "res-1")
    with pytest.raises(BudgetError):
        confirm(ledger4, "res-1")
    with pytest.raises(BudgetError):
        reserve(ledger4, res1, limit)


def test_budget_isolated_per_authority_and_asset() -> None:
    k1 = BudgetKey("acct-owner", "budget-1", FIXTURE_ASSET_ID)
    k2 = BudgetKey("acct-owner", "budget-2", FIXTURE_ASSET_ID)
    k3 = BudgetKey("acct-owner", "budget-1", "other:asset")

    ledger = BudgetLedger.empty()
    ledger = reserve(ledger, BudgetReservation("r1", k1, "op-1", 400), 500)
    ledger = confirm(ledger, "r1")
    ledger = reserve(ledger, BudgetReservation("r2", k2, "op-2", 300), 500)

    assert spent_for(ledger, k1) == 400
    assert in_flight_for(ledger, k1) == 0
    assert spent_for(ledger, k2) == 0
    assert in_flight_for(ledger, k2) == 300
    assert spent_for(ledger, k3) == 0
    assert remaining_for(ledger, k3, 500) == 500


def test_budget_rejects_invalid_amounts_and_duplicates() -> None:
    key = BudgetKey("acct-owner", "budget-1", FIXTURE_ASSET_ID)
    with pytest.raises(BudgetError):
        BudgetReservation("r-neg", key, "op-1", -1)
    with pytest.raises(BudgetError):
        BudgetReservation("r-bool", key, "op-1", True)  # type: ignore[arg-type]

    ledger = BudgetLedger.empty()
    r = BudgetReservation("r-dup", key, "op-1", 10)
    ledger = reserve(ledger, r, 100)
    with pytest.raises(BudgetError):
        reserve(ledger, r, 100)
    with pytest.raises(BudgetError):
        confirm(ledger, "r-dup", settled_amount=11)
    with pytest.raises(BudgetError):
        release(ledger, "r-missing")

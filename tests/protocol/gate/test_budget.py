"""Tests for pure integer budget helpers (``wwaa_core.broker.budget``)."""

from __future__ import annotations

import pytest
from wwaa_core.actions import ActionKind
from wwaa_core.broker import (
    EFFECT_SPECS,
    AudienceRule,
    BudgetError,
    BudgetKey,
    BudgetLedger,
    BudgetReservation,
    confirm,
    effect_spec_for,
    expected_audience_rule,
    extract_effect_value,
    in_flight_for,
    is_term_funded,
    release,
    remaining_for,
    reserve,
    spent_for,
    summary_for,
)
from wwaa_core.dst import FIXTURE_ASSET_ID
from wwaa_core.errors import Decision, DecisionError, ReasonCode
from wwaa_core.types import example_for

pytestmark = [pytest.mark.unit, pytest.mark.broker]


def test_reserve_confirm_release_and_never_reset() -> None:
    key = BudgetKey("acct-owner", "budget-1", FIXTURE_ASSET_ID)
    limit = 600_000_000
    ledger0 = BudgetLedger.empty()

    assert spent_for(ledger0, key) == 0
    assert in_flight_for(ledger0, key) == 0
    assert remaining_for(ledger0, key, limit) == 600_000_000

    # Reserve 500.402792 (Act 1 golden locked_total)
    res1 = BudgetReservation("res-1", key, "op-1", 500_402_792)
    ledger1 = reserve(ledger0, res1, limit)
    # Pure: ledger0 unchanged
    assert in_flight_for(ledger0, key) == 0
    assert in_flight_for(ledger1, key) == 500_402_792
    assert remaining_for(ledger1, key, limit) == 99_597_208

    # Second reservation exceeding remaining is denied
    res_too_big = BudgetReservation("res-big", key, "op-big", 100_000_000)
    with pytest.raises(DecisionError) as exc_info:
        reserve(ledger1, res_too_big, limit)
    assert exc_info.value.decision is Decision.DENY
    assert exc_info.value.reason_codes == (ReasonCode.BUDGET_EXCEEDED,)

    # Reserve 50_000_000 alongside res1, then release it
    res2 = BudgetReservation("res-2", key, "op-2", 50_000_000)
    ledger2 = reserve(ledger1, res2, limit)
    assert in_flight_for(ledger2, key) == 550_402_792
    assert remaining_for(ledger2, key, limit) == 49_597_208

    ledger3 = release(ledger2, "res-2")
    assert in_flight_for(ledger3, key) == 500_402_792
    assert spent_for(ledger3, key) == 0

    # Confirm res1 at net settled cost 400_179_059
    ledger4 = confirm(ledger3, "res-1", settled_amount=400_179_059)
    assert in_flight_for(ledger4, key) == 0
    assert spent_for(ledger4, key) == 400_179_059
    summary = summary_for(ledger4, key, limit)
    assert summary.remaining == 199_820_941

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


def test_budget_term_cid_funded_once_and_freed_on_release() -> None:
    key = BudgetKey("acct-owner", "budget-1", FIXTURE_ASSET_ID)
    term_cid = "s512:" + f"{77:0128x}"
    ledger0 = BudgetLedger.empty()
    assert not is_term_funded(ledger0, key, term_cid)

    r1 = BudgetReservation("res:pay:1", key, "op-1", 100, term_cid=term_cid)
    ledger1 = reserve(ledger0, r1, 500)
    assert is_term_funded(ledger1, key, term_cid)

    # Second reservation for same term_cid while in-flight raises BudgetError
    r2 = BudgetReservation("res:pay:2", key, "op-2", 100, term_cid=term_cid)
    with pytest.raises(BudgetError, match="already funded"):
        reserve(ledger1, r2, 500)

    # Releasing unconfirmed reservation allows a retry
    ledger_rel = release(ledger1, "res:pay:1")
    assert not is_term_funded(ledger_rel, key, term_cid)
    ledger_retry = reserve(ledger_rel, r2, 500)
    assert is_term_funded(ledger_retry, key, term_cid)

    # Confirming permanently locks term_cid against re-funding
    ledger_conf = confirm(ledger_retry, "res:pay:2")
    assert is_term_funded(ledger_conf, key, term_cid)
    r3 = BudgetReservation("res:pay:3", key, "op-3", 100, term_cid=term_cid)
    with pytest.raises(BudgetError, match="already funded"):
        reserve(ledger_conf, r3, 500)


def test_effects_closed_table_completeness_and_refusals() -> None:
    assert set(EFFECT_SPECS.keys()) == set(ActionKind)
    assert effect_spec_for("UNKNOWN_ACTION") is None
    assert expected_audience_rule(ActionKind.PAY_HOLD, "terms") is AudienceRule.LEDGER
    assert expected_audience_rule(ActionKind.PAY_HOLD, "route.interest") is None
    assert expected_audience_rule(ActionKind.DISCOVER, "route.interest") is AudienceRule.RECIPIENT

    # extract_effect_value reads amount/fee from terms & vouch.instruction and refuses unlisted pairs
    terms_ex = example_for("terms")
    val_terms = extract_effect_value(ActionKind.PAY_HOLD, "terms", terms_ex)
    assert val_terms.asset_id == FIXTURE_ASSET_ID
    assert val_terms.amount > 0

    vi_ex = example_for("vouch.instruction")
    val_rel = extract_effect_value(ActionKind.HOLD_RELEASE, "vouch.instruction", vi_ex)
    assert val_rel.amount == 0 and val_rel.fee == 0
    val_tx = extract_effect_value(ActionKind.TRANSFER, "vouch.instruction", vi_ex)
    assert val_tx.amount == 400_000_000 and val_tx.fee == 0

    with pytest.raises(ValueError, match="disallowed effect"):
        extract_effect_value(ActionKind.PAY_HOLD, "route.interest", example_for("route.interest"))

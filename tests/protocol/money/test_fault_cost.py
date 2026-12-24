"""``highest_fault_cost``: the ledger never books more than the amount that an owner was shown."""

from __future__ import annotations

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st
from wwaa_core.vouch.holds import (
    Hold,
    close_slice,
    dispose_slice,
    freeze_slice,
    highest_fault_cost,
    open_hold,
    release_around_slice,
    settle_around_slice,
)


def booked_cost(hold: Hold, epoch: int, award: int) -> int:
    """Return what an admitted fault costs the seller when it is booked now: lien and open claim.

    The ledger refuses some findings while the rest is open, because the rest would run
    short. A refused finding costs nothing now and is covered by the later epochs.
    """
    kept = hold.frozen_slice - award
    if hold.principal > hold.frozen_slice:
        try:
            return dispose_slice(
                hold, epoch, payer_principal=award, payee_principal=kept, payee_at_fault=True
            ).restitution
        except ValueError as refused:
            assert "remainder would be short" in str(refused)
            return 0
    closed = close_slice(
        hold, epoch, payee_awards=(kept,), payer_award=award, status="disposed", payee_at_fault=True
    )
    return closed.result.restitution + closed.payer_open


@settings(max_examples=300, deadline=None)
@given(
    data=st.data(),
    principal=st.integers(min_value=1, max_value=10**13),
    opened_epoch=st.integers(min_value=0, max_value=100),
    time_limit=st.integers(min_value=1, max_value=240),
    window=st.sampled_from([0, 1, 24, 120]),
)
def test_no_booking_costs_more_whenever_the_rest_closes(
    data: st.DataObject, principal: int, opened_epoch: int, time_limit: int, window: int
) -> None:
    frozen = data.draw(st.integers(min_value=1, max_value=principal))
    award = data.draw(st.integers(min_value=0, max_value=frozen))
    hold = freeze_slice(open_hold(principal, opened_epoch, time_limit, claim_window=window).hold, frozen)
    limit = hold.limit_epoch
    now = data.draw(st.integers(min_value=opened_epoch, max_value=limit))
    last = data.draw(st.integers(min_value=now, max_value=hold.funded_epoch))
    highest = highest_fault_cost(hold, now, last, award)
    booked = data.draw(st.integers(min_value=now, max_value=last))
    if principal == frozen:
        assert booked_cost(hold, booked, award) <= highest
        # Nothing can close in between, so the last epoch is the worst, and the amount is exact.
        assert booked_cost(hold, last, award) == highest
        return
    if booked <= limit:
        assert booked_cost(hold, booked, award) <= highest
    closing = data.draw(st.integers(min_value=now, max_value=min(last, limit)))
    rest = principal - frozen
    if closing < limit:
        commons = data.draw(st.integers(min_value=0, max_value=rest))
        try:
            alone = settle_around_slice(hold, closing, payee_amount=rest - commons, commons_share=commons).hold
        except (ArithmeticError, ValueError):
            return
    else:
        alone = release_around_slice(hold, limit).hold
    assert booked_cost(alone, last, award) <= highest


def test_the_rest_closing_first_can_cost_more_than_waiting() -> None:
    """A slice that is left alone keeps the carry of the whole hold, and that decays at the payer's cost."""
    hold = freeze_slice(open_hold(100_000_000, 0, 168, claim_window=24).hold, 1_000_000)
    waiting = booked_cost(hold, 168, 1_000_000)
    alone = settle_around_slice(hold, 100, payee_amount=99_000_000).hold
    closed_first = booked_cost(alone, 192, 1_000_000)
    highest = highest_fault_cost(hold, 0, 192, 1_000_000)
    assert waiting < closed_first <= highest


def test_the_cost_is_no_forecast_of_the_lien_alone() -> None:
    """What the lien cannot pay is an open claim against the seller, and the owner reads it too."""
    hold = freeze_slice(open_hold(1_000_000_000, 0, 24, claim_window=0).hold, 1_000_000_000)
    late = close_slice(hold, 5_000, payee_awards=(0,), payer_award=1_000_000_000, status="disposed", payee_at_fault=True)
    assert late.payer_open > 0
    assert highest_fault_cost(hold, 24, 5_000, 1_000_000_000) == late.result.restitution + late.payer_open


def test_only_a_frozen_slice_of_an_open_hold_has_a_price() -> None:
    plain = open_hold(100, 5, 24).hold
    hold = freeze_slice(plain, 60)
    for bad in (
        (plain, 5, 6, 0),
        (hold, 5, 6, 61),
        (hold, 5, 6, -1),
        (hold, 4, 6, 60),
        (hold, 7, 6, 60),
    ):
        with pytest.raises(ValueError):
            highest_fault_cost(*bad)
    assert highest_fault_cost(hold, 5, 5, 0) == 0

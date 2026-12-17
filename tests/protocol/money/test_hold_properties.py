"""Randomized hold conservation, solvency, and frozen-slice properties."""

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st
from wwaa_core.demurrage_q64 import Account, value_at
from wwaa_core.vouch import legs_sum
from wwaa_core.vouch.dispute import Disposition, resolve_slice
from wwaa_core.vouch.holds import (
    freeze_slice,
    open_hold,
    outstanding_decay,
    refund_on_breach,
    release,
    settle,
    settle_around_slice,
    time_limit_default,
)


@settings(max_examples=120)
@given(
    data=st.data(),
    principal=st.integers(min_value=1, max_value=10**13),
    opened_epoch=st.integers(min_value=0, max_value=100),
    time_limit=st.integers(min_value=1, max_value=500),
)
def test_settlement_is_balanced_and_never_short(
    data: st.DataObject,
    principal: int,
    opened_epoch: int,
    time_limit: int,
) -> None:
    elapsed = data.draw(st.integers(min_value=0, max_value=time_limit))
    commons = data.draw(st.integers(min_value=0, max_value=principal))
    opened = open_hold(principal, opened_epoch, time_limit, default="settle")
    epoch = opened_epoch + elapsed
    assert value_at(opened.hold.account, epoch) >= principal
    minimal_check = Account(opened.payer_lock - 1, opened_epoch)
    assert value_at(minimal_check, opened.hold.limit_epoch) < principal

    result = settle(opened.hold, epoch, commons_share=commons)
    assert legs_sum(opened.postings) == 0
    assert legs_sum(result.postings) == 0
    assert result.payer_amount >= 0
    assert result.payee_amount + result.commons_fee + result.payer_amount == value_at(opened.hold.account, epoch)
    assert result.payer_amount + result.commons_fee + result.payee_amount + result.hold_decay == opened.payer_lock

    automatic = time_limit_default(opened.hold, opened.hold.limit_epoch, commons_share=commons)
    assert automatic.hold.status == "settled"
    assert legs_sum(automatic.postings) == 0


@settings(max_examples=100)
@given(
    data=st.data(),
    principal=st.integers(min_value=1, max_value=10**13),
    time_limit=st.integers(min_value=1, max_value=500),
)
def test_release_and_breach_refund_are_balanced(
    data: st.DataObject,
    principal: int,
    time_limit: int,
) -> None:
    epoch = data.draw(st.integers(min_value=0, max_value=time_limit))
    opened = open_hold(principal, 0, time_limit)
    released = release(opened.hold, epoch)
    assert released.payer_amount == value_at(opened.hold.account, epoch)
    assert legs_sum(released.postings) == 0

    refunded = refund_on_breach(opened.hold, epoch)
    assert refunded.payer_amount == opened.payer_lock
    assert refunded.bond_release >= 0
    assert legs_sum(refunded.postings) == 0


@settings(max_examples=100)
@given(
    data=st.data(),
    principal=st.integers(min_value=2, max_value=10**12),
    time_limit=st.integers(min_value=2, max_value=300),
)
def test_frozen_slice_settles_around_and_disposes_exactly(
    data: st.DataObject,
    principal: int,
    time_limit: int,
) -> None:
    frozen_amount = data.draw(st.integers(min_value=1, max_value=principal))
    first_epoch = data.draw(st.integers(min_value=0, max_value=time_limit))
    second_epoch = data.draw(st.integers(min_value=first_epoch, max_value=time_limit))
    payer_principal = data.draw(st.integers(min_value=0, max_value=frozen_amount))
    opened = open_hold(principal, 0, time_limit)
    frozen = freeze_slice(opened.hold, frozen_amount)
    assert frozen.account == opened.hold.account
    assert outstanding_decay(frozen, first_epoch) == outstanding_decay(opened.hold, first_epoch)

    remaining = value_at(frozen.account, first_epoch) - (principal - frozen_amount)
    at_limit = value_at(Account(remaining, first_epoch), time_limit)
    if at_limit < frozen_amount:
        with pytest.raises(ValueError, match="short at the time limit"):
            settle_around_slice(frozen, first_epoch)
        return

    partial = settle_around_slice(frozen, first_epoch)
    assert partial.payee_amount == principal - frozen_amount
    assert partial.hold.principal == frozen_amount
    assert partial.hold.account.booked >= frozen_amount
    assert legs_sum(partial.postings) == 0

    disposed = resolve_slice(
        partial.hold,
        second_epoch,
        Disposition(payer_principal, frozen_amount - payer_principal),
    )
    assert disposed.payee_amount == frozen_amount - payer_principal
    assert disposed.payer_amount >= 0
    assert legs_sum(disposed.postings) == 0
    assert disposed.payer_amount + disposed.payee_amount + disposed.hold_decay == partial.hold.account.booked

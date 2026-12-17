"""Index, anchoring, and sweep properties."""

from hypothesis import given
from hypothesis import strategies as st
from wwaa_core.demurrage_q64 import ALPHA_Q, Q64_ONE, Account, decay_at, index_at, reanchor, sweep, value_at


def test_alpha_is_the_largest_integer_meeting_annual_bound() -> None:
    periods = 8760
    scale = Q64_ONE ** periods
    assert 100 * ALPHA_Q ** periods <= 96 * scale
    assert 100 * (ALPHA_Q + 1) ** periods > 96 * scale


@given(epoch=st.integers(min_value=0, max_value=2000))
def test_index_strictly_decreases(epoch: int) -> None:
    assert index_at(epoch + 1) < index_at(epoch)


@given(
    booked=st.integers(min_value=0, max_value=10**15),
    ref=st.integers(min_value=0, max_value=100),
    elapsed=st.integers(min_value=0, max_value=500),
)
def test_sweep_is_balanced_and_reanchors(booked: int, ref: int, elapsed: int) -> None:
    account = Account(booked, ref)
    epoch = ref + elapsed
    result = sweep(account, epoch)
    assert result.decay == booked - value_at(account, epoch) == decay_at(account, epoch)
    assert result.account.ref == epoch
    assert result.account.booked + result.decay == booked
    assert result.account_amount + result.commons_amount == 0
    assert result.commons_amount == result.decay
    assert value_at(result.account, epoch) == result.account.booked
    assert value_at(account, epoch) <= booked


@given(
    booked=st.integers(min_value=1, max_value=10**12),
    payout=st.integers(min_value=0, max_value=10**12),
)
def test_reanchor_separates_payout_from_decay(booked: int, payout: int) -> None:
    live = value_at(Account(booked, 0), 10)
    payout = min(payout, live)
    result = reanchor(Account(booked, 0), 10, live - payout)
    assert result.account.booked == live - payout
    assert result.decay == booked - live
    assert result.account.booked + payout + result.decay == booked

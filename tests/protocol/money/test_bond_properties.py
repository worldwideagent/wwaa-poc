"""Bond free-cover, lien-exclusion, and forfeiture properties."""

from hypothesis import given, settings
from hypothesis import strategies as st
from wwaa_core.demurrage_q64 import value_at
from wwaa_core.vouch import legs_sum
from wwaa_core.vouch.bond import (
    BondTerms,
    forfeit,
    free_cover,
    freeze,
    lien,
    post,
    release_lien,
    scheduled_loss,
)


@settings(max_examples=100)
@given(
    data=st.data(),
    amount=st.integers(min_value=1, max_value=10**13),
    epoch=st.integers(min_value=0, max_value=200),
    findings=st.integers(min_value=0, max_value=5),
)
def test_bond_loss_never_exceeds_frozen_free_cover(
    data: st.DataObject,
    amount: int,
    epoch: int,
    findings: int,
) -> None:
    bonded = post(amount, 0)
    encumbered = data.draw(st.integers(min_value=0, max_value=amount))
    lien_result = lien(bonded, encumbered, 0)
    assert legs_sum(lien_result.postings) == 0
    assert free_cover(lien_result.bond, 0) == amount - encumbered
    assert lien_result.lien in lien_result.bond.open_liens

    frozen = freeze(lien_result.bond, epoch)
    assert legs_sum(frozen.postings) == 0
    available = value_at(frozen.bond.frozen, epoch)
    result = forfeit(frozen.bond, BondTerms(), epoch, findings)
    assert result.scheduled_loss == scheduled_loss(BondTerms(), findings)
    assert result.forfeited <= available
    assert result.forfeited <= free_cover(lien_result.bond, epoch) <= amount - encumbered
    assert result.forfeited == min(result.scheduled_loss, available)
    assert result.restitution_amount + result.destination_amount == result.forfeited
    assert result.shortfall == result.scheduled_loss - result.forfeited
    assert result.bond.open_liens == lien_result.bond.open_liens
    assert value_at(result.bond.open_liens[0], epoch) == value_at(lien_result.lien, epoch) if encumbered else True
    assert legs_sum(result.postings) == 0


@given(amount=st.integers(min_value=0, max_value=10**12), epoch=st.integers(min_value=0, max_value=200))
def test_releasing_lien_returns_only_its_live_value(amount: int, epoch: int) -> None:
    bonded = post(amount, 0)
    encumbered = lien(bonded, amount, 0)
    released = release_lien(encumbered.bond, encumbered.lien, epoch)
    assert released.bond.free.booked == value_at(bonded.free, epoch)
    assert released.bond.open_liens == ()
    assert legs_sum(released.postings) == 0


def test_quadratic_schedule_and_restitution_cap() -> None:
    terms = BondTerms()
    assert scheduled_loss(terms, 0) == 0
    assert scheduled_loss(terms, 1) == 100000000
    assert scheduled_loss(terms, 2) == 400000000
    bonded = freeze(post(70000000, 0), 0).bond
    result = forfeit(bonded, terms, 0, 1, restitution=50000000)
    assert result.forfeited == 70000000
    assert result.restitution_amount == 50000000
    assert result.destination_amount == 20000000
    assert result.shortfall == 30000000
    assert legs_sum(result.postings) == 0

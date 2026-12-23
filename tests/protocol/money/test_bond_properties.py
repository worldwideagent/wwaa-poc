"""Bond free-cover, lien-exclusion, and forfeiture properties."""

from hypothesis import given, settings
from hypothesis import strategies as st
from wwaa_core.demurrage_q64 import Account, value_at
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
    # A bond is frozen in one block and forfeited in a later one, so its cover decays in between.
    later = data.draw(st.integers(min_value=epoch, max_value=epoch + 200))
    available = value_at(frozen.bond.frozen, later)
    result = forfeit(frozen.bond, BondTerms(), later, findings)
    assert result.scheduled_loss == scheduled_loss(BondTerms(), findings)
    assert result.forfeited <= available
    assert result.forfeited <= free_cover(lien_result.bond, later) <= amount - encumbered
    assert result.forfeited == min(result.scheduled_loss, available)
    assert result.restitution_amount + result.destination_amount == result.forfeited
    assert result.shortfall == result.scheduled_loss - result.forfeited
    assert result.bond.open_liens == lien_result.bond.open_liens == (lien_result.lien,)
    assert legs_sum(result.postings) == 0


@given(amount=st.integers(min_value=0, max_value=10**12), epoch=st.integers(min_value=0, max_value=200))
def test_releasing_lien_returns_only_its_live_value(amount: int, epoch: int) -> None:
    bonded = post(amount, 0)
    encumbered = lien(bonded, amount, 0)
    released = release_lien(encumbered.bond, encumbered.lien, epoch)
    assert released.bond.free.booked == value_at(bonded.free, epoch)
    assert released.bond.open_liens == ()
    assert legs_sum(released.postings) == 0


def test_loss_is_capped_at_the_live_value_of_the_frozen_cover() -> None:
    """The scheduled loss equals the amount frozen, but 24 epochs later less than that is left."""
    frozen = freeze(post(150000000, 0), 0, 100000000).bond
    result = forfeit(frozen, BondTerms(), 24, 1)
    assert result.scheduled_loss == 100000000
    assert result.forfeited == value_at(Account(100000000, 0), 24) == 99988816
    assert result.shortfall == 11184
    assert legs_sum(result.postings) == 0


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

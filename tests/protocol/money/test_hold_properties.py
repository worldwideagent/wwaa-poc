"""Randomized hold conservation, solvency, and frozen-slice properties."""

from collections.abc import Callable
from dataclasses import replace

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st
from wwaa_core.demurrage_q64 import Account, value_at
from wwaa_core.vouch import legs_sum
from wwaa_core.vouch.dispute import Disposition, resolve_slice
from wwaa_core.vouch.holds import (
    MAX_FUNDED_EPOCHS,
    Hold,
    close_slice,
    dispose_slice,
    freeze_slice,
    open_hold,
    outstanding_decay,
    refund_on_breach,
    release,
    release_around_slice,
    settle,
    settle_around_slice,
    time_limit_default,
)

# Terms without a claim window are as common as terms with one.
WINDOWS = st.one_of(st.just(0), st.integers(min_value=1, max_value=200))


@settings(max_examples=120)
@given(
    data=st.data(),
    principal=st.integers(min_value=1, max_value=10**13),
    opened_epoch=st.integers(min_value=0, max_value=100),
    time_limit=st.integers(min_value=1, max_value=500),
    window=WINDOWS,
)
def test_settlement_is_balanced_and_never_short(
    data: st.DataObject,
    principal: int,
    opened_epoch: int,
    time_limit: int,
    window: int,
) -> None:
    elapsed = data.draw(st.integers(min_value=0, max_value=time_limit))
    commons = data.draw(st.integers(min_value=0, max_value=principal))
    opened = open_hold(principal, opened_epoch, time_limit, claim_window=window, default="settle")
    epoch = opened_epoch + elapsed
    assert value_at(opened.hold.account, epoch) >= principal
    end = opened_epoch + time_limit + window
    assert (opened.hold.limit_epoch, opened.hold.funded_epoch) == (opened_epoch + time_limit, end)
    # Enough when the carry ends, with the one unit for the payout at the limit, and not a unit more.
    target = principal + (1 if window else 0)
    assert value_at(opened.hold.account, end) >= target > value_at(Account(opened.payer_lock - 1, opened_epoch), end)
    assert value_at(opened.hold.lien, end) >= opened.hold.carry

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
    window=WINDOWS,
)
def test_release_and_breach_refund_are_balanced(
    data: st.DataObject,
    principal: int,
    time_limit: int,
    window: int,
) -> None:
    epoch = data.draw(st.integers(min_value=0, max_value=time_limit))
    opened = open_hold(principal, 0, time_limit, claim_window=window)
    released = release(opened.hold, epoch)
    assert released.payer_amount == value_at(opened.hold.account, epoch)
    assert legs_sum(released.postings) == 0

    refunded = refund_on_breach(opened.hold, epoch)
    assert refunded.payer_amount == opened.payer_lock
    assert refunded.bond_release >= 0
    assert legs_sum(refunded.postings) == 0


def _assert_slice_is_whole_at_its_end(alone: Hold, frozen_amount: int) -> None:
    """Whenever the slice closes in its claim window, its award is paid in full."""
    for epoch in {alone.account.ref, alone.limit_epoch, alone.funded_epoch}:
        closed = close_slice(alone, epoch, payee_awards=(frozen_amount,), status="disposed")
        assert (closed.payee_paid, closed.open_total) == ((frozen_amount,), 0)
        assert legs_sum(closed.result.postings) == 0


def _assert_default_runs_around_slice(
    principal: int, frozen_amount: int, time_limit: int, commons: int, window: int = 0
) -> None:
    """At the limit the pinned default moves the undisputed remainder only; the slice is left frozen."""
    undisputed = principal - frozen_amount
    for default in ("release", "settle"):
        opened = open_hold(principal, 0, time_limit, claim_window=window, default=default)
        frozen = freeze_slice(opened.hold, frozen_amount)
        result = time_limit_default(frozen, time_limit, commons_share=commons if default == "settle" else 0)
        assert legs_sum(result.postings) == 0
        assert result.hold.status == "open"
        assert result.hold.frozen_slice == result.hold.principal == frozen_amount
        assert result.hold.lien == opened.hold.lien
        assert result.bond_release == result.lien_decay == 0
        assert value_at(result.hold.account, time_limit) >= frozen_amount
        if default == "settle":
            assert result.payer_amount == 0
            assert result.payee_amount + commons == undisputed
            assert result.commons_fee == max(0, commons - result.hold_decay)
        else:
            assert result.payee_amount == result.commons_fee == 0
            kept = result.hold.account.booked
            assert result.payer_amount == value_at(opened.hold.account, time_limit) - kept >= undisputed
            # The slice keeps what it needs through the window and not a unit more.
            assert value_at(Account(kept - 1, time_limit), time_limit + window) < frozen_amount
        _assert_slice_is_whole_at_its_end(result.hold, frozen_amount)
        moved = result.payer_amount + result.payee_amount + result.commons_amount
        assert moved + result.hold.account.booked == opened.payer_lock

        # With only the slice left, nothing more is due at the limit.
        with pytest.raises(ValueError, match="only the frozen slice is left"):
            time_limit_default(result.hold, time_limit)
        closed = resolve_slice(result.hold, time_limit, Disposition(0, frozen_amount))
        assert closed.hold.status == "disposed"
        assert closed.payee_amount == frozen_amount
        assert legs_sum(closed.postings) == 0


def _assert_slice_disposed_first(
    principal: int,
    frozen_amount: int,
    time_limit: int,
    first_epoch: int,
    second_epoch: int,
    payer_principal: int,
    window: int = 0,
) -> None:
    """A disposition before any settlement pays the two awards and nothing else."""
    undisputed = principal - frozen_amount
    opened = open_hold(principal, 0, time_limit, claim_window=window)
    frozen = freeze_slice(opened.hold, frozen_amount)
    remaining = value_at(frozen.account, first_epoch) - frozen_amount
    end, needed = time_limit + window, undisputed + (1 if window else 0)
    if value_at(Account(remaining, first_epoch), end) < needed:
        # Paying the awards re-anchors the hold; a rounding that would leave it short is refused.
        with pytest.raises(ValueError, match="short when its carry ends"):
            dispose_slice(
                frozen,
                first_epoch,
                payer_principal=payer_principal,
                payee_principal=frozen_amount - payer_principal,
            )
        return

    disposed = resolve_slice(frozen, first_epoch, Disposition(payer_principal, frozen_amount - payer_principal))
    assert legs_sum(disposed.postings) == 0
    assert disposed.payer_amount == payer_principal
    assert disposed.payee_amount == frozen_amount - payer_principal
    assert disposed.hold.status == "open"
    assert disposed.hold.frozen_slice == 0
    assert disposed.hold.principal == undisputed
    assert disposed.hold.lien == opened.hold.lien
    assert disposed.bond_release == disposed.lien_decay == 0
    assert value_at(disposed.hold.account, end) >= needed

    # The two parts are separate lots (HLD-012): a breach refund of the remainder restores what a hold
    # of its own would have, plus the carry the slice did not use. Every amount is rounded separately.
    own_lock = open_hold(undisputed, 0, time_limit, claim_window=window).payer_lock
    slice_hold = open_hold(frozen_amount, 0, time_limit, claim_window=window).hold
    slice_left = value_at(slice_hold.account, first_epoch) - frozen_amount
    # Two holds of their own have the unit for the payout at the limit twice; it costs at most two units.
    assert abs(disposed.hold.reference - (own_lock + slice_left)) <= (4 if window else 2)
    refunded = refund_on_breach(disposed.hold, second_epoch)
    assert refunded.payer_amount == disposed.hold.reference
    assert refunded.bond_release >= 0
    assert legs_sum(refunded.postings) == 0

    # The lien was sized for the opening carry, so no payout may leave more than that to restore.
    assert disposed.hold.reference - undisputed <= opened.hold.carry

    # The remainder then moves by its own settlement and is never short.
    settled = settle(disposed.hold, second_epoch)
    assert settled.payee_amount == undisputed
    assert settled.payer_amount >= 0
    assert legs_sum(settled.postings) == 0
    paid_out = disposed.payer_amount + disposed.payee_amount + settled.payer_amount + settled.payee_amount
    assert paid_out + disposed.hold_decay + settled.hold_decay == opened.payer_lock


def _assert_only_the_close_is_left(left: Hold, epoch: int) -> None:
    """Once the undisputed part is paid, nothing books the slice anew: every operation but its close is refused."""
    moves: tuple[tuple[str, Callable[[], object]], ...] = (
        ("already present", lambda: freeze_slice(left, 1)),
        ("settle around a frozen slice", lambda: settle(left, epoch)),
        ("no undisputed principal", lambda: settle_around_slice(left, epoch)),
        ("frozen slice is closed by its disposition", lambda: release(left, epoch)),
        ("frozen slice is closed by its disposition", lambda: refund_on_breach(left, epoch)),
        ("no undisputed principal", lambda: release_around_slice(left, left.limit_epoch)),
        ("only the frozen slice is left", lambda: time_limit_default(left, left.limit_epoch)),
    )
    for reason, move in moves:
        with pytest.raises(ValueError, match=reason):
            move()


def test_an_early_settlement_may_use_the_reserved_unit_and_an_early_disposition_may_not() -> None:
    """7 with 3 frozen, limit 2, window 1. After the settlement of the 4 only the close of the 3 can follow."""
    for default in ("release", "settle"):
        frozen = freeze_slice(open_hold(7, 0, 2, claim_window=1, default=default).hold, 3)
        # The rest stays open here. Another slice can be frozen, and the default at the limit needs the unit.
        with pytest.raises(ValueError, match="short when its carry ends"):
            dispose_slice(frozen, 1, payer_principal=3, payee_principal=0)

        left = settle_around_slice(frozen, 1).hold
        assert value_at(left.account, left.funded_epoch) == left.principal == left.frozen_slice == 3
        for epoch in range(1, left.funded_epoch + 1):
            _assert_only_the_close_is_left(left, min(epoch, left.limit_epoch))
            for payer_award in range(4):
                close = close_slice(
                    left,
                    epoch,
                    payee_awards=(3 - payer_award,),
                    payer_award=payer_award,
                    status="disposed",
                    payee_at_fault=True,
                )
                assert (close.payee_paid, close.open_total, close.result.hold.status) == ((3 - payer_award,), 0, "disposed")
                assert legs_sum(close.result.postings) == 0


@settings(max_examples=100)
@given(
    data=st.data(),
    principal=st.integers(min_value=2, max_value=10**12),
    time_limit=st.integers(min_value=2, max_value=300),
    window=WINDOWS,
)
def test_frozen_slice_settles_around_and_disposes_exactly(
    data: st.DataObject,
    principal: int,
    time_limit: int,
    window: int,
) -> None:
    frozen_amount = data.draw(st.integers(min_value=1, max_value=principal))
    first_epoch = data.draw(st.integers(min_value=0, max_value=time_limit))
    second_epoch = data.draw(st.integers(min_value=first_epoch, max_value=time_limit))
    payer_principal = data.draw(st.integers(min_value=0, max_value=frozen_amount))
    opened = open_hold(principal, 0, time_limit, claim_window=window)
    frozen = freeze_slice(opened.hold, frozen_amount)
    assert frozen.account == opened.hold.account
    assert outstanding_decay(frozen, first_epoch) == outstanding_decay(opened.hold, first_epoch)

    # No exit of the whole hold may carry the disputed slice with it.
    for whole_hold_exit in (release, refund_on_breach, settle):
        with pytest.raises(ValueError, match="frozen slice"):
            whole_hold_exit(frozen, first_epoch)

    if frozen_amount == principal:
        # Nothing is undisputed, so a settlement would only re-anchor the hold: refused untouched.
        with pytest.raises(ValueError, match="no undisputed principal"):
            settle_around_slice(frozen, first_epoch)
        disposed = resolve_slice(frozen, second_epoch, Disposition(payer_principal, principal - payer_principal))
        assert disposed.payee_amount == principal - payer_principal
        assert disposed.payer_amount + disposed.payee_amount + disposed.hold_decay == opened.payer_lock
        assert legs_sum(disposed.postings) == 0
        _assert_slice_is_whole_at_its_end(frozen, frozen_amount)
        return

    commons = data.draw(st.integers(min_value=0, max_value=principal - frozen_amount))
    _assert_default_runs_around_slice(principal, frozen_amount, time_limit, commons, window)
    _assert_slice_disposed_first(
        principal, frozen_amount, time_limit, first_epoch, second_epoch, payer_principal, window
    )
    if first_epoch < time_limit:
        with pytest.raises(ValueError, match="only at the pinned time limit"):
            release_around_slice(frozen, first_epoch)

    remaining = value_at(frozen.account, first_epoch) - (principal - frozen_amount)
    if first_epoch < time_limit and value_at(Account(remaining, first_epoch), time_limit + window) < frozen_amount:
        assert not window, "the allowance covers the one rounding of this payout"
        with pytest.raises(ValueError, match="short when its carry ends"):
            settle_around_slice(frozen, first_epoch)
        return

    partial = settle_around_slice(frozen, first_epoch)
    assert partial.payee_amount == principal - frozen_amount
    assert partial.hold.principal == frozen_amount
    assert partial.hold.account.booked >= frozen_amount
    assert legs_sum(partial.postings) == 0
    _assert_slice_is_whole_at_its_end(partial.hold, frozen_amount)
    _assert_only_the_close_is_left(partial.hold, second_epoch)

    disposed = resolve_slice(
        partial.hold,
        second_epoch,
        Disposition(payer_principal, frozen_amount - payer_principal),
    )
    assert disposed.payee_amount == frozen_amount - payer_principal
    assert disposed.payer_amount >= 0
    assert legs_sum(disposed.postings) == 0
    assert disposed.payer_amount + disposed.payee_amount + disposed.hold_decay == partial.hold.account.booked


def test_frozen_slice_is_left_alone_by_every_exit_of_the_whole_hold() -> None:
    """The story's third hold: 400 with 50 frozen. Only the undisputed 350 may move around the slice."""
    principal, frozen_amount, limit = 400_000_000, 50_000_000, 168
    for default in ("release", "settle"):
        opened = open_hold(principal, 0, limit, default=default)
        frozen = freeze_slice(opened.hold, frozen_amount)
        for whole_hold_exit in (release, refund_on_breach, settle):
            with pytest.raises(ValueError, match="frozen slice"):
                whole_hold_exit(frozen, 72)
        with pytest.raises(ValueError, match="only at the pinned time limit"):
            release_around_slice(frozen, 72)

        result = time_limit_default(frozen, limit)
        # The carry is exactly used up at the limit, so the undisputed 350 moves whole and the slice keeps 50.
        assert result.hold_decay == opened.hold.carry == 313_278
        assert (result.payer_amount, result.payee_amount) == ((350_000_000, 0) if default == "release" else (0, 350_000_000))
        assert result.hold.account == Account(frozen_amount, limit)
        assert (result.hold.status, result.hold.frozen_slice, result.hold.principal) == ("open", frozen_amount, frozen_amount)
        assert result.hold.lien == opened.hold.lien
        assert legs_sum(result.postings) == 0
    _assert_default_runs_around_slice(principal, frozen_amount, limit, 200_000)


def test_breach_refund_restores_the_loss_from_before_an_early_disposition() -> None:
    """400 with 50 disposed at +72 h. The lien pays seven eighths of the first loss, then all later loss."""
    opened = open_hold(400_000_000, 0, 168)
    disposed = resolve_slice(freeze_slice(opened.hold, 50_000_000), 72, Disposition(50_000_000, 0))
    first_loss = disposed.hold_decay
    assert first_loss == 134_292
    share = -(-first_loss * 7 // 8)
    assert disposed.hold.reference == disposed.hold.account.booked + share == 350_296_492

    refunded = refund_on_breach(disposed.hold, 120)
    assert refunded.payer_amount == 350_296_492
    # All the payer is left without is the loss on the slice itself, which no breach caused.
    assert opened.payer_lock - disposed.payer_amount - refunded.payer_amount == first_loss - share
    assert value_at(opened.hold.lien, 120) - refunded.bond_release == share + refunded.hold_decay

    # A second slice takes its own share out of what is still to be restored, and no more.
    again = resolve_slice(freeze_slice(disposed.hold, 150_000_000), 96, Disposition(0, 150_000_000)).hold
    loss = disposed.hold.reference - value_at(disposed.hold.account, 96)
    assert again.reference == again.account.booked - (-loss * 200 // 350)
    assert refund_on_breach(again, 96).payer_amount == again.reference


@settings(max_examples=100)
@given(
    data=st.data(),
    principal=st.integers(min_value=2, max_value=10**12),
    time_limit=st.integers(min_value=2, max_value=300),
)
def test_decay_taken_as_a_fee_credit_is_not_restored_a_second_time(
    data: st.DataObject, principal: int, time_limit: int
) -> None:
    frozen_amount = data.draw(st.integers(min_value=1, max_value=principal - 1))
    commons = data.draw(st.integers(min_value=0, max_value=principal - frozen_amount))
    epoch = data.draw(st.integers(min_value=0, max_value=time_limit))
    opened = open_hold(principal, 0, time_limit)
    try:
        around = settle_around_slice(freeze_slice(opened.hold, frozen_amount), epoch, commons_share=commons)
    except ValueError as short:
        assert "short when its carry ends" in str(short)
        return
    credited = commons - around.commons_fee
    assert 0 <= around.hold.reference - around.hold.account.booked <= around.hold_decay - credited


def test_fee_credit_cap_in_figures() -> None:
    """400 with 350 frozen, settled one hour before the limit. The fee credit took up all decay."""
    frozen = freeze_slice(open_hold(400_000_000, 0, 168).hold, 350_000_000)
    around = settle_around_slice(frozen, 167, commons_share=1_000_000)
    assert around.commons_fee == 1_000_000 - around.hold_decay
    assert around.hold.reference == around.hold.account.booked == 350_313_278
    # Without a fee, seven eighths of the decay so far are still to be restored.
    plain = settle_around_slice(frozen, 167)
    assert plain.hold.reference == plain.hold.account.booked - (-plain.hold_decay * 7 // 8)


def test_slice_disposed_before_settlement_leaves_the_remainder_open() -> None:
    """Dispose of the 50 at +48 h, split 20/30, then settle the open 350 at +72 h."""
    opened = open_hold(400_000_000, 0, 168)
    frozen = freeze_slice(opened.hold, 50_000_000)
    disposed = resolve_slice(frozen, 48, Disposition(20_000_000, 30_000_000))
    assert (disposed.payer_amount, disposed.payee_amount) == (20_000_000, 30_000_000)
    assert disposed.hold_decay == 400_313_278 - 400_223_745
    assert disposed.hold.account == Account(350_223_745, 48)
    assert (disposed.hold.status, disposed.hold.principal, disposed.hold.frozen_slice) == ("open", 350_000_000, 0)
    assert disposed.hold.lien == opened.hold.lien
    assert legs_sum(disposed.postings) == 0

    settled = settle(disposed.hold, 72)
    assert settled.payee_amount == 350_000_000
    assert settled.payer_rebate == value_at(disposed.hold.account, 72) - 350_000_000
    assert settled.bond_release == value_at(opened.hold.lien, 72)
    assert legs_sum(settled.postings) == 0
    _assert_slice_disposed_first(400_000_000, 50_000_000, 168, 48, 72, 20_000_000)


@settings(max_examples=200)
@given(
    data=st.data(),
    principal=st.integers(min_value=1, max_value=10**12),
    time_limit=st.integers(min_value=1, max_value=200),
    late=st.integers(min_value=0, max_value=400),
)
def test_awards_come_first_and_a_breach_is_shared_in_proportion(
    data: st.DataObject, principal: int, time_limit: int, late: int
) -> None:
    """A slice closed at any epoch, also long after its funded time (IDX-014, HLD-011)."""
    commons = data.draw(st.integers(min_value=0, max_value=principal))
    rest, awards = principal - commons, []
    for _ in range(data.draw(st.integers(min_value=0, max_value=4))):
        awards.append(data.draw(st.integers(min_value=0, max_value=rest)))
        rest -= awards[-1]
    opened = open_hold(principal, 0, time_limit)
    epoch = time_limit + late
    live = value_at(opened.hold.account, epoch)
    lien_live = value_at(opened.hold.lien, epoch)
    close = close_slice(
        freeze_slice(opened.hold, principal),
        epoch,
        payee_awards=tuple(awards),
        payer_award=rest,
        commons_share=commons,
        status="disposed",
    )
    result, owed = close.result, sum(awards) + rest

    # Nothing is made or lost, and nobody is debited beyond the hold and its lien.
    assert legs_sum(result.postings) == 0
    assert result.payee_amount == sum(close.payee_paid)
    assert result.payee_amount + result.payer_amount + result.commons_fee == live
    assert (result.bond_release, result.hold_decay) == (lien_live, opened.payer_lock - live)
    assert close.open_total == max(0, owed - live)
    assert result.hold.status == ("breached" if close.open_total else "disposed")
    if live >= owed:
        assert close.payee_paid == tuple(awards)
        assert result.payer_amount >= rest
        assert result.commons_fee == max(0, commons - result.hold_decay)
        return
    # A breach. No payer refund and no fee stand before an award, and no award before another.
    assert result.commons_fee == 0
    paid = (*close.payee_paid, result.payer_amount)
    unpaid = (*close.payee_open, close.payer_open)
    for award, part, open_part in zip((*awards, rest), paid, unpaid, strict=True):
        assert part + open_part == award
        assert award * live // owed <= part <= -(-award * live // owed)


def test_carry_left_after_the_limit_still_pays_the_award_in_full() -> None:
    """400 with 100 frozen for 24 hours; the 300 are settled at hour 10 and the slice closes at hour 30."""
    opened = open_hold(400_000_000, 0, 24)
    around = settle_around_slice(freeze_slice(opened.hold, 100_000_000), 10)
    live = value_at(around.hold.account, 30)
    assert live > 100_000_000
    close = close_slice(around.hold, 30, payee_awards=(90_000_000, 10_000_000), status="settled")
    assert (close.payee_paid, close.open_total) == ((90_000_000, 10_000_000), 0)
    assert close.result.payer_amount == live - 100_000_000


def _defaults_around(hold: Hold) -> int:
    """Run both defaults at the limit around every possible slice; return how many ran."""
    ran = 0
    for frozen_amount in range(1, hold.principal):
        frozen = freeze_slice(hold, frozen_amount)
        undisputed = hold.principal - frozen_amount
        for around in (settle_around_slice, release_around_slice):
            result = around(frozen, hold.limit_epoch)
            assert result.payer_amount + result.payee_amount >= undisputed
            alone = result.hold
            assert value_at(alone.account, alone.funded_epoch) >= frozen_amount, (hold, frozen_amount, around)
            ran += 1
    return ran


@pytest.mark.parametrize(("time_limit", "window"), [(1, 1), (1, 24), (24, 24), (168, 24), (168, 96), (24, 720), (8000, 760)])
def test_every_small_amount_gets_through_the_claim_window(time_limit: int, window: int) -> None:
    """All principals up to 40 units, all slices, both defaults, also after an earlier disposition.

    Rounding weighs most here: the carry of such a hold is a unit or two. No default at the limit is
    refused, and no slice is short when its window ends.
    """
    ran = 0
    for principal in range(1, 41):
        hold = open_hold(principal, 0, time_limit, claim_window=window).hold
        ran += _defaults_around(hold)
        for first in range(1, principal):
            for epoch in {0, time_limit // 2, time_limit - 1}:
                try:
                    rest = dispose_slice(freeze_slice(hold, first), epoch, payer_principal=0, payee_principal=first).hold
                except ValueError as refused:  # It would have used up what the default at the limit needs.
                    assert "short when its carry ends" in str(refused)
                    continue
                if first in (1, principal // 2, principal - 1):
                    ran += _defaults_around(rest)
    assert ran >= 2 * sum(range(40))


def test_a_hold_is_funded_for_a_year_of_hours_at_most() -> None:
    assert open_hold(100, 0, MAX_FUNDED_EPOCHS - 24, claim_window=24).hold.funded_epoch == MAX_FUNDED_EPOCHS == 8760
    for time_limit, window in ((MAX_FUNDED_EPOCHS, 1), (MAX_FUNDED_EPOCHS + 1, 0), (1, MAX_FUNDED_EPOCHS)):
        with pytest.raises(ValueError, match="exceeds 8760 epochs"):
            open_hold(100, 0, time_limit, claim_window=window)
    with pytest.raises(ValueError, match="invalid carry-buffer terms"):
        open_hold(100, 0, 24, claim_window=-1)


def test_close_slice_refuses_what_is_not_a_slice_on_its_own() -> None:
    hold = open_hold(100, 0, 24).hold
    with pytest.raises(ValueError, match="still open beside"):
        close_slice(hold, 30, payee_awards=(100,), status="settled")
    with pytest.raises(ValueError, match="still open beside"):
        close_slice(freeze_slice(hold, 40), 30, payee_awards=(40,), status="settled")
    frozen = freeze_slice(hold, 100)
    with pytest.raises(ValueError, match="must exhaust"):
        close_slice(frozen, 30, payee_awards=(99,), status="settled")
    with pytest.raises(ValueError, match="non-negative"):
        close_slice(frozen, 30, payee_awards=(101, -1), status="settled")
    # Up to the limit the disposition never meets a breach; the ledger closes a late slice.
    with pytest.raises(ValueError, match="past the pinned time limit"):
        dispose_slice(frozen, 30, payer_principal=0, payee_principal=100)


def _close_both_ways(hold: Hold, epoch: int, to_payer: int) -> None:
    """Close a whole hold twice, without and with the seller's fault, and compare what the lien does."""
    frozen = hold if hold.frozen_slice else freeze_slice(hold, hold.principal)
    awards = {"payee_awards": (frozen.principal - to_payer,), "payer_award": to_payer, "status": "disposed"}
    plain = close_slice(frozen, epoch, **awards)
    fault = close_slice(frozen, epoch, **awards, payee_at_fault=True)
    assert legs_sum(plain.result.postings) == legs_sum(fault.result.postings) == 0
    paid, lien_live = fault.result.restitution, value_at(hold.lien, epoch)
    loss = hold.reference - value_at(hold.account, epoch)
    due = -(-loss * to_payer // hold.principal)
    assert (plain.result.restitution, paid) == (0, min(due, lien_live))
    # The lien pays nobody but the payer, and what it does not pay goes back to the seller.
    assert fault.result.payer_amount == plain.result.payer_amount + paid
    assert (fault.payee_paid, fault.payee_open) == (plain.payee_paid, plain.payee_open)
    assert (plain.result.bond_release, fault.result.bond_release) == (lien_live, lien_live - paid)
    # What the hold could not pay of the payer's award is part of the share, so it is not owed twice.
    assert due >= plain.payer_open and fault.payer_open == due - paid
    assert (fault.result.hold.status == "breached") is (fault.open_total > 0)
    if epoch <= hold.funded_epoch:
        assert fault.open_total == 0
    if to_payer == hold.principal and epoch < hold.limit_epoch and not hold.frozen_slice:
        undisputed = refund_on_breach(hold, epoch)
        assert undisputed.payer_amount == fault.result.payer_amount
        assert undisputed.bond_release == fault.result.bond_release


def _alone_after_the_limit(hold: Hold, amount: int) -> tuple[Hold, Hold]:
    """The slice as the two defaults at the time limit leave it."""
    frozen = freeze_slice(hold, amount)
    return release_around_slice(frozen, hold.limit_epoch).hold, settle_around_slice(frozen, hold.limit_epoch).hold


def _dispose_both_ways(hold: Hold, epoch: int, amount: int, to_payer: int) -> Hold | None:
    """Dispose a part twice while the rest stays open; return the rest after a fault, or None if refused."""
    frozen = freeze_slice(hold, amount)
    awards = {"payer_principal": to_payer, "payee_principal": amount - to_payer}
    try:
        plain = dispose_slice(frozen, epoch, **awards)
    except ValueError:
        return None
    fault = dispose_slice(frozen, epoch, **awards, payee_at_fault=True)
    assert legs_sum(plain.postings) == legs_sum(fault.postings) == 0
    assert (fault.payer_amount, fault.payee_amount) == (plain.payer_amount + fault.restitution, plain.payee_amount)
    loss = hold.reference - value_at(hold.account, epoch)
    due = min(-(-loss * to_payer // hold.principal), loss - (fault.hold.reference - fault.hold.account.booked))
    assert due - 1 <= fault.restitution <= due or fault.restitution == due == 0
    assert 0 <= -(-loss * to_payer // hold.principal) - fault.restitution <= 2
    # The rest is worth the same and its lien still covers all that it can lose.
    assert (fault.hold.account, fault.hold.reference) == (plain.hold.account, plain.hold.reference)
    assert value_at(fault.hold.lien, hold.funded_epoch) >= fault.hold.reference - fault.hold.principal
    if not fault.restitution:
        assert (fault.hold, fault.postings) == (plain.hold, plain.postings)
    if to_payer == amount and epoch < hold.limit_epoch:
        both = fault.payer_amount + refund_on_breach(fault.hold, epoch).payer_amount
        assert 0 <= refund_on_breach(hold, epoch).payer_amount - both <= 1
    return fault.hold


@pytest.mark.parametrize(("time_limit", "window"), [(1, 0), (3, 2), (24, 24), (168, 24), (2000, 0)])
def test_the_lien_restores_the_payers_part_after_a_proven_fault_small(time_limit: int, window: int) -> None:
    """All holds up to 20 units, all slices and all awards, up to and far past the funded epoch."""
    for principal in range(1, 21):
        hold = open_hold(principal, 7, time_limit, claim_window=window).hold
        end = hold.funded_epoch
        for epoch in sorted({7, 8, 7 + time_limit // 2, hold.limit_epoch, end, end + 1, end + 5_000, end + 300_000}):
            for to_payer in range(principal + 1):
                _close_both_ways(hold, epoch, to_payer)
            if epoch >= hold.limit_epoch:
                for amount in range(1, principal):
                    for alone in _alone_after_the_limit(hold, amount):
                        # Its reference is its own backing and its part of the loss up to the limit.
                        lost = hold.reference - value_at(hold.account, hold.limit_epoch)
                        assert alone.reference == alone.account.booked - (-lost * amount // principal)
                        for to_payer in range(amount + 1):
                            _close_both_ways(alone, epoch, to_payer)
            if epoch < hold.limit_epoch:
                for amount in range(1, principal):
                    for to_payer in range(amount + 1):
                        _dispose_both_ways(hold, epoch, amount, to_payer)


@settings(max_examples=150)
@given(
    data=st.data(),
    principal=st.integers(min_value=2, max_value=10**13),
    time_limit=st.integers(min_value=1, max_value=5_000),
    window=WINDOWS,
)
def test_the_lien_restores_the_payers_part_after_a_proven_fault(
    data: st.DataObject, principal: int, time_limit: int, window: int
) -> None:
    """Several faults one after the other on the same hold, then one on what is left of it."""
    hold = open_hold(principal, 0, time_limit, claim_window=window).hold
    epoch = 0
    for _ in range(data.draw(st.integers(min_value=0, max_value=4))):
        if hold.principal < 2:
            break
        epoch = data.draw(st.integers(min_value=epoch, max_value=hold.limit_epoch))
        amount = data.draw(st.integers(min_value=1, max_value=hold.principal - 1))
        to_payer = data.draw(st.one_of(st.just(amount), st.integers(min_value=0, max_value=amount)))
        hold = _dispose_both_ways(hold, epoch, amount, to_payer) or hold
    epoch = data.draw(st.integers(min_value=epoch, max_value=hold.funded_epoch + 60_000))
    _close_both_ways(hold, epoch, data.draw(st.integers(min_value=0, max_value=hold.principal)))


def test_a_lien_that_pays_nothing_is_left_as_it_is() -> None:
    """Booking the lien anew drops a fraction; done for no payment, the rest could lose its cover by a unit."""
    ran = 0
    for principal in range(2, 60):
        hold = open_hold(principal * 1_000, 0, 168).hold
        for epoch in range(0, 168, 7):
            rest = _dispose_both_ways(hold, epoch, 1, 1)
            if rest is not None and rest.lien.ref != epoch:
                assert rest.lien == hold.lien
                ran += 1
    assert ran


def test_a_paid_fault_leaves_the_lien_large_enough_for_the_rest() -> None:
    """Half of the loss of 5 units has left at 88. Paid in full, the rest is a unit short from 131 on."""
    hold = open_hold(10_000, 0, 168).hold
    first = dispose_slice(
        freeze_slice(hold, 5_000), 88, payer_principal=5_000, payee_principal=0, payee_at_fault=True
    )
    whole = refund_on_breach(hold, 88).payer_amount
    assert (whole - value_at(hold.account, 88), first.restitution) == (5, 1)
    for epoch in range(88, 168):
        assert first.payer_amount + refund_on_breach(first.hold, epoch).payer_amount == whole - 1


def test_a_settlement_that_would_leave_the_slice_short_waits_for_the_limit() -> None:
    """The carry of a slice of one unit is lost if the balance is booked anew before the limit."""
    frozen = freeze_slice(open_hold(100, 0, 24).hold, 1)
    for epoch in range(1, 24):
        with pytest.raises(ValueError, match="frozen remainder would be short when its carry ends"):
            settle_around_slice(frozen, epoch)
    alone = settle_around_slice(frozen, 24)
    assert alone.payee_amount == 99
    assert dispose_slice(alone.hold, 24, payer_principal=0, payee_principal=1).payee_amount == 1


def test_the_last_unit_of_a_breach_goes_to_the_payee() -> None:
    """Equal awards and an odd balance: the payees come before the payer."""
    hold = freeze_slice(open_hold(300_000, 0, 24).hold, 300_000)
    odd = next(epoch for epoch in range(25, 200) if value_at(hold.account, epoch) % 2)
    closing = close_slice(hold, odd, payee_awards=(150_000,), payer_award=150_000, status="disposed")
    live = value_at(hold.account, odd)
    assert live < 300_000 and closing.result.hold.status == "breached"
    assert (closing.payee_paid, closing.result.payer_amount) == ((live // 2 + 1,), live // 2)


def test_an_open_hold_cannot_owe_less_than_it_holds() -> None:
    hold = open_hold(300_000, 0, 24).hold
    with pytest.raises(ValueError, match="reference is below"):
        replace(hold, reference=hold.account.booked - 1)


def _missing_after(hold: Hold, parts: list[tuple[int, int]], refund_epoch: int) -> int:
    """What the payer lacks against one refund of the whole hold when each part had a dispute of its own."""
    whole, paid = hold.reference, 0
    for epoch, amount in parts:
        close = dispose_slice(
            freeze_slice(hold, amount), epoch, payer_principal=amount, payee_principal=0, payee_at_fault=True
        )
        hold, paid = close.hold, paid + close.payer_amount
    return whole - paid - refund_on_breach(hold, refund_epoch).payer_amount


@pytest.mark.parametrize(
    ("principal", "parts", "refund_epoch"),
    [
        (216, [(1835, 165)], 1920),
        (435, [(1357, 408), (1598, 14)], 1598),
        (1118, [(456, 810), (1762, 303), (1924, 3)], 1924),
        (2066, [(952, 668), (1900, 279), (1907, 559), (1967, 140)], 1990),
    ],
)
def test_each_fault_on_a_part_can_cost_the_payer_one_unit(
    principal: int, parts: list[tuple[int, int]], refund_epoch: int
) -> None:
    """The bound is reached: n disputes, n units."""
    assert _missing_after(open_hold(principal, 0, 2_000).hold, parts, refund_epoch) == len(parts)


def test_faults_on_several_parts_never_cost_the_payer_more_than_one_unit_each() -> None:
    """Every pair of parts of some small holds over nearly a year, where rounding weighs most."""
    lost = set()
    for principal in (12, 30, 45, 60):
        hold = open_hold(principal, 0, 8_000).hold
        for first in range(1, principal - 1):
            for second in range(1, principal - first):
                for early, late in ((0, 7_999), (3_000, 5_000), (7_000, 7_500), (7_990, 7_999)):
                    try:
                        missing = _missing_after(hold, [(early, first), (late, second)], late)
                    except ValueError as refused:
                        assert "short when its carry ends" in str(refused)
                        continue
                    assert 0 <= missing <= 2
                    lost.add(missing)
    assert {0, 1} <= lost

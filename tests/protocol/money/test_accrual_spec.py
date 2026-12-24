"""Known-answer fixtures for the separate WWAA v5.3 accrual rule.

The fixture rows are on public-spec p. 526 (the rule itself on p. 159), as
research-02 records them. Amounts are in micro-units (exponent 6), so the
spec's "1,000 KNC" is 1,000,000,000 units.
"""

import pytest
from wwaa_core.accrual_spec import accrue_segment

KNC = 1_000_000
DAY = 86_400


@pytest.mark.specfix
def test_sys_t03_excludes_held_funds() -> None:
    """SYS-T03: 1,000 eligible plus 500 held at 0.1% gives fee 1, eligible 999, held 500, collector 1.

    Documented gap: the notes give the rate (0.1%) but neither the period nor
    the elapsed time. The fixture is read as one whole period at 1/1000; the
    answer is the same for any period length, which the loop shows.
    """
    eligible, held = 1_000 * KNC, 500 * KNC
    for period_seconds in (1, 3_600, DAY, 365 * DAY):
        result = accrue_segment(eligible, 1, 1000, period_seconds, period_seconds)
        # The base is the eligible balance alone: the held amount is not an input, so it cannot change.
        closing = (result.balance_units, held, result.fee_units)
        assert closing == (999 * KNC, 500 * KNC, 1 * KNC)
        assert result.carry_out == 0
        assert eligible - result.balance_units == result.fee_units
    # Charging the held funds as well would give a different fee, so the exclusion is observable.
    assert accrue_segment(eligible + held, 1, 1000, DAY, DAY).fee_units == 1_500_000


@pytest.mark.specfix
def test_sys_t04_two_segments_with_intervening_transfer() -> None:
    """SYS-T04: half a day, a transfer of 100, then the second half: fees 0.5 and 0.44975, close 899.05025."""
    first = accrue_segment(1_000 * KNC, 1, 1000, DAY, DAY // 2)
    assert first.fee_units == 500_000
    assert first.balance_units == 999_500_000
    after_transfer = first.balance_units - 100 * KNC
    second = accrue_segment(after_transfer, 1, 1000, DAY, DAY // 2, first.carry_out)
    assert second.fee_units == 449_750
    assert second.balance_units == 899_050_250
    assert second.carry_out == 0
    # Accruing before the transfer matters: one segment over the opening balance charges more.
    assert accrue_segment(1_000 * KNC, 1, 1000, DAY, DAY).fee_units == 1_000_000 > 500_000 + 449_750


def test_accrual_carries_integer_remainder() -> None:
    first = accrue_segment(1, 1, 1000, 1, 1)
    second = accrue_segment(1, 1, 1000, 1, 1, first.carry_out)
    assert (first.fee_units, first.carry_out) == (0, 1)
    assert (second.fee_units, second.carry_out) == (0, 2)
    # The remainder is never dropped: a thousand such segments charge exactly one unit.
    carry, charged = 0, 0
    for _ in range(1000):
        step = accrue_segment(1, 1, 1000, 1, 1, carry)
        carry, charged = step.carry_out, charged + step.fee_units
    assert (charged, carry) == (1, 0)


@pytest.mark.specfix
@pytest.mark.skip(
    reason="documented gap: SYS-T03's 'claims unchanged, no reserve increase' and SYS-T04's 'replay "
    "unchanged; changed-body key conflicts; closure reserve' describe a journal (accrual keys, "
    "idempotent replay, reserves), which a pure function cannot show and the notes do not specify; "
    "SYS-011's rate cap and maximum interval are policy values that the notes do not record"
)
def test_spec_fixture_clauses_outside_a_pure_function() -> None:
    """Placeholder that keeps the uncovered clauses of SYS-T03 and SYS-T04 visible in every run."""

"""Known-answer fixtures for the separate WWAA v5.3 accrual rule."""

import pytest
from wwaa_core.accrual_spec import accrue_segment


@pytest.mark.specfix
def test_sys_t03_excludes_held_funds() -> None:
    result = accrue_segment(1000, 1, 1000, 86400, 86400)
    escrow = 500
    collector = result.fee_units
    assert result.fee_units == 1
    assert result.balance_units == 999
    assert result.carry_out == 0
    assert escrow == 500
    assert collector == 1


@pytest.mark.specfix
def test_sys_t04_two_segments_with_intervening_transfer() -> None:
    first = accrue_segment(1_000_000_000, 1, 1000, 86400, 43200)
    assert first.fee_units == 500000
    assert first.balance_units == 999500000
    after_transfer = first.balance_units - 100000000
    second = accrue_segment(after_transfer, 1, 1000, 86400, 43200, first.carry_out)
    assert second.fee_units == 449750
    assert second.balance_units == 899050250
    assert second.carry_out == 0


def test_accrual_carries_integer_remainder() -> None:
    first = accrue_segment(1, 1, 1000, 1, 1)
    second = accrue_segment(1, 1, 1000, 1, 1, first.carry_out)
    assert (first.fee_units, first.carry_out) == (0, 1)
    assert (second.fee_units, second.carry_out) == (0, 2)

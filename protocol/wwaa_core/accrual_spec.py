"""The WWAA v5.3 SYS-011 simple-accrual function, isolated from the demo.

The formula and fixtures come from public-spec pp. 159 and 526 as recorded in
research-02. This module does not implement the PoC's compounding index and is
not used by its hold or ledger arithmetic.

SYS-011 also has the caller pin a rate cap and a maximum interval. Those are
policy values that this repository does not record, so they are not checked here.
"""

from dataclasses import dataclass


@dataclass(frozen=True)
class Accrual:
    """An accrual result, including the division remainder for the next call."""

    fee_units: int
    balance_units: int
    carry_out: int


def accrue_segment(
    eligible_units: int,
    rate_numerator: int,
    rate_denominator: int,
    period_seconds: int,
    elapsed_seconds: int,
    carry_in: int = 0,
) -> Accrual:
    """Accrue one segment before any balance mutation, using exact divmod."""
    if min(eligible_units, rate_numerator, elapsed_seconds, carry_in) < 0:
        raise ValueError("balance, rate numerator, elapsed time, and carry must be non-negative")
    if rate_denominator <= 0 or period_seconds <= 0:
        raise ValueError("rate denominator and period must be positive")
    if carry_in >= rate_denominator * period_seconds:
        raise ValueError("carry must be smaller than the accrual denominator")
    denominator = rate_denominator * period_seconds
    numerator = eligible_units * rate_numerator * elapsed_seconds + carry_in
    fee, carry_out = divmod(numerator, denominator)
    if fee > eligible_units:
        raise ValueError("accrual exceeds the eligible balance")
    return Accrual(fee, eligible_units - fee, carry_out)

"""Pure arithmetic types for holds, fee policies, dispositions, and bonds."""

from dataclasses import dataclass


@dataclass(frozen=True)
class Leg:
    """One signed posting amount; credits are positive and debits negative."""

    account: str
    amount: int


def legs_sum(legs: tuple[Leg, ...]) -> int:
    """Sum signed legs so callers can assert transaction conservation."""
    return sum(leg.amount for leg in legs)

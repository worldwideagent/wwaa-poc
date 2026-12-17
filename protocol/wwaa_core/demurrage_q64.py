"""Integer demurrage arithmetic for the PoC's hourly Q64.64 index.

The iterated index, anchored balances, and decay of every private account are
PoC design choices, not the accrual rule in WWAA v5.3. The separate SYS-011
rule is implemented in :mod:`wwaa_core.accrual_spec`.
"""

from dataclasses import dataclass
from functools import cache

ALPHA_Q = 18446658111251684873
Q64_ONE = 1 << 64
ASSET_ID = "knc:fixture:wwaa-poc"
EXPONENT = 6
EPOCH_SECONDS = 3600


@dataclass(frozen=True)
class Account:
    """A decaying amount booked at one index epoch."""

    booked: int
    ref: int

    def __post_init__(self) -> None:
        if self.booked < 0:
            raise ValueError("booked amount must be non-negative")
        if self.ref < 0:
            raise ValueError("reference epoch must be non-negative")


@dataclass(frozen=True)
class Sweep:
    """A re-anchored account and the balanced decay amount to collect."""

    account: Account
    decay: int

    @property
    def account_amount(self) -> int:
        """Return the signed debit to the decaying account."""
        return -self.decay

    @property
    def commons_amount(self) -> int:
        """Return the signed credit to the exempt commons account."""
        return self.decay


@cache
def index_at(epoch: int) -> int:
    """Return the iterated Q64.64 index at a non-negative epoch."""
    if epoch < 0:
        raise ValueError("epoch must be non-negative")
    value = Q64_ONE
    for _ in range(epoch):
        value = (value * ALPHA_Q) >> 64
    return value


def value_at(account: Account, epoch: int) -> int:
    """Value an anchored account without changing it or posting a sweep."""
    if epoch < account.ref:
        raise ValueError("cannot value an account before its reference epoch")
    return account.booked * index_at(epoch) // index_at(account.ref)


def decay_at(account: Account, epoch: int) -> int:
    """Return booked minus live value, rounding only the live value down."""
    return account.booked - value_at(account, epoch)


def sweep(account: Account, epoch: int) -> Sweep:
    """Re-anchor at the live value and name the amount credited to commons."""
    live = value_at(account, epoch)
    return Sweep(Account(live, epoch), account.booked - live)


def reanchor(account: Account, epoch: int, booked: int | None = None) -> Sweep:
    """Re-anchor after an external payout, keeping at most the live value.

    The returned decay excludes the payout. The caller supplies the remaining
    booked amount, or retains the full live amount when it is omitted.
    """
    live = value_at(account, epoch)
    remaining = live if booked is None else booked
    if remaining < 0 or remaining > live:
        raise ValueError("remaining amount must be between zero and live value")
    return Sweep(Account(remaining, epoch), account.booked - live)

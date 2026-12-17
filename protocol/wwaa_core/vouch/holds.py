"""Pure hold transitions using the PoC carry-buffer and decaying-lien rules.

These operations are deliberately different from WWAA v5.3 SYS-009, which
excludes several held funds from demurrage. The PoC decays holds and liens and
pre-funds the shortfall; see the design plan and public-spec discussion at
pp. 158-159. No operation performs storage, signature, or authorization work.
"""

from dataclasses import dataclass, replace
from typing import Literal

from wwaa_core.demurrage_q64 import Account, decay_at, index_at, value_at

from . import Leg

Default = Literal["release", "settle"]
Status = Literal["open", "settled", "released", "refunded", "disposed"]


@dataclass(frozen=True)
class Hold:
    """The arithmetic state of one hold and its seller carry lien."""

    principal: int
    account: Account
    carry: int
    lien: Account
    opened_epoch: int
    limit_epoch: int
    default: Default = "release"
    frozen_slice: int = 0
    status: Status = "open"

    def __post_init__(self) -> None:
        if self.principal < 0 or self.carry < 0:
            raise ValueError("principal and carry must be non-negative")
        if self.limit_epoch < self.opened_epoch:
            raise ValueError("limit epoch precedes opening")
        if self.frozen_slice < 0 or self.frozen_slice > self.principal:
            raise ValueError("frozen slice is outside the principal")
        if self.status == "open" and self.account.booked != self.principal + self.carry:
            raise ValueError("an open account must equal principal plus carry")
        if self.status != "open" and (self.account.booked or self.lien.booked or self.carry):
            raise ValueError("a closed hold cannot retain value")


@dataclass(frozen=True)
class OpenHold:
    """A new hold and the two funded source legs needed to open it."""

    hold: Hold
    payer_lock: int
    seller_lien: int
    postings: tuple[Leg, ...]


@dataclass(frozen=True)
class HoldResult:
    """Named destination legs and the next state after a hold operation."""

    hold: Hold
    payer_amount: int
    payee_amount: int
    commons_decay: int
    commons_fee: int
    bond_release: int
    hold_decay: int
    lien_decay: int
    postings: tuple[Leg, ...]

    @property
    def commons_amount(self) -> int:
        """Total commons credit, comprising decay and any net fee."""
        return self.commons_decay + self.commons_fee

    @property
    def payer_rebate(self) -> int:
        """Name the payer leg as a rebate for terminal settlement callers."""
        return self.payer_amount


def _ceil_div(numerator: int, denominator: int) -> int:
    return -(-numerator // denominator)


def _legs(*legs: Leg) -> tuple[Leg, ...]:
    return tuple(leg for leg in legs if leg.amount)


def _check_open(hold: Hold, epoch: int) -> None:
    if hold.status != "open":
        raise ValueError("hold is already closed")
    if epoch < hold.account.ref:
        raise ValueError("epoch precedes the hold reference")
    if epoch > hold.limit_epoch:
        raise ValueError("operation is past the pinned time limit")


def carry_buffer(principal: int, opened_epoch: int, time_limit: int) -> int:
    """Return the minimal integer carry that covers principal through T_max."""
    if principal < 0 or opened_epoch < 0 or time_limit <= 0:
        raise ValueError("invalid carry-buffer terms")
    initial = index_at(opened_epoch)
    final = index_at(opened_epoch + time_limit)
    return _ceil_div(principal * (initial - final), final)


def carry_lien(principal: int, opened_epoch: int, time_limit: int) -> int:
    """Return the decaying lien whose live value covers the carry at T_max."""
    carry = carry_buffer(principal, opened_epoch, time_limit)
    return _ceil_div(carry * index_at(opened_epoch), index_at(opened_epoch + time_limit))


def open_hold(
    principal: int,
    opened_epoch: int,
    time_limit: int,
    *,
    default: Default = "release",
) -> OpenHold:
    """Open a fully funded hold without accessing balances or a clock."""
    if principal <= 0:
        raise ValueError("principal must be positive")
    carry = carry_buffer(principal, opened_epoch, time_limit)
    lien = carry_lien(principal, opened_epoch, time_limit)
    locked = principal + carry
    hold = Hold(
        principal=principal,
        account=Account(locked, opened_epoch),
        carry=carry,
        lien=Account(lien, opened_epoch),
        opened_epoch=opened_epoch,
        limit_epoch=opened_epoch + time_limit,
        default=default,
    )
    postings = _legs(
        Leg("payer", -locked),
        Leg("hold", locked),
        Leg("bond:free", -lien),
        Leg("lien", lien),
    )
    return OpenHold(hold, locked, lien, postings)


def freeze_slice(hold: Hold, amount: int) -> Hold:
    """Flag a frozen principal slice without touching value or posting legs."""
    if hold.status != "open":
        raise ValueError("hold is already closed")
    if hold.frozen_slice:
        raise ValueError("a frozen slice is already present")
    if amount <= 0 or amount > hold.principal:
        raise ValueError("frozen slice must be within the principal")
    return replace(hold, frozen_slice=amount)


def settle(
    hold: Hold,
    epoch: int,
    *,
    payee_amount: int | None = None,
    commons_share: int = 0,
) -> HoldResult:
    """Settle an unfrozen hold and offset its commons fee by hold decay."""
    _check_open(hold, epoch)
    if hold.frozen_slice:
        raise ValueError("settle around a frozen slice instead")
    payees = hold.principal - commons_share if payee_amount is None else payee_amount
    if payees < 0 or commons_share < 0 or payees + commons_share != hold.principal:
        raise ValueError("payee and commons legs must exhaust the principal")
    live = value_at(hold.account, epoch)
    hold_decay = hold.account.booked - live
    offset = min(commons_share, hold_decay)
    net_fee = commons_share - offset
    rebate = hold.carry - hold_decay + offset
    lien_live = value_at(hold.lien, epoch)
    lien_decay = hold.lien.booked - lien_live
    closed = replace(
        hold,
        account=Account(0, epoch),
        lien=Account(0, epoch),
        carry=0,
        frozen_slice=0,
        status="settled",
    )
    postings = _legs(
        Leg("hold", -hold.account.booked),
        Leg("lien", -hold.lien.booked),
        Leg("commons:decay", hold_decay + lien_decay),
        Leg("payee", payees),
        Leg("commons:fee", net_fee),
        Leg("payer", rebate),
        Leg("bond:free", lien_live),
    )
    return HoldResult(
        closed,
        rebate,
        payees,
        hold_decay + lien_decay,
        net_fee,
        lien_live,
        hold_decay,
        lien_decay,
        postings,
    )


def settle_around_slice(
    hold: Hold,
    epoch: int,
    *,
    payee_amount: int | None = None,
    commons_share: int = 0,
) -> HoldResult:
    """Pay the undisputed principal and re-anchor only the frozen remainder."""
    _check_open(hold, epoch)
    if not hold.frozen_slice:
        raise ValueError("no frozen slice to settle around")
    undisputed = hold.principal - hold.frozen_slice
    payees = undisputed - commons_share if payee_amount is None else payee_amount
    if payees < 0 or commons_share < 0 or payees + commons_share != undisputed:
        raise ValueError("payee and commons legs must exhaust the undisputed principal")
    live = value_at(hold.account, epoch)
    hold_decay = hold.account.booked - live
    offset = min(commons_share, hold_decay)
    net_fee = commons_share - offset
    remaining = live - payees - net_fee
    if remaining < hold.frozen_slice:
        raise ValueError("frozen remainder is below its principal")
    at_limit = remaining * index_at(hold.limit_epoch) // index_at(epoch)
    if at_limit < hold.frozen_slice:
        raise ValueError("frozen remainder would be short at the time limit")
    updated = replace(
        hold,
        principal=hold.frozen_slice,
        account=Account(remaining, epoch),
        carry=remaining - hold.frozen_slice,
    )
    postings = _legs(
        Leg("hold", -(hold.account.booked - remaining)),
        Leg("commons:decay", hold_decay),
        Leg("payee", payees),
        Leg("commons:fee", net_fee),
    )
    return HoldResult(
        updated,
        0,
        payees,
        hold_decay,
        net_fee,
        0,
        hold_decay,
        0,
        postings,
    )


def release(hold: Hold, epoch: int) -> HoldResult:
    """Return the full live hold and free the live lien."""
    _check_open(hold, epoch)
    live = value_at(hold.account, epoch)
    hold_decay = hold.account.booked - live
    lien_live = value_at(hold.lien, epoch)
    lien_decay = hold.lien.booked - lien_live
    closed = replace(
        hold,
        account=Account(0, epoch),
        lien=Account(0, epoch),
        carry=0,
        frozen_slice=0,
        status="released",
    )
    postings = _legs(
        Leg("hold", -hold.account.booked),
        Leg("lien", -hold.lien.booked),
        Leg("commons:decay", hold_decay + lien_decay),
        Leg("payer", live),
        Leg("bond:free", lien_live),
    )
    return HoldResult(
        closed,
        live,
        0,
        hold_decay + lien_decay,
        0,
        lien_live,
        hold_decay,
        lien_decay,
        postings,
    )


def refund_on_breach(hold: Hold, epoch: int) -> HoldResult:
    """Restore the payer's original lock and return only unused lien value."""
    _check_open(hold, epoch)
    live = value_at(hold.account, epoch)
    hold_decay = hold.account.booked - live
    lien_live = value_at(hold.lien, epoch)
    lien_decay = hold.lien.booked - lien_live
    if lien_live < hold_decay:
        raise ArithmeticError("carry lien is below the breach compensation")
    payer = live + hold_decay
    bond_release = lien_live - hold_decay
    closed = replace(
        hold,
        account=Account(0, epoch),
        lien=Account(0, epoch),
        carry=0,
        frozen_slice=0,
        status="refunded",
    )
    postings = _legs(
        Leg("hold", -hold.account.booked),
        Leg("lien", -hold.lien.booked),
        Leg("commons:decay", hold_decay + lien_decay),
        Leg("payer", payer),
        Leg("bond:free", bond_release),
    )
    return HoldResult(
        closed,
        payer,
        0,
        hold_decay + lien_decay,
        0,
        bond_release,
        hold_decay,
        lien_decay,
        postings,
    )


def dispose_slice(
    hold: Hold,
    epoch: int,
    *,
    payer_principal: int,
    payee_principal: int,
) -> HoldResult:
    """Dispose of a frozen slice exactly, returning all residual carry."""
    _check_open(hold, epoch)
    if not hold.frozen_slice:
        raise ValueError("no frozen slice to dispose")
    if payer_principal < 0 or payee_principal < 0:
        raise ValueError("disposition amounts must be non-negative")
    if payer_principal + payee_principal != hold.frozen_slice:
        raise ValueError("disposition must exhaust the frozen principal")
    live = value_at(hold.account, epoch)
    hold_decay = hold.account.booked - live
    lien_live = value_at(hold.lien, epoch)
    lien_decay = hold.lien.booked - lien_live
    if live < payee_principal:
        raise ArithmeticError("frozen remainder is below the payee award")
    payer = live - payee_principal
    closed = replace(
        hold,
        account=Account(0, epoch),
        lien=Account(0, epoch),
        carry=0,
        frozen_slice=0,
        status="disposed",
    )
    postings = _legs(
        Leg("hold", -hold.account.booked),
        Leg("lien", -hold.lien.booked),
        Leg("commons:decay", hold_decay + lien_decay),
        Leg("payee", payee_principal),
        Leg("payer", payer),
        Leg("bond:free", lien_live),
    )
    return HoldResult(
        closed,
        payer,
        payee_principal,
        hold_decay + lien_decay,
        0,
        lien_live,
        hold_decay,
        lien_decay,
        postings,
    )


def time_limit_default(
    hold: Hold,
    epoch: int,
    *,
    payee_amount: int | None = None,
    commons_share: int = 0,
) -> HoldResult:
    """Execute the default pinned in the terms at exactly T_max."""
    if hold.status != "open":
        raise ValueError("hold is already closed")
    if epoch != hold.limit_epoch:
        raise ValueError("time-limit default must execute at the pinned epoch")
    if hold.default == "settle":
        return settle(hold, epoch, payee_amount=payee_amount, commons_share=commons_share)
    return release(hold, epoch)


def outstanding_decay(hold: Hold, epoch: int) -> int:
    """Read pending hold decay without changing the hold or creating legs."""
    return decay_at(hold.account, epoch)

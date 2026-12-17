"""Pure bond, lien, freeze, and scheduled-forfeiture arithmetic.

The quadratic PoC schedule is a design-brief invention. Public-spec SYS-020
and SYS-021 require a finding before forfeiture and finite pledged cover
(p. 163); authorization, evidence, response windows, and signatures remain
ledger responsibilities.
"""

from dataclasses import dataclass

from wwaa_core.demurrage_q64 import Account, value_at

from . import Leg

LOSS_UNIT = 100_000_000


@dataclass(frozen=True)
class BondTerms:
    """The arithmetic part of pinned terms: first upheld finding's loss."""

    loss_unit: int = LOSS_UNIT

    def __post_init__(self) -> None:
        if self.loss_unit < 0:
            raise ValueError("loss unit must be non-negative")


@dataclass(frozen=True)
class Bond:
    """Decaying free and frozen cover, with open liens tracked separately."""

    free: Account
    frozen: Account
    open_liens: tuple[Account, ...] = ()


@dataclass(frozen=True)
class LienResult:
    """A bond state and lien produced or consumed by one balanced operation."""

    bond: Bond
    lien: Account
    commons_decay: int
    postings: tuple[Leg, ...]


@dataclass(frozen=True)
class FreezeResult:
    """A bond state after moving free cover into frozen cover."""

    bond: Bond
    frozen_amount: int
    commons_decay: int
    postings: tuple[Leg, ...]


@dataclass(frozen=True)
class ForfeitResult:
    """Scheduled loss, funded awards, shortfall, and the next bond state."""

    bond: Bond
    scheduled_loss: int
    forfeited: int
    restitution_amount: int
    destination_amount: int
    shortfall: int
    commons_decay: int
    postings: tuple[Leg, ...]


def _legs(*legs: Leg) -> tuple[Leg, ...]:
    return tuple(leg for leg in legs if leg.amount)


def post(amount: int, epoch: int) -> Bond:
    """Create a bond from an already funded amount at one epoch."""
    if amount < 0 or epoch < 0:
        raise ValueError("bond amount and epoch must be non-negative")
    return Bond(Account(amount, epoch), Account(0, epoch))


def free_cover(bond: Bond, epoch: int) -> int:
    """Value slashable free cover; separate open liens are excluded."""
    return value_at(bond.free, epoch)


def scheduled_loss(terms: BondTerms, upheld_findings: int) -> int:
    """Evaluate the pinned quadratic schedule for upheld findings."""
    if upheld_findings < 0:
        raise ValueError("finding count must be non-negative")
    return terms.loss_unit * upheld_findings * upheld_findings


def lien(bond: Bond, amount: int, epoch: int) -> LienResult:
    """Move free cover into a new decaying open lien."""
    if amount < 0:
        raise ValueError("lien amount must be non-negative")
    free_live = value_at(bond.free, epoch)
    if amount > free_live:
        raise ValueError("lien exceeds free cover")
    free_decay = bond.free.booked - free_live
    new_free = Account(free_live - amount, epoch)
    new_lien = Account(amount, epoch)
    updated = Bond(new_free, bond.frozen, (*bond.open_liens, new_lien))
    postings = _legs(
        Leg("bond:free", new_free.booked - bond.free.booked),
        Leg("lien", amount),
        Leg("commons:decay", free_decay),
    )
    return LienResult(updated, new_lien, free_decay, postings)


def release_lien(bond: Bond, released: Account, epoch: int) -> LienResult:
    """Return a live open lien to free cover without touching other liens."""
    if released not in bond.open_liens:
        raise ValueError("lien is not open on this bond")
    free_live = value_at(bond.free, epoch)
    lien_live = value_at(released, epoch)
    decay = bond.free.booked - free_live + released.booked - lien_live
    new_free = Account(free_live + lien_live, epoch)
    remaining = list(bond.open_liens)
    remaining.remove(released)
    updated = Bond(new_free, bond.frozen, tuple(remaining))
    postings = _legs(
        Leg("bond:free", new_free.booked - bond.free.booked),
        Leg("lien", -released.booked),
        Leg("commons:decay", decay),
    )
    return LienResult(updated, Account(0, epoch), decay, postings)


def freeze(bond: Bond, epoch: int, amount: int | None = None) -> FreezeResult:
    """Freeze all or part of live free cover after a separate finding."""
    free_live = value_at(bond.free, epoch)
    frozen_live = value_at(bond.frozen, epoch)
    moved = free_live if amount is None else amount
    if moved < 0 or moved > free_live:
        raise ValueError("freeze amount exceeds free cover")
    decay = bond.free.booked - free_live + bond.frozen.booked - frozen_live
    new_free = Account(free_live - moved, epoch)
    new_frozen = Account(frozen_live + moved, epoch)
    updated = Bond(new_free, new_frozen, bond.open_liens)
    postings = _legs(
        Leg("bond:free", new_free.booked - bond.free.booked),
        Leg("bond:frozen", new_frozen.booked - bond.frozen.booked),
        Leg("commons:decay", decay),
    )
    return FreezeResult(updated, moved, decay, postings)


def forfeit(
    bond: Bond,
    terms: BondTerms,
    epoch: int,
    upheld_findings: int,
    *,
    restitution: int | None = None,
) -> ForfeitResult:
    """Forfeit scheduled loss from frozen cover, paying restitution first."""
    free_live = value_at(bond.free, epoch)
    frozen_live = value_at(bond.frozen, epoch)
    claim = scheduled_loss(terms, upheld_findings)
    paid = min(claim, frozen_live)
    requested_restitution = paid if restitution is None else restitution
    if requested_restitution < 0:
        raise ValueError("restitution must be non-negative")
    restitution_paid = min(requested_restitution, paid)
    destination = paid - restitution_paid
    decay = bond.free.booked - free_live + bond.frozen.booked - frozen_live
    new_free = Account(free_live + frozen_live - paid, epoch)
    updated = Bond(new_free, Account(0, epoch), bond.open_liens)
    postings = _legs(
        Leg("bond:free", new_free.booked - bond.free.booked),
        Leg("bond:frozen", -bond.frozen.booked),
        Leg("commons:decay", decay),
        Leg("claimant", restitution_paid),
        Leg("destination", destination),
    )
    return ForfeitResult(
        updated,
        claim,
        paid,
        restitution_paid,
        destination,
        claim - paid,
        decay,
        postings,
    )

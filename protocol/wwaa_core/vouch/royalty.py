"""Deterministic integer allocation over a caller-supplied fee policy.

Largest-remainder rounding follows the public specification's allocation
example on p. 127. The PoC supplies its own 70/28/2 and 60/40 policy data;
those weights are not constants in this module.
"""

from dataclasses import dataclass

from . import Leg


@dataclass(frozen=True)
class PolicyWeight:
    """One named weight, optionally subdivided by another weighted policy."""

    beneficiary: str
    weight: int
    children: tuple["PolicyWeight", ...] = ()

    def __post_init__(self) -> None:
        if not self.beneficiary:
            raise ValueError("beneficiary name cannot be empty")
        if self.weight < 0:
            raise ValueError("policy weight must be non-negative")


@dataclass(frozen=True)
class RoyaltyPolicy:
    """An ordered policy; input order breaks equal-remainder ties."""

    weights: tuple[PolicyWeight, ...]

    def __post_init__(self) -> None:
        _validate_weights(self.weights)


@dataclass(frozen=True)
class Share:
    """One allocated beneficiary amount after all nested splits."""

    beneficiary: str
    amount: int


@dataclass(frozen=True)
class Allocation:
    """Conserved leaf shares and optional signed posting legs."""

    shares: tuple[Share, ...]

    @property
    def total(self) -> int:
        """Return the sum of all allocated leaf shares."""
        return sum(share.amount for share in self.shares)

    def amount_for(self, beneficiary: str) -> int:
        """Return one beneficiary's share, or zero when it is absent."""
        return sum(share.amount for share in self.shares if share.beneficiary == beneficiary)

    def postings(self, source: str = "hold") -> tuple[Leg, ...]:
        """Turn the allocation into balanced source and beneficiary legs."""
        return tuple([Leg(source, -self.total)] + [Leg(s.beneficiary, s.amount) for s in self.shares if s.amount])


@dataclass(frozen=True)
class CommonsLeg:
    """The net commons fee and the offset returned through the payer leg."""

    commons_amount: int
    payer_offset: int


def _validate_weights(weights: tuple[PolicyWeight, ...]) -> None:
    if not weights or sum(item.weight for item in weights) <= 0:
        raise ValueError("policy weights must have a positive sum")
    names = [item.beneficiary for item in weights]
    if len(names) != len(set(names)):
        raise ValueError("sibling beneficiary names must be unique")
    for item in weights:
        if item.children:
            _validate_weights(item.children)


def largest_remainder(total: int, weights: tuple[PolicyWeight, ...]) -> tuple[int, ...]:
    """Allocate an integer total, breaking ties by fixed policy order."""
    if total < 0:
        raise ValueError("allocation total must be non-negative")
    _validate_weights(weights)
    weight_sum = sum(item.weight for item in weights)
    shares = [total * item.weight // weight_sum for item in weights]
    remainder = total - sum(shares)
    order = sorted(
        range(len(weights)),
        key=lambda position: (-(total * weights[position].weight % weight_sum), position),
    )
    for position in order[:remainder]:
        shares[position] += 1
    return tuple(shares)


def allocate(total: int, policy: RoyaltyPolicy) -> Allocation:
    """Recursively allocate a funded amount through a nested policy."""
    top = largest_remainder(total, policy.weights)
    shares: list[Share] = []

    def append_split(amount: int, weight: PolicyWeight) -> None:
        if not weight.children:
            shares.append(Share(weight.beneficiary, amount))
            return
        children = largest_remainder(amount, weight.children)
        for child, child_amount in zip(weight.children, children, strict=True):
            append_split(child_amount, child)

    for item, amount in zip(policy.weights, top, strict=True):
        append_split(amount, item)
    return Allocation(tuple(shares))


def commons_leg(commons_share: int, demurrage_paid: int) -> CommonsLeg:
    """Reduce a commons fee by decay already collected on the same hold."""
    if commons_share < 0 or demurrage_paid < 0:
        raise ValueError("fee and decay must be non-negative")
    offset = min(commons_share, demurrage_paid)
    return CommonsLeg(commons_share - offset, offset)

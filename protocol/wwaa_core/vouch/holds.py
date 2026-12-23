"""Pure hold transitions using the PoC carry-buffer and decaying-lien rules.

The PoC decays holds and liens and funds the loss in advance. WWAA v5.3 SYS-009
(pp. 158-159) excluded several held funds from decay; v5.6 (p. 173) lets the
backing of a protected amount decay when carry and restitution are funded
separately. No operation performs storage, signature, or authorization work.

A frozen slice is a flag on part of the principal. While it is set, the
undisputed remainder moves only around the slice (settlement, or the pinned
default at the time limit); a release or a breach refund of the whole hold is
refused. The slice closes by its disposition, or by the pinned default at
``Hold.funded_epoch``: the time limit plus the claim window of the terms (zero
when absent). Every other operation here runs at or before the time limit.

Carry and lien are paid in advance up to ``funded_epoch`` (HLD-017, p. 505). A
payout that leaves part of the principal open books the live balance anew and
so drops less than one unit. One such payout can never be refused: the default
at the time limit, which leaves at most the frozen slice open. Afterwards
nothing but the close of that slice is left. So a hold with a claim window is
funded for its principal plus ``LIMIT_ROUNDINGS`` units. An earlier disposition
is refused if it would use up that allowance: the rest is still open, and another
slice of it can be frozen. An earlier settlement around a slice may use it up,
because only the close of that slice is left then. Without a window nothing has
to last beyond the limit, and no allowance is needed.

``Hold.reference`` is what a breach refund restores (WWAA v5.6 IDX-014,
HLD-007, HLD-012). It never follows the decaying balance down. When part of the
principal leaves an open hold, backing and accrued loss are split by principal,
as if the two parts had been separate holds from the start; what remains keeps its
own backing plus its own share of the loss. Unused carry of the part that left
remains in the hold and still belongs to the payer. Its loss is not kept apart:
if another part leaves later, that part takes its share of this loss too.

A breach refund is refused while a slice is frozen. A disposition can name a
proven fault of the seller instead (HLD-010). The lien then restores the payer's
share, by principal, of the loss so far. That share always contains what the
hold itself could not pay of the payer's award. The payer's funds are the only
funding lot of a hold here; there are no sponsors. ``highest_fault_cost`` bounds
in advance what such a fault can cost the seller. It moves nothing.
"""

from dataclasses import dataclass, replace
from typing import Literal

from wwaa_core.demurrage_q64 import ALPHA_Q, Account, decay_at, index_at, value_at

from . import Leg
from .royalty import PolicyWeight, largest_remainder

# Raise this when the amounts or the stored state of a hold change. It stands in genesis, in the
# execution domain and in every journal file, so a history made under other rules is refused
# instead of being read with these. 2: the refund reference is kept; the carry lasts through the claim
# window; a coverage breach is shared and has a state of its own; a disposition may name a fault.
# No release had version 2 before all four were in; a stack from a state in between starts again.
HOLD_RULES_VERSION = 2

# Re-anchorings of an open balance that no party can cause and no check may refuse: the default at
# the time limit, when it leaves a frozen slice behind for the claim window.
LIMIT_ROUNDINGS = 1

# A bound of this demo ledger, not of the protocol: a hold is funded for at most one year of hours.
MAX_FUNDED_EPOCHS = 8760

Default = Literal["release", "settle"]
Status = Literal["open", "settled", "released", "refunded", "disposed", "breached"]


@dataclass(frozen=True)
class Hold:
    """The arithmetic state of one hold and its seller carry lien."""

    principal: int
    account: Account
    carry: int
    reference: int
    lien: Account
    opened_epoch: int
    limit_epoch: int
    funded_epoch: int
    default: Default = "release"
    frozen_slice: int = 0
    status: Status = "open"

    def __post_init__(self) -> None:
        if self.principal < 0 or self.carry < 0:
            raise ValueError("principal and carry must be non-negative")
        if self.limit_epoch < self.opened_epoch:
            raise ValueError("limit epoch precedes opening")
        if self.funded_epoch < self.limit_epoch:
            raise ValueError("funded epoch precedes the time limit")
        if self.frozen_slice < 0 or self.frozen_slice > self.principal:
            raise ValueError("frozen slice is outside the principal")
        if self.status == "open" and self.account.booked != self.principal + self.carry:
            raise ValueError("an open account must equal principal plus carry")
        if self.status == "open" and self.reference < self.account.booked:
            raise ValueError("the refund reference is below the booked amount")
        if self.status != "open" and (self.account.booked or self.lien.booked or self.carry or self.reference):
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
    # The part of ``payer_amount`` that the lien paid for a fault named by a disposition.
    restitution: int = 0

    @property
    def commons_amount(self) -> int:
        """Total commons credit, comprising decay and any net fee."""
        return self.commons_decay + self.commons_fee

    @property
    def payer_rebate(self) -> int:
        """Name the payer leg as a rebate for terminal settlement callers."""
        return self.payer_amount


@dataclass(frozen=True)
class SliceClose:
    """The close of a frozen slice and the claims that a coverage breach left open."""

    result: HoldResult
    payee_paid: tuple[int, ...]
    payee_open: tuple[int, ...]
    payer_open: int

    @property
    def open_total(self) -> int:
        """Return what the hold could not pay; zero unless coverage was breached."""
        return sum(self.payee_open) + self.payer_open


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


def _check_unfrozen(hold: Hold) -> None:
    if hold.frozen_slice:
        raise ValueError("a frozen slice is closed by its disposition")


def _kept_reference(hold: Hold, live: int, kept_principal: int, kept_live: int, credited: int = 0) -> int:
    """Return the reference of the principal left open after a payout at ``live``.

    The part left open keeps its backing and its share, by principal, of the
    loss so far. The share is rounded up, so the payer's floor holds; the lien
    bears at most one unit for each payout. Its opening size covers that: the
    reference above the open principal never exceeds the opening carry. Decay
    already ``credited`` against a fee has come back once and is not restored
    again.
    """
    loss = hold.reference - live
    return kept_live + min(_ceil_div(loss * kept_principal, hold.principal), loss - credited)


def _payer_loss(hold: Hold, live: int, payer_award: int) -> int:
    """Return the payer's share, by principal, of the loss so far, rounded up for the payer."""
    return _ceil_div((hold.reference - live) * payer_award, hold.principal)


def _allowance(claim_window: int) -> int:
    """Return the units a hold is funded for beyond its principal; see the module text."""
    return LIMIT_ROUNDINGS if claim_window else 0


def carry_buffer(principal: int, opened_epoch: int, time_limit: int, claim_window: int = 0) -> int:
    """Return the minimal integer carry that lasts through the time limit and the claim window."""
    if principal < 0 or opened_epoch < 0 or time_limit <= 0 or claim_window < 0:
        raise ValueError("invalid carry-buffer terms")
    initial = index_at(opened_epoch)
    final = index_at(opened_epoch + time_limit + claim_window)
    return _ceil_div((principal + _allowance(claim_window)) * initial, final) - principal


def carry_lien(principal: int, opened_epoch: int, time_limit: int, claim_window: int = 0) -> int:
    """Return the decaying lien whose live value covers the carry for as long as the carry lasts."""
    carry = carry_buffer(principal, opened_epoch, time_limit, claim_window)
    return _ceil_div(carry * index_at(opened_epoch), index_at(opened_epoch + time_limit + claim_window))


def open_hold(
    principal: int,
    opened_epoch: int,
    time_limit: int,
    *,
    claim_window: int = 0,
    default: Default = "release",
) -> OpenHold:
    """Open a fully funded hold without accessing balances or a clock."""
    if principal <= 0:
        raise ValueError("principal must be positive")
    if time_limit + claim_window > MAX_FUNDED_EPOCHS:
        raise ValueError(f"time limit plus claim window exceeds {MAX_FUNDED_EPOCHS} epochs")
    carry = carry_buffer(principal, opened_epoch, time_limit, claim_window)
    lien = carry_lien(principal, opened_epoch, time_limit, claim_window)
    locked = principal + carry
    hold = Hold(
        principal=principal,
        account=Account(locked, opened_epoch),
        carry=carry,
        reference=locked,
        lien=Account(lien, opened_epoch),
        opened_epoch=opened_epoch,
        limit_epoch=opened_epoch + time_limit,
        funded_epoch=opened_epoch + time_limit + claim_window,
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
    if rebate < 0:
        raise ArithmeticError("hold is below the principal it must pay")
    lien_live = value_at(hold.lien, epoch)
    lien_decay = hold.lien.booked - lien_live
    closed = replace(
        hold,
        account=Account(0, epoch),
        lien=Account(0, epoch),
        carry=0,
        reference=0,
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
    if undisputed == 0:
        # Re-anchoring with nothing to pay is a mid-life touch, which can cost the slice a unit.
        raise ValueError("no undisputed principal to settle around the slice")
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
    # At the limit this cannot fail for a hold that the operations here have led there.
    # The allowance may be used up here: nothing books the slice anew before it closes.
    if epoch < hold.limit_epoch and value_at(Account(remaining, epoch), hold.funded_epoch) < hold.frozen_slice:
        raise ValueError("frozen remainder would be short when its carry ends")
    updated = replace(
        hold,
        principal=hold.frozen_slice,
        account=Account(remaining, epoch),
        carry=remaining - hold.frozen_slice,
        reference=_kept_reference(hold, live, hold.frozen_slice, remaining, credited=offset),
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
    _check_unfrozen(hold)
    live = value_at(hold.account, epoch)
    hold_decay = hold.account.booked - live
    lien_live = value_at(hold.lien, epoch)
    lien_decay = hold.lien.booked - lien_live
    closed = replace(
        hold,
        account=Account(0, epoch),
        lien=Account(0, epoch),
        carry=0,
        reference=0,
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
    """Restore the payer's reference from the hold and the lien; free unused lien value.

    The lien pays the whole loss of the principal still open, including what
    decayed before an earlier disposition of a slice. For a hold no payout has
    touched, the reference is the whole original lock.
    """
    _check_open(hold, epoch)
    _check_unfrozen(hold)
    live = value_at(hold.account, epoch)
    hold_decay = hold.account.booked - live
    lien_live = value_at(hold.lien, epoch)
    lien_decay = hold.lien.booked - lien_live
    payer = hold.reference
    bond_release = lien_live - (payer - live)
    if bond_release < 0:
        raise ArithmeticError("carry lien is below the breach compensation")
    closed = replace(
        hold,
        account=Account(0, epoch),
        lien=Account(0, epoch),
        carry=0,
        reference=0,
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


def release_around_slice(hold: Hold, epoch: int) -> HoldResult:
    """At the time limit, return everything the frozen slice does not need to the payer.

    The slice keeps its principal and the least carry that lasts to the end of
    the claim window. The lien is kept until the slice itself closes. If the
    balance could not fund that carry, the slice gets all of it: the default at
    the limit always runs.
    """
    _check_open(hold, epoch)
    if epoch != hold.limit_epoch:
        raise ValueError("release around a slice runs only at the pinned time limit")
    if not hold.frozen_slice:
        raise ValueError("no frozen slice to release around")
    if hold.principal == hold.frozen_slice:
        raise ValueError("no undisputed principal to release around the slice")
    live = value_at(hold.account, epoch)
    hold_decay = hold.account.booked - live
    if live < hold.frozen_slice:
        raise ArithmeticError("hold is below its frozen slice")
    remaining = min(live, _ceil_div(hold.frozen_slice * index_at(epoch), index_at(hold.funded_epoch)))
    payer = live - remaining
    updated = replace(
        hold,
        principal=hold.frozen_slice,
        account=Account(remaining, epoch),
        carry=remaining - hold.frozen_slice,
        reference=_kept_reference(hold, live, hold.frozen_slice, remaining),
    )
    postings = _legs(
        Leg("hold", -(hold.account.booked - remaining)),
        Leg("commons:decay", hold_decay),
        Leg("payer", payer),
    )
    return HoldResult(updated, payer, 0, hold_decay, 0, 0, hold_decay, 0, postings)


def _dispose_before_remainder(
    hold: Hold,
    epoch: int,
    payer_principal: int,
    payee_principal: int,
    payee_at_fault: bool,
) -> HoldResult:
    """Pay the two awards and leave the undisputed remainder open and unfrozen.

    The lien goes on securing the remainder. So it pays for a fault only what
    the remainder can never need. The remainder's part of the loss is rounded
    up, so the part that leaves is rounded down; the lien's live value, rounded
    down too, can take one more unit. With a later refund of the remainder the
    payer gets at most one unit less than from a refund of the whole hold, and
    after n such payments at most n units less. The units do not build on each
    other: each time the lien keeps at least what the remainder needs before
    rounding, so the next payment is again at most one unit short of the part
    of the loss that leaves. A lien that pays nothing is not booked anew, which
    could cost it a unit.
    """
    undisputed = hold.principal - hold.frozen_slice
    live = value_at(hold.account, epoch)
    hold_decay = hold.account.booked - live
    remaining = live - hold.frozen_slice
    if remaining < undisputed:
        raise ArithmeticError("undisputed remainder is below its principal")
    # Paying the awards re-anchors the hold; refuse if that rounding would leave it short later.
    # Another slice can still be frozen, so the rest must last as long as the whole hold had to.
    needed = undisputed + _allowance(hold.funded_epoch - hold.limit_epoch)
    if value_at(Account(remaining, epoch), hold.funded_epoch) < needed:
        raise ValueError("undisputed remainder would be short when its carry ends")
    reference = _kept_reference(hold, live, undisputed, remaining)
    lien, lien_decay, restitution = hold.lien, 0, 0
    if payee_at_fault and payer_principal:
        lien_live = value_at(hold.lien, epoch)
        leaving = hold.reference - live - (reference - remaining)
        secured = _ceil_div((reference - undisputed) * index_at(epoch), index_at(hold.funded_epoch))
        restitution = max(0, min(_payer_loss(hold, live, payer_principal), leaving, lien_live - secured))
        if restitution:
            lien_decay = hold.lien.booked - lien_live
            lien = Account(lien_live - restitution, epoch)
    updated = replace(
        hold,
        principal=undisputed,
        account=Account(remaining, epoch),
        carry=remaining - undisputed,
        reference=reference,
        lien=lien,
        frozen_slice=0,
    )
    payer = payer_principal + restitution
    postings = _legs(
        Leg("hold", -(hold.account.booked - remaining)),
        Leg("lien", lien.booked - hold.lien.booked),
        Leg("commons:decay", hold_decay + lien_decay),
        Leg("payee", payee_principal),
        Leg("payer", payer),
    )
    return HoldResult(
        updated,
        payer,
        payee_principal,
        hold_decay + lien_decay,
        0,
        0,
        hold_decay,
        lien_decay,
        postings,
        restitution,
    )


def dispose_slice(
    hold: Hold,
    epoch: int,
    *,
    payer_principal: int,
    payee_principal: int,
    payee_at_fault: bool = False,
) -> HoldResult:
    """Dispose of a frozen slice; the two awards add up to it and touch nothing else.

    When the slice is all that is left, the hold closes: the payer also gets
    the residual carry and the lien is freed. While undisputed principal is
    still open, the two awards are paid and the remainder is left open with its
    carry and its lien, to move by its own settlement, release or default.
    With ``payee_at_fault`` the lien also restores the payer's share of the loss.
    """
    _check_open(hold, epoch)
    if not hold.frozen_slice:
        raise ValueError("no frozen slice to dispose")
    if payer_principal < 0 or payee_principal < 0:
        raise ValueError("disposition amounts must be non-negative")
    if payer_principal + payee_principal != hold.frozen_slice:
        raise ValueError("disposition must exhaust the frozen principal")
    if hold.principal > hold.frozen_slice:
        return _dispose_before_remainder(hold, epoch, payer_principal, payee_principal, payee_at_fault)
    close = close_slice(
        hold,
        epoch,
        payee_awards=(payee_principal,),
        payer_award=payer_principal,
        status="disposed",
        payee_at_fault=payee_at_fault,
    )
    if close.open_total:
        raise ArithmeticError("frozen slice is below its awards")
    return close.result


def close_slice(
    hold: Hold,
    epoch: int,
    *,
    payee_awards: tuple[int, ...],
    status: Literal["settled", "disposed"],
    payer_award: int = 0,
    commons_share: int = 0,
    payee_at_fault: bool = False,
) -> SliceClose:
    """Close a hold of which only the frozen slice is left, at any later epoch.

    The awards come first and are paid in full as long as the hold can fund
    them; what is then left is the payer's. After the funded time the hold can
    be below the awards. That is a coverage breach (WWAA v5.6 HLD-011): what is
    there is split over all awards in proportion, and the unpaid part of each
    award remains an open claim. The hold then ends as ``breached`` whatever
    ``status`` says, because an unpaid award is no successful settlement
    (Appendix BD). The proportional split is a rule of this PoC;
    the specification fixes no order. The commons fee gets nothing in a breach,
    because the decay already taken exceeds it.

    The lien secures nothing but breach restitution (p.504). Without a proven
    fault it returns to the bond. With ``payee_at_fault`` it first pays what the
    hold could not pay of the payer's award, then the rest of the payer's share
    of the loss, and never more than it holds. What it cannot pay is an open
    claim as well: the cap does not erase the debt (HLD-004).
    """
    if hold.status != "open":
        raise ValueError("hold is already closed")
    if epoch < hold.account.ref:
        raise ValueError("epoch precedes the hold reference")
    if not hold.frozen_slice or hold.principal != hold.frozen_slice:
        raise ValueError("undisputed principal is still open beside the slice")
    awards = (*payee_awards, payer_award)
    if min(*awards, commons_share) < 0:
        raise ValueError("awards and commons share must be non-negative")
    if sum(awards) + commons_share != hold.frozen_slice:
        raise ValueError("awards and commons share must exhaust the frozen slice")
    live = value_at(hold.account, epoch)
    hold_decay = hold.account.booked - live
    lien_live = value_at(hold.lien, epoch)
    lien_decay = hold.lien.booked - lien_live
    owed = sum(awards)
    if live >= owed:
        paid = awards
        net_fee = commons_share - min(commons_share, hold_decay)
    else:
        paid = largest_remainder(live, tuple(PolicyWeight(str(n), award) for n, award in enumerate(awards)))
        net_fee = 0
    surplus = live - sum(paid) - net_fee
    if surplus < 0:
        raise ArithmeticError("hold cannot fund the net commons fee")
    unpaid = [award - part for award, part in zip(awards, paid, strict=True)]
    restitution = 0
    if payee_at_fault:
        # The reference is never below the principal, so this share contains the payer's shortfall.
        due = _payer_loss(hold, live, payer_award)
        restitution = min(due, lien_live)
        unpaid[-1] = due - restitution
    payer = paid[-1] + surplus + restitution
    payees = sum(paid[:-1])
    closed = replace(
        hold,
        account=Account(0, epoch),
        lien=Account(0, epoch),
        carry=0,
        reference=0,
        frozen_slice=0,
        status="breached" if any(unpaid) else status,
    )
    postings = _legs(
        Leg("hold", -hold.account.booked),
        Leg("lien", -hold.lien.booked),
        Leg("commons:decay", hold_decay + lien_decay),
        Leg("payee", payees),
        Leg("commons:fee", net_fee),
        Leg("payer", payer),
        Leg("bond:free", lien_live - restitution),
    )
    result = HoldResult(
        closed,
        payer,
        payees,
        hold_decay + lien_decay,
        net_fee,
        lien_live - restitution,
        hold_decay,
        lien_decay,
        postings,
        restitution,
    )
    return SliceClose(result, paid[:-1], tuple(unpaid[:-1]), unpaid[-1])


def highest_fault_cost(hold: Hold, epoch: int, last_epoch: int, payer_award: int) -> int:
    """Return the most that an admitted fault can cost the seller up to and including ``last_epoch``.

    The cost is what the lien pays plus what the lien cannot pay and the seller
    then owes as an open claim, so the lien is no cap here. A disposition carries
    this amount, and an owner reads it before the disposition is signed.

    The loss grows with time, so without another operation the last epoch is the
    worst. But the undisputed rest can close first. The slice then keeps all the
    carry of the hold, and with a commons share also the decay that was credited
    against that share; both decay further at the payer's cost. So every epoch at
    which the rest can still close is looked at. A rest that a check would refuse
    to settle that early is counted all the same: the result is an upper bound.
    """
    _check_payable(hold, epoch, last_epoch, payer_award)
    final = index_at(last_epoch)
    anchor = index_at(hold.account.ref)

    def cost(reference: int, live: int, principal: int) -> int:
        return _ceil_div((reference - live) * payer_award, principal)

    worst = cost(hold.reference, hold.account.booked * final // anchor, hold.principal)
    rest = hold.principal - hold.frozen_slice
    if not rest:
        return worst
    index = index_at(epoch)
    for _ in range(epoch, min(last_epoch, hold.limit_epoch) + 1):
        live = hold.account.booked * index // anchor
        loss = hold.reference - live
        share = _ceil_div(loss * hold.frozen_slice, hold.principal)
        credited = max(0, min(rest, hold.account.booked - live, loss - share))
        kept = live - rest + credited
        worst = max(worst, cost(kept + min(share, loss - credited), kept * final // index, hold.frozen_slice))
        index = (index * ALPHA_Q) >> 64
    return worst


def _check_payable(hold: Hold, epoch: int, last_epoch: int, payer_award: int) -> None:
    if hold.status != "open":
        raise ValueError("hold is already closed")
    if not hold.frozen_slice:
        raise ValueError("no frozen slice, so no fault to price")
    if not 0 <= payer_award <= hold.frozen_slice:
        raise ValueError("the payer's award must be within the frozen slice")
    if not hold.account.ref <= epoch <= last_epoch:
        raise ValueError("the epochs must follow the hold's reference in order")


def time_limit_default(
    hold: Hold,
    epoch: int,
    *,
    payee_amount: int | None = None,
    commons_share: int = 0,
) -> HoldResult:
    """Execute the default pinned in the terms at exactly T_max.

    With a frozen slice, the default applies to the undisputed remainder only
    and runs around the slice, which remains frozen. A slice left on its own is
    refused here: it closes with ``close_slice``.
    """
    if hold.status != "open":
        raise ValueError("hold is already closed")
    if epoch != hold.limit_epoch:
        raise ValueError("time-limit default must execute at the pinned epoch")
    if hold.frozen_slice:
        if hold.principal == hold.frozen_slice:
            raise ValueError("only the frozen slice is left; it closes on its own")
        if hold.default == "settle":
            return settle_around_slice(hold, epoch, payee_amount=payee_amount, commons_share=commons_share)
        return release_around_slice(hold, epoch)
    if hold.default == "settle":
        return settle(hold, epoch, payee_amount=payee_amount, commons_share=commons_share)
    return release(hold, epoch)


def outstanding_decay(hold: Hold, epoch: int) -> int:
    """Read pending hold decay without changing the hold or creating legs."""
    return decay_at(hold.account, epoch)

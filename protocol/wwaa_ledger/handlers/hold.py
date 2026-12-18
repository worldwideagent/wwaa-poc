"""Hold open, settle, release, refund, freeze-slice, and dispose.

Every amount comes from ``wwaa_core.vouch``. The journal does not recompute
carry, decay, or the fee offset. Holds and liens are re-anchored only inside
a payout or a terminal operation (plan departure from SYS-009, pp. 158-159).

``HOLD_FREEZE_SLICE`` moves no value (appendix V.6). The frozen registry still
requires postings, so the handler emits an equal debit and credit on the hold
account. That pair is a PoC accommodation.

The fee split is part of the settlement transaction. Weights travel in the
supplement because the frozen payload names one payee and one amount.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from wwaa_core.canonical import parse_amount, parse_index
from wwaa_core.demurrage_q64 import Account, index_at, value_at
from wwaa_core.errors import ReasonCode
from wwaa_core.vouch.bond import Bond, lien
from wwaa_core.vouch.dispute import Disposition, resolve_slice
from wwaa_core.vouch.holds import (
    Hold,
    HoldResult,
    freeze_slice,
    open_hold,
    refund_on_breach,
    release,
    settle,
    settle_around_slice,
)
from wwaa_core.vouch.royalty import PolicyWeight, RoyaltyPolicy, allocate, commons_leg

from wwaa_ledger.handlers.bond import project_bond
from wwaa_ledger.handlers.books import Books, kind_of
from wwaa_ledger.handlers.context import frame
from wwaa_ledger.journal import Journal, JournalError, budget_authority_key
from wwaa_ledger.sql.effects import BondDraft, BudgetDraft, Effect, HoldDraft


def _as_hold(row: HoldDraft) -> Hold:
    return Hold(
        principal=row.principal,
        account=Account(row.booked, row.ref_epoch),
        carry=row.carry,
        lien=Account(row.lien_booked, row.lien_ref),
        opened_epoch=row.opened_epoch,
        limit_epoch=row.limit_epoch,
        default=row.default_action,
        frozen_slice=row.frozen_slice,
        status=row.status,
    )


def _load(journal: Journal, hold_id: str) -> HoldDraft:
    row = journal.hold(hold_id)
    if row is None or row.status != "open":
        raise JournalError("hold is not open")
    return row


def _guard(row: HoldDraft, epoch: int, action: str, *, is_ledger_principal: bool = False) -> None:
    """Refuse a terminal op that is not allowed at this epoch.

    Before the limit, the caller chooses. At the limit, with no frozen slice,
    only the default pinned in the terms runs (or ledger-derived release when
    rights fallback applies). With a frozen slice, undisputed remainder closes
    around the slice at the limit, and a frozen-only slice may be disposed (or
    settled by ledger default at its slice limit) past ``limit_epoch`` (R1/R8).
    """
    frozen = row.frozen_slice != 0
    frozen_only = frozen and row.principal == row.frozen_slice
    if epoch > row.limit_epoch:
        if frozen_only and (action == "dispose" or (action == "settle" and is_ledger_principal)):
            return
        raise JournalError("operation is past the pinned time limit")
    if epoch == row.limit_epoch and not frozen and action != row.default_action:
        if not (action == "release" and is_ledger_principal):
            raise JournalError("at the time limit only the pinned default runs")
    if frozen and action == "refund":
        raise JournalError("a frozen slice is closed by settlement or disposal")
    if frozen and action == "release":
        if not (
            row.principal > row.frozen_slice
            and epoch == row.limit_epoch
            and is_ledger_principal
        ):
            raise JournalError("a frozen slice is closed by settlement or disposal")
    if action == "refund" and epoch == row.limit_epoch:
        raise JournalError("a refund is not the pinned default")


def _check_cap(draft: BudgetDraft) -> BudgetDraft:
    if min(draft.held, draft.carry, draft.settled, draft.fees) < 0:
        raise JournalError("budget line went negative")
    if draft.in_flight + draft.spent > draft.cap:
        raise JournalError("budget cap exceeded", reason=ReasonCode.BUDGET_EXCEEDED)
    return draft


def _budget_open(
    journal: Journal,
    payer_account: str,
    asset_id: str,
    supplement: Mapping[str, Any],
    principal: int,
    carry: int,
) -> tuple[BudgetDraft | None, str | None]:
    if "budget_authority_id" not in supplement:
        return None, None
    mandate_digest = str(supplement["budget_authority_id"])
    payer_owner = payer_account.split(":", 1)[1]
    scoped_key = budget_authority_key(payer_owner, mandate_digest)
    existing = journal.budget(scoped_key)
    if existing is None:
        raise JournalError(
            "budget authority is not registered for payer account",
            reason=ReasonCode.ACTION_NOT_IN_MANDATE,
        )
    if existing.asset_id != asset_id:
        raise JournalError("budget asset does not match the stored authority")
    draft = BudgetDraft(
        scoped_key,
        existing.asset_id,
        existing.cap,
        existing.held + principal,
        existing.carry + carry,
        existing.settled,
        existing.fees,
    )
    return _check_cap(draft), scoped_key


def _budget_terminal(journal: Journal, row: HoldDraft, result: HoldResult) -> BudgetDraft | None:
    if row.budget_authority_id is None:
        return None
    existing = journal.budget(row.budget_authority_id)
    if existing is None:
        raise JournalError("budget authority is missing")
    if result.hold.status == "refunded":
        held = existing.held - row.principal
        carry = existing.carry - row.carry
        settled = existing.settled
        fees = existing.fees
    elif result.hold.status == "open":
        held = existing.held - row.principal + result.hold.principal
        carry = existing.carry - row.carry + result.hold.carry
        settled = existing.settled + result.payee_amount
        fees = existing.fees + result.hold_decay + result.commons_fee
    else:
        held = existing.held - row.principal
        carry = existing.carry - row.carry
        settled = existing.settled + result.payee_amount
        fees = existing.fees + result.hold_decay + result.commons_fee
    return _check_cap(BudgetDraft(existing.authority_id, existing.asset_id, existing.cap, held, carry, settled, fees))


def _weights(items: list[dict[str, Any]]) -> tuple[PolicyWeight, ...]:
    built: list[PolicyWeight] = []
    for item in items:
        children = _weights(item["children"]) if "children" in item else ()
        built.append(PolicyWeight(str(item["beneficiary"]), int(item["weight"]), children))
    return tuple(built)


def _fee_split(payee: str, exhausted: int, supplement: Mapping[str, Any]) -> tuple[int, list[tuple[str, int]]]:
    """Return the commons share and the spendable legs of a settlement.

    The primary counterparty receives principal minus the whole fee. The other
    spendable leaves receive their allocation. ``commons:reserve`` is not a
    spendable leg; settlement credits it the net fee.
    """
    fee = int(supplement["fee"])
    if fee == 0:
        return 0, [(payee, exhausted)]
    if fee > exhausted:
        raise JournalError("fee exceeds the principal being settled")
    if kind_of(payee) != "spendable":
        raise JournalError("payee must be a spendable account")
    try:
        allocation = allocate(fee, RoyaltyPolicy(_weights(list(supplement["weights"]))))
    except ValueError as exc:
        raise JournalError(str(exc)) from exc
    commons_share = allocation.amount_for("commons:reserve")
    legs: dict[str, int] = {}
    if exhausted - fee:
        legs[payee] = legs.get(payee, 0) + (exhausted - fee)
    for share in allocation.shares:
        if share.amount == 0:
            continue
        if share.beneficiary == "commons:reserve":
            continue
        if kind_of(share.beneficiary) != "spendable":
            raise JournalError("a fee leaf must be a spendable account")
        legs[share.beneficiary] = legs.get(share.beneficiary, 0) + share.amount
    return commons_share, list(legs.items())


def _move(
    books: Books,
    row: HoldDraft,
    result: HoldResult,
    credits: list[tuple[str, int]],
) -> BondDraft | None:
    """Apply a vouch result. Do not also walk ``result.postings``."""
    if result.commons_decay != result.hold_decay + result.lien_decay:
        raise JournalError("commons decay does not match hold and lien decay")
    paid = sum(amount for _, amount in credits)
    if paid != result.payee_amount:
        raise JournalError("payee legs do not match the settlement")
    books.set_to(row.hold_account, result.hold.account.booked, result.hold.account.ref)
    if result.commons_decay:
        books.add_live("commons:collector", result.commons_decay)
    if result.commons_fee:
        books.add_live("commons:reserve", result.commons_fee)
    if result.payer_amount:
        books.add_live(row.payer_account, result.payer_amount)
    bond: BondDraft | None = None
    if result.hold.status != "open":
        books.set_to(row.lien_account, result.hold.lien.booked, result.hold.lien.ref)
        if result.bond_release:
            books.add_live(row.bond_account, result.bond_release)
            bond = project_bond(books.journal, books, row.bond_account)
    for account, amount in credits:
        if amount:
            books.add_live(account, amount)
    return bond


def _numbers(result: HoldResult) -> dict[str, int]:
    return {
        "payer_amount": result.payer_amount,
        "payee_amount": result.payee_amount,
        "commons_decay": result.commons_decay,
        "commons_fee": result.commons_fee,
        "bond_release": result.bond_release,
        "hold_decay": result.hold_decay,
        "lien_decay": result.lien_decay,
    }


def _next_hold(row: HoldDraft, result: HoldResult, payee: str | None) -> HoldDraft:
    # R8: when a partial-slice disposition closes only the frozen slice and leaves
    # the undisputed remainder open, clear slice_id and frozen_account.
    clear_slice = result.hold.status == "open" and result.hold.frozen_slice == 0
    return HoldDraft(
        hold_id=row.hold_id,
        asset_id=row.asset_id,
        payer_account=row.payer_account,
        payee_account=payee if payee is not None else row.payee_account,
        hold_account=row.hold_account,
        lien_account=row.lien_account,
        bond_account=row.bond_account,
        principal=result.hold.principal,
        carry=result.hold.carry,
        booked=result.hold.account.booked,
        ref_epoch=result.hold.account.ref,
        lien_booked=result.hold.lien.booked,
        lien_ref=result.hold.lien.ref,
        opened_epoch=row.opened_epoch,
        limit_epoch=row.limit_epoch,
        default_action=row.default_action,
        frozen_slice=result.hold.frozen_slice,
        slice_id=None if clear_slice else row.slice_id,
        frozen_account=None if clear_slice else row.frozen_account,
        status=result.hold.status,
        term_cid=row.term_cid,
        dispatch_digest=row.dispatch_digest,
        budget_authority_id=row.budget_authority_id,
        bond_lien_released=(
            result.bond_release if result.hold.status != "open" else row.bond_lien_released
        ),
    )


def _finish(
    books: Books,
    row: HoldDraft,
    result: HoldResult,
    credits: list[tuple[str, int]],
    payee: str | None,
    *,
    extra_effects: Mapping[str, int] | None = None,
) -> Effect:
    journal = books.journal
    bond = _move(books, row, result, credits)
    budget = _budget_terminal(journal, row, result)
    effects = _numbers(result)
    if extra_effects:
        effects.update(extra_effects)
    return Effect(
        books.postings(),
        books.accounts(),
        effects,
        hold=_next_hold(row, result, payee),
        bond=bond,
        budget=budget,
    )


def apply_open(payload: Mapping[str, Any]) -> Effect:
    """Fund a hold from the payer and a lien from free bond cover."""
    current = frame()
    books = current.books
    journal = current.journal
    hold_id = str(payload["hold_id"])
    if journal.hold(hold_id) is not None:
        raise JournalError("hold already exists")
    hold_account = "hold:" + hold_id
    lien_account = "lien:" + hold_id
    if payload["hold_account"] != hold_account:
        raise JournalError("hold account must be hold:<hold id>")
    if journal.account(hold_account) is not None or journal.account(lien_account) is not None:
        raise JournalError("hold accounts already exist")
    payer = str(payload["payer_account"])
    if kind_of(payer) != "spendable":
        raise JournalError("payer must be a spendable account")
    bond_account = str(current.supplement["bond_account"])
    bond_row = journal.bond(bond_account)
    if bond_row is None:
        raise JournalError("bond is not posted")
    principal = parse_amount(payload["amount"])
    time_limit = parse_index(payload["max_hold_epochs"])
    default = str(current.supplement["default_action"])
    try:
        opened = open_hold(principal, books.epoch, time_limit, default=default)
    except ValueError as exc:
        raise JournalError(str(exc)) from exc
    free = books.get(bond_account)
    frozen = books.get(bond_row.frozen_account)
    try:
        lien_result = lien(
            Bond(Account(free.booked, free.ref_epoch), Account(frozen.booked, frozen.ref_epoch)),
            opened.seller_lien,
            books.epoch,
        )
    except ValueError as exc:
        raise JournalError(str(exc)) from exc
    budget, scoped_budget_key = _budget_open(
        journal,
        payer,
        books.asset_id,
        current.supplement,
        opened.hold.principal,
        opened.hold.carry,
    )
    books.add_live(payer, -opened.payer_lock)
    books.set_to(hold_account, opened.hold.account.booked, opened.hold.account.ref)
    books.set_to(bond_account, lien_result.bond.free.booked, lien_result.bond.free.ref)
    books.set_to(lien_account, opened.seller_lien, books.epoch)
    if lien_result.commons_decay:
        books.add_live("commons:collector", lien_result.commons_decay)
    draft = HoldDraft(
        hold_id=hold_id,
        asset_id=books.asset_id,
        payer_account=payer,
        payee_account=None,
        hold_account=hold_account,
        lien_account=lien_account,
        bond_account=bond_account,
        principal=opened.hold.principal,
        carry=opened.hold.carry,
        booked=opened.hold.account.booked,
        ref_epoch=opened.hold.account.ref,
        lien_booked=opened.seller_lien,
        lien_ref=books.epoch,
        opened_epoch=books.epoch,
        limit_epoch=opened.hold.limit_epoch,
        default_action=default,
        frozen_slice=0,
        slice_id=None,
        frozen_account=None,
        status="open",
        term_cid=str(payload["term_cid"]),
        dispatch_digest=str(payload["dispatch_digest"]),
        budget_authority_id=scoped_budget_key,
    )
    effects = {
        "principal": opened.hold.principal,
        "carry": opened.hold.carry,
        "lien": opened.seller_lien,
        "locked": opened.payer_lock,
        "opened_epoch": books.epoch,
        "limit_epoch": opened.hold.limit_epoch,
    }
    return Effect(
        books.postings(),
        books.accounts(),
        effects,
        hold=draft,
        bond=project_bond(journal, books, bond_account),
        budget=budget,
    )


def _is_ledger_principal(current: Any) -> bool:
    lp = current.journal.ledger_principal
    if lp is None:
        return True
    return str(current.principal_id) == lp


def _release_around_slice(hold: Hold, epoch: int) -> HoldResult:
    """Release undisputed remainder around a frozen slice at ``limit_epoch`` (R1)."""
    undisputed = hold.principal - hold.frozen_slice
    if undisputed <= 0:
        raise ValueError("no undisputed principal to release around slice")
    live = value_at(hold.account, epoch)
    hold_decay = hold.account.booked - live
    remaining = hold.frozen_slice
    if live < remaining:
        raise ArithmeticError("hold balance is below the frozen slice")
    payer_return = live - remaining
    updated = Hold(
        principal=hold.frozen_slice,
        account=Account(remaining, epoch),
        carry=0,
        lien=hold.lien,
        opened_epoch=hold.opened_epoch,
        limit_epoch=hold.limit_epoch,
        default=hold.default,
        frozen_slice=hold.frozen_slice,
        status="open",
    )
    return HoldResult(
        hold=updated,
        payer_amount=payer_return,
        payee_amount=0,
        commons_decay=hold_decay,
        commons_fee=0,
        bond_release=0,
        hold_decay=hold_decay,
        lien_decay=0,
        postings=(),
    )


def _settle_frozen_only_slice(
    hold: Hold,
    epoch: int,
    *,
    payee: str,
    supplement: Mapping[str, Any],
) -> tuple[HoldResult, list[tuple[str, int]], int]:
    """Settle a frozen-only slice at its slice limit with optional fee split (R1/S12/S18).

    At or before ``hold.limit_epoch``, behaves identically to standard settlement.
    Past ``hold.limit_epoch``, the payer's rebate is fixed at what it would have
    been at ``hold.limit_epoch`` (carry surplus plus commons offset on decay up
    to the limit); any post-limit decay reduces the slice payout to the payee
    (after any post-limit commons offset) and returns the explicit shortfall
    against ``hold.frozen_slice - commons_share``.
    """
    live = value_at(hold.account, epoch)
    hold_decay = hold.account.booked - live
    lien_live = value_at(hold.lien, epoch)
    lien_decay = hold.lien.booked - lien_live
    settle_basis = min(hold.frozen_slice, live)

    if epoch <= hold.limit_epoch:
        commons_share, credits = _fee_split(payee, settle_basis, supplement)
        offset = min(commons_share, hold_decay)
        net_fee = commons_share - offset
        payee_total = settle_basis - commons_share
        rebate = live - payee_total - net_fee
        shortfall = 0
    else:
        fee = int(supplement["fee"])
        if fee > settle_basis:
            raise JournalError("fee exceeds the principal being settled")
        if kind_of(payee) != "spendable":
            raise JournalError("payee must be a spendable account")
        royalty_legs: list[tuple[str, int]] = []
        commons_share = 0
        if fee > 0:
            try:
                allocation = allocate(fee, RoyaltyPolicy(_weights(list(supplement["weights"]))))
            except ValueError as exc:
                raise JournalError(str(exc)) from exc
            commons_share = allocation.amount_for("commons:reserve")
            for share in allocation.shares:
                if share.amount == 0 or share.beneficiary == "commons:reserve":
                    continue
                if kind_of(share.beneficiary) != "spendable":
                    raise JournalError("a fee leaf must be a spendable account")
                royalty_legs.append((share.beneficiary, share.amount))
        offset = min(commons_share, hold_decay)
        net_fee = commons_share - offset

        # Fix payer rebate at limit_epoch (carry surplus at limit + offset of decay up to limit).
        if hold.account.ref >= hold.limit_epoch:
            live_at_limit = hold.account.booked
            decay_at_limit = 0
        else:
            live_at_limit = value_at(hold.account, hold.limit_epoch)
            decay_at_limit = max(0, hold.account.booked - live_at_limit)
        offset_at_limit = min(commons_share, decay_at_limit)
        carry_surplus_at_limit = max(0, live_at_limit - hold.frozen_slice)
        rebate = min(carry_surplus_at_limit + offset_at_limit, max(0, live - net_fee))

        # Remaining live value pays royalty beneficiaries + primary payee, so any post-limit
        # commons offset returns to the payee who bore the decay.
        payee_total = live - net_fee - rebate
        royalty_spendable = sum(amt for _, amt in royalty_legs)
        if payee_total < royalty_spendable:
            deficit = royalty_spendable - payee_total
            trim = min(deficit, rebate)
            rebate -= trim
            payee_total += trim
        if payee_total < royalty_spendable:
            raise JournalError("live balance cannot fund the fee split")
        payee_net = payee_total - royalty_spendable
        legs: dict[str, int] = {}
        if payee_net:
            legs[payee] = payee_net
        for acct, amt in royalty_legs:
            legs[acct] = legs.get(acct, 0) + amt
        credits = list(legs.items())
        shortfall = max(0, (hold.frozen_slice - commons_share) - payee_total)

    closed = Hold(
        principal=hold.principal,
        account=Account(0, epoch),
        carry=0,
        lien=Account(0, epoch),
        opened_epoch=hold.opened_epoch,
        limit_epoch=hold.limit_epoch,
        default=hold.default,
        frozen_slice=0,
        status="settled",
    )
    result = HoldResult(
        hold=closed,
        payer_amount=rebate,
        payee_amount=payee_total,
        commons_decay=hold_decay + lien_decay,
        commons_fee=net_fee,
        bond_release=lien_live,
        hold_decay=hold_decay,
        lien_decay=lien_decay,
        postings=(),
    )
    return result, credits, shortfall


def _dispose_partial_slice(
    hold: Hold,
    epoch: int,
    *,
    payer_principal: int,
    payee_principal: int,
) -> HoldResult:
    """Dispose ONLY the frozen slice, leaving undisputed principal open (R8)."""
    undisputed = hold.principal - hold.frozen_slice
    if undisputed <= 0:
        raise ValueError("hold has no undisputed principal remaining")
    if payer_principal < 0 or payee_principal < 0:
        raise ValueError("disposition amounts must be non-negative")
    if payer_principal + payee_principal != hold.frozen_slice:
        raise ValueError("disposition does not exhaust the frozen slice")
    live = value_at(hold.account, epoch)
    hold_decay = hold.account.booked - live
    remaining = live - hold.frozen_slice
    if remaining < undisputed:
        raise ArithmeticError("undisputed remainder is below its principal")
    if epoch < hold.limit_epoch:
        at_limit = remaining * index_at(hold.limit_epoch) // index_at(epoch)
        if at_limit < undisputed:
            raise ArithmeticError("undisputed remainder would be short at the time limit")
    updated = Hold(
        principal=undisputed,
        account=Account(remaining, epoch),
        carry=remaining - undisputed,
        lien=hold.lien,
        opened_epoch=hold.opened_epoch,
        limit_epoch=hold.limit_epoch,
        default=hold.default,
        frozen_slice=0,
        status="open",
    )
    return HoldResult(
        hold=updated,
        payer_amount=payer_principal,
        payee_amount=payee_principal,
        commons_decay=hold_decay,
        commons_fee=0,
        bond_release=0,
        hold_decay=hold_decay,
        lien_decay=0,
        postings=(),
    )


def _dispose_past_limit_slice(
    hold: Hold,
    epoch: int,
    *,
    payer_principal: int,
    payee_principal: int,
) -> HoldResult:
    """Dispose a frozen-only slice after ``limit_epoch`` (R1/S18).

    Past the hold's time limit, post-limit decay reduces the live balance of the
    frozen slice below the nominal awards: decay reduces the payer's award first
    and then the payee's, and ``apply_dispose`` records the explicit shortfall
    against the awards in the transaction's effects.
    """
    if payer_principal < 0 or payee_principal < 0:
        raise ValueError("disposition amounts must be non-negative")
    if payer_principal + payee_principal != hold.frozen_slice:
        raise ValueError("disposition does not exhaust the frozen slice")
    live = value_at(hold.account, epoch)
    hold_decay = hold.account.booked - live
    lien_live = value_at(hold.lien, epoch)
    lien_decay = hold.lien.booked - lien_live
    payee_paid = min(payee_principal, live)
    payer_paid = live - payee_paid
    closed = Hold(
        principal=hold.principal,
        account=Account(0, epoch),
        carry=0,
        lien=Account(0, epoch),
        opened_epoch=hold.opened_epoch,
        limit_epoch=hold.limit_epoch,
        default=hold.default,
        frozen_slice=0,
        status="disposed",
    )
    return HoldResult(
        hold=closed,
        payer_amount=payer_paid,
        payee_amount=payee_paid,
        commons_decay=hold_decay + lien_decay,
        commons_fee=0,
        bond_release=lien_live,
        hold_decay=hold_decay,
        lien_decay=lien_decay,
        postings=(),
    )


def apply_settle(payload: Mapping[str, Any]) -> Effect:
    """Pay a hold out. A fee split, when present, is inside this transaction."""
    current = frame()
    books = current.books
    row = _load(current.journal, str(payload["hold_id"]))
    if payload["hold_account"] != row.hold_account:
        raise JournalError("hold account does not match")
    is_ledger = _is_ledger_principal(current)
    _guard(row, books.epoch, "settle", is_ledger_principal=is_ledger)
    payee = str(payload["payee_account"])
    if kind_of(payee) != "spendable":
        raise JournalError("payee must be a spendable account")
    if row.frozen_slice > 0 and row.principal == row.frozen_slice and is_ledger:
        live = value_at(Account(row.booked, row.ref_epoch), books.epoch)
        expected_amt = min(row.frozen_slice, live)
        if parse_amount(payload["amount"]) != expected_amt:
            raise JournalError("settle amount is not the live frozen slice")
        try:
            result, credits, shortfall = _settle_frozen_only_slice(
                _as_hold(row),
                books.epoch,
                payee=payee,
                supplement=current.supplement,
            )
        except (ValueError, ArithmeticError) as exc:
            raise JournalError(str(exc)) from exc
        extra = {"shortfall": shortfall} if books.epoch > row.limit_epoch else None
        return _finish(books, row, result, credits, payee, extra_effects=extra)
    exhausted = row.principal - row.frozen_slice
    if parse_amount(payload["amount"]) != exhausted:
        raise JournalError("settle amount is not the principal being exhausted")
    commons_share, credits = _fee_split(payee, exhausted, current.supplement)
    try:
        if row.frozen_slice:
            result = settle_around_slice(
                _as_hold(row),
                books.epoch,
                payee_amount=exhausted - commons_share,
                commons_share=commons_share,
            )
        else:
            result = settle(
                _as_hold(row),
                books.epoch,
                payee_amount=exhausted - commons_share,
                commons_share=commons_share,
            )
    except (ValueError, ArithmeticError) as exc:
        raise JournalError(str(exc)) from exc
    leg = commons_leg(commons_share, result.hold_decay)
    if leg.commons_amount != result.commons_fee:
        raise JournalError("commons fee does not match the settlement")
    return _finish(books, row, result, credits, payee)


def apply_release(payload: Mapping[str, Any]) -> Effect:
    """Return the live hold to the payer and the live lien to the bond."""
    current = frame()
    books = current.books
    row = _load(current.journal, str(payload["hold_id"]))
    if payload["hold_account"] != row.hold_account or payload["payer_account"] != row.payer_account:
        raise JournalError("hold or payer account does not match")
    is_ledger = _is_ledger_principal(current)
    _guard(row, books.epoch, "release", is_ledger_principal=is_ledger)
    try:
        if row.frozen_slice > 0 and row.principal > row.frozen_slice:
            result = _release_around_slice(_as_hold(row), books.epoch)
        else:
            result = release(_as_hold(row), books.epoch)
    except (ValueError, ArithmeticError) as exc:
        raise JournalError(str(exc)) from exc
    if parse_amount(payload["amount"]) != result.payer_amount:
        raise JournalError("release amount is not the live return")
    return _finish(books, row, result, [], None)


def apply_refund(payload: Mapping[str, Any]) -> Effect:
    """Restore the payer's original lock from the hold and the lien."""
    current = frame()
    books = current.books
    row = _load(current.journal, str(payload["hold_id"]))
    if payload["hold_account"] != row.hold_account or payload["payer_account"] != row.payer_account:
        raise JournalError("hold or payer account does not match")
    _guard(row, books.epoch, "refund", is_ledger_principal=_is_ledger_principal(current))
    try:
        result = refund_on_breach(_as_hold(row), books.epoch)
    except (ValueError, ArithmeticError) as exc:
        raise JournalError(str(exc)) from exc
    if parse_amount(payload["amount"]) != result.payer_amount:
        raise JournalError("refund amount is not the full recovery")
    return _finish(books, row, result, [], None)


def apply_freeze(payload: Mapping[str, Any]) -> Effect:
    """Flag a slice. Booked and ref do not move; the posting pair nets to zero."""
    current = frame()
    books = current.books
    row = _load(current.journal, str(payload["hold_id"]))
    if payload["hold_account"] != row.hold_account:
        raise JournalError("hold account does not match")
    frozen_account = str(payload["frozen_account"])
    if kind_of(frozen_account) != "lien":
        raise JournalError("frozen account must be a lien account")
    amount = parse_amount(payload["amount"])
    try:
        updated = freeze_slice(_as_hold(row), amount)
    except ValueError as exc:
        raise JournalError(str(exc)) from exc
    books.post_pair(row.hold_account, amount)
    draft = HoldDraft(
        hold_id=row.hold_id,
        asset_id=row.asset_id,
        payer_account=row.payer_account,
        payee_account=row.payee_account,
        hold_account=row.hold_account,
        lien_account=row.lien_account,
        bond_account=row.bond_account,
        principal=row.principal,
        carry=row.carry,
        booked=row.booked,
        ref_epoch=row.ref_epoch,
        lien_booked=row.lien_booked,
        lien_ref=row.lien_ref,
        opened_epoch=row.opened_epoch,
        limit_epoch=row.limit_epoch,
        default_action=row.default_action,
        frozen_slice=updated.frozen_slice,
        slice_id=str(payload["slice_id"]),
        frozen_account=frozen_account,
        status=row.status,
        term_cid=row.term_cid,
        dispatch_digest=row.dispatch_digest,
        budget_authority_id=row.budget_authority_id,
        bond_lien_released=row.bond_lien_released,
    )
    return Effect(books.postings(), books.accounts(), {"frozen_slice": amount}, hold=draft)


def apply_dispose(payload: Mapping[str, Any]) -> Effect:
    """Apply the two principal awards in the supplement to a frozen slice.

    At or before ``limit_epoch``, both awards are paid in full. Past ``limit_epoch``
    (Ruling 20 S18), post-limit decay reduces the payer's award first and then the
    payee's, and ``effects`` records ``shortfall``, ``payee_shortfall``, and
    ``payer_shortfall`` explicitly.
    """
    current = frame()
    books = current.books
    row = _load(current.journal, str(payload["hold_id"]))
    _guard(row, books.epoch, "dispose", is_ledger_principal=_is_ledger_principal(current))
    if row.frozen_slice == 0 or row.frozen_account is None:
        raise JournalError("hold has no frozen slice to dispose")
    if payload["frozen_account"] != row.frozen_account:
        raise JournalError("frozen account does not match the slice")
    if parse_amount(payload["amount"]) != row.frozen_slice:
        raise JournalError("dispose amount is not the frozen slice")
    payer_principal = int(current.supplement["payer_principal"])
    payee_principal = int(current.supplement["payee_principal"])
    past_limit = False
    try:
        if row.principal > row.frozen_slice:
            result = _dispose_partial_slice(
                _as_hold(row),
                books.epoch,
                payer_principal=payer_principal,
                payee_principal=payee_principal,
            )
        elif books.epoch > row.limit_epoch:
            past_limit = True
            result = _dispose_past_limit_slice(
                _as_hold(row),
                books.epoch,
                payer_principal=payer_principal,
                payee_principal=payee_principal,
            )
        else:
            result = resolve_slice(_as_hold(row), books.epoch, Disposition(payer_principal, payee_principal))
    except (ValueError, ArithmeticError) as exc:
        raise JournalError(str(exc)) from exc
    if books.epoch <= row.limit_epoch and result.payee_amount != payee_principal:
        raise JournalError("payee award does not match the disposition")
    credits: list[tuple[str, int]] = []
    payee: str | None = None
    if result.payee_amount:
        payee = str(current.supplement["payee_account"])
        if kind_of(payee) != "spendable":
            raise JournalError("payee must be a spendable account")
        credits = [(payee, result.payee_amount)]
    extra_effects: dict[str, int] | None = None
    if past_limit:
        payee_shortfall = max(0, payee_principal - result.payee_amount)
        payer_shortfall = max(0, payer_principal - result.payer_amount)
        shortfall = max(
            0, (payer_principal + payee_principal) - (result.payer_amount + result.payee_amount)
        )
        extra_effects = {
            "shortfall": shortfall,
            "payee_shortfall": payee_shortfall,
            "payer_shortfall": payer_shortfall,
        }
    return _finish(books, row, result, credits, payee, extra_effects=extra_effects)

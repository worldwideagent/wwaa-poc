"""Bond post, release, freeze, slash, and unfreeze.

Arithmetic is ``wwaa_core.vouch.bond`` plus ``demurrage_q64.sweep`` for the
return from frozen cover, which vouch does not model. The quadratic schedule
is the plan's invention (SYS-020/021 on p. 163 require a finding and finite
cover; they do not fix the curve). ``forfeit`` has no cap argument, so the
handler caps the claim and then calls ``forfeit`` with that claim as a
one-step loss unit.

A slash that would pay a destination other than the claimant is refused:
the frozen payload does not name a destination account.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from wwaa_core.canonical import parse_amount
from wwaa_core.demurrage_q64 import Account, decay_at, sweep, value_at
from wwaa_core.errors import ReasonCode
from wwaa_core.vouch.bond import LOSS_UNIT, Bond, BondTerms, forfeit, free_cover, freeze, scheduled_loss

from wwaa_ledger.handlers.books import Books, kind_of
from wwaa_ledger.handlers.context import frame
from wwaa_ledger.journal import Journal, JournalError
from wwaa_ledger.sql.effects import BondDraft, Effect


def frozen_account_for(bond_account: str) -> str:
    """PoC name of the frozen twin: ``bond_frozen:`` plus the free account's ident."""
    if not bond_account.startswith("bond_free:"):
        raise JournalError("bond account must be a free bond account")
    return "bond_frozen:" + bond_account.split(":", 1)[1]


def project_bond(journal: Journal, books: Books, account_ref: str, **overrides: Any) -> BondDraft:
    """Read the bond row and overlay the working free and frozen balances."""
    row = journal.bond(account_ref)
    if row is None:
        row = journal.bond_by_frozen(account_ref)
    if row is None:
        raise JournalError("bond is not posted")
    free = books.get(row.bond_account)
    frozen = books.get(row.frozen_account)
    return BondDraft(
        bond_account=row.bond_account,
        frozen_account=row.frozen_account,
        terms_digest=overrides.get("terms_digest", row.terms_digest),
        loss_unit=overrides.get("loss_unit", row.loss_unit),
        cap_amount=overrides.get("cap_amount", row.cap_amount),
        response_window=overrides.get("response_window", row.response_window),
        claimant_account=overrides.get("claimant_account", row.claimant_account),
        free_booked=free.booked,
        free_ref=free.ref_epoch,
        frozen_booked=frozen.booked,
        frozen_ref=frozen.ref_epoch,
        slashed_findings=overrides.get("slashed_findings", row.slashed_findings),
        freeze_epoch=overrides["freeze_epoch"] if "freeze_epoch" in overrides else row.freeze_epoch,
        freeze_decision=overrides["freeze_decision"] if "freeze_decision" in overrides else row.freeze_decision,
    )


_COMMONS_BENEFICIARIES = frozenset({"commons:collector", "commons:reserve"})


def _require_spendable(account_ref: str, what: str) -> None:
    if kind_of(account_ref) != "spendable":
        raise JournalError(f"{what} must be a spendable account")


def _require_claimant(account_ref: str, what: str) -> None:
    """Amendment 2: a bond beneficiary may be a spendable or commons account."""
    if kind_of(account_ref) != "spendable" and account_ref not in _COMMONS_BENEFICIARIES:
        raise JournalError(f"{what} must be a spendable or commons account")


def _bond_owner(bond_account: str) -> str:
    return bond_account.split(":", 1)[1]


def _require_ledger_authority(journal: Journal, principal_id: str, bond_account: str, op_name: str) -> None:
    """Enforce Ruling 12: bond freeze/unfreeze/slash are ledger-produced, never account-submitted."""
    if journal.ledger_principal is not None:
        if principal_id != journal.ledger_principal:
            raise JournalError(
                f"{op_name} is produced only by the ledger authority",
                reason=ReasonCode.GRANT_RESTRICTED,
            )
        return
    owner = _bond_owner(bond_account)
    if (
        principal_id == owner
        or journal.account(f"spendable:{principal_id}") is not None
        or journal.policy(principal_id) is not None
    ):
        raise JournalError(
            f"{op_name} may not be invoked by an account principal",
            reason=ReasonCode.GRANT_RESTRICTED,
        )


def _as_bond(books: Books, free_ref: str, frozen_ref: str) -> Bond:
    free = books.get(free_ref)
    frozen = books.get(frozen_ref)
    return Bond(Account(free.booked, free.ref_epoch), Account(frozen.booked, frozen.ref_epoch))


def apply_post(payload: Mapping[str, Any]) -> Effect:
    """Move spendable units into free cover and pin the schedule on first post."""
    current = frame()
    books = current.books
    bond_account = str(payload["bond_account"])
    frozen_name = frozen_account_for(bond_account)
    amount = parse_amount(payload["amount"])
    if amount <= 0:
        raise JournalError("bond post amount must be positive")
    _require_spendable(str(payload["payer_account"]), "payer")
    supplement = current.supplement
    claimant = str(supplement["claimant_account"])
    _require_claimant(claimant, "claimant")
    existing = current.journal.bond(bond_account)
    if existing is None:
        loss_unit = int(supplement.get("loss_unit", LOSS_UNIT))
        cap_amount = int(supplement.get("cap_amount", max(amount, loss_unit)))
        window = int(supplement.get("response_window_epochs", 1))
        if cap_amount < loss_unit:
            raise JournalError("bond cap is below the loss unit")
        if window < 1:
            raise JournalError("response window must be at least one epoch")
    else:
        if existing.terms_digest != payload["bond_terms_digest"]:
            raise JournalError("bond terms digest does not match the posted bond")
        if existing.frozen_account != frozen_name:
            raise JournalError("frozen account does not match the posted bond")
        if existing.claimant_account != claimant:
            raise JournalError("claimant does not match the posted bond")
        loss_unit = existing.loss_unit
        cap_amount = existing.cap_amount
        window = existing.response_window
        if "loss_unit" in supplement and int(supplement["loss_unit"]) != loss_unit:
            raise JournalError("loss unit does not match the posted bond")
        if "cap_amount" in supplement and int(supplement["cap_amount"]) != cap_amount:
            raise JournalError("bond cap does not match the posted bond")
        if "response_window_epochs" in supplement and int(supplement["response_window_epochs"]) != window:
            raise JournalError("response window does not match the posted bond")
    books.add_live(str(payload["payer_account"]), -amount)
    books.add_live(bond_account, amount)
    if existing is None:
        books.set_to(frozen_name, 0, books.epoch)
        draft = BondDraft(
            bond_account=bond_account,
            frozen_account=frozen_name,
            terms_digest=str(payload["bond_terms_digest"]),
            loss_unit=loss_unit,
            cap_amount=cap_amount,
            response_window=window,
            claimant_account=claimant,
            free_booked=books.get(bond_account).booked,
            free_ref=books.get(bond_account).ref_epoch,
            frozen_booked=0,
            frozen_ref=books.epoch,
            slashed_findings=0,
            freeze_epoch=None,
            freeze_decision=None,
        )
    else:
        draft = project_bond(current.journal, books, bond_account)
    return Effect(books.postings(), books.accounts(), {"amount": amount}, bond=draft)


def apply_release(payload: Mapping[str, Any]) -> Effect:
    """Return free cover to the bond owner's own spendable account (Ruling 12)."""
    current = frame()
    books = current.books
    row = current.journal.bond(str(payload["bond_account"]))
    if row is None:
        raise JournalError("bond is not posted")
    if row.terms_digest != payload["bond_terms_digest"]:
        raise JournalError("bond terms digest does not match the posted bond")
    owner = _bond_owner(row.bond_account)
    if current.principal_id != owner:
        raise JournalError(
            "only the bond owner may release free bond cover",
            reason=ReasonCode.PRINCIPAL_MISMATCH,
        )
    payee = str(payload["payee_account"])
    _require_spendable(payee, "payee")
    if payee != f"spendable:{owner}":
        raise JournalError(
            "bond release payee must be the bond owner's spendable account",
            reason=ReasonCode.PRINCIPAL_MISMATCH,
        )
    if row.freeze_decision is not None or row.frozen_booked > 0:
        raise JournalError(
            "cannot release bond cover while the bond is frozen",
            reason=ReasonCode.GRANT_RESTRICTED,
        )
    if any(h.status == "open" and h.bond_account == row.bond_account for h in current.journal.holds()):
        raise JournalError(
            "cannot release bond cover while an open hold names it",
            reason=ReasonCode.GRANT_RESTRICTED,
        )
    amount = parse_amount(payload["amount"])
    if amount <= 0:
        raise JournalError("bond release amount must be positive")
    live = free_cover(_as_bond(books, row.bond_account, row.frozen_account), books.epoch)
    if amount > live:
        raise JournalError("release exceeds free cover")
    books.add_live(row.bond_account, -amount)
    books.add_live(payee, amount)
    draft = project_bond(current.journal, books, row.bond_account)
    return Effect(books.postings(), books.accounts(), {"amount": amount}, bond=draft)


def apply_freeze(payload: Mapping[str, Any]) -> Effect:
    """Move live free cover into frozen cover after a recorded decision."""
    current = frame()
    books = current.books
    row = current.journal.bond(str(payload["bond_account"]))
    if row is None:
        raise JournalError("bond is not posted")
    _require_ledger_authority(current.journal, current.principal_id, row.bond_account, "BOND_FREEZE")
    if payload["frozen_account"] != row.frozen_account:
        raise JournalError("frozen account does not match the posted bond")
    decision = str(payload["decision_digest"])
    if current.journal.decision(decision) is None:
        raise JournalError("decision is not recorded")
    if row.freeze_decision is not None and row.frozen_booked > 0:
        raise JournalError("bond cover is already frozen")
    amount = parse_amount(payload["amount"])
    if amount <= 0:
        raise JournalError("freeze amount must be positive")
    try:
        result = freeze(_as_bond(books, row.bond_account, row.frozen_account), books.epoch, amount)
    except ValueError as exc:
        raise JournalError(str(exc)) from exc
    if result.frozen_amount != amount:
        raise JournalError("freeze did not move the requested amount")
    books.set_to(row.bond_account, result.bond.free.booked, result.bond.free.ref)
    books.set_to(row.frozen_account, result.bond.frozen.booked, result.bond.frozen.ref)
    if result.commons_decay:
        books.add_live("commons:collector", result.commons_decay)
    draft = project_bond(
        current.journal,
        books,
        row.bond_account,
        freeze_epoch=books.epoch,
        freeze_decision=decision,
    )
    return Effect(
        books.postings(),
        books.accounts(),
        {"amount": amount, "commons_decay": result.commons_decay},
        bond=draft,
    )


def apply_unfreeze(payload: Mapping[str, Any]) -> Effect:
    """Return frozen units to free cover. Vouch has no unfreeze, so this uses sweep."""
    current = frame()
    books = current.books
    row = current.journal.bond(str(payload["bond_account"]))
    if row is None or row.frozen_account != payload["frozen_account"]:
        raise JournalError("frozen account does not match the posted bond")
    _require_ledger_authority(current.journal, current.principal_id, row.bond_account, "BOND_UNFREEZE")
    decision = str(payload["decision_digest"])
    if row.freeze_decision != decision or current.journal.decision(decision) is None:
        raise JournalError("unfreeze must cite the decision that froze the cover")
    amount = parse_amount(payload["amount"])
    if amount <= 0:
        raise JournalError("unfreeze amount must be positive")
    free = books.get(row.bond_account)
    frozen = books.get(row.frozen_account)
    free_account = Account(free.booked, free.ref_epoch)
    frozen_account = Account(frozen.booked, frozen.ref_epoch)
    try:
        live = value_at(frozen_account, books.epoch)
        swept_free = sweep(free_account, books.epoch)
        swept_frozen = sweep(frozen_account, books.epoch)
    except ValueError as exc:
        raise JournalError(str(exc)) from exc
    if decay_at(free_account, books.epoch) != swept_free.decay:
        raise JournalError("sweep and decay_at disagree")
    if decay_at(frozen_account, books.epoch) != swept_frozen.decay:
        raise JournalError("sweep and decay_at disagree")
    if amount > live or swept_frozen.account.booked != live:
        raise JournalError("unfreeze exceeds frozen cover")
    books.set_to(row.bond_account, swept_free.account.booked + amount, books.epoch)
    books.set_to(row.frozen_account, live - amount, books.epoch)
    decay = swept_free.decay + swept_frozen.decay
    if decay:
        books.add_live("commons:collector", decay)
    overrides: dict[str, Any] = {}
    if live - amount == 0:
        overrides = {"freeze_epoch": None, "freeze_decision": None}
    draft = project_bond(current.journal, books, row.bond_account, **overrides)
    return Effect(books.postings(), books.accounts(), {"amount": amount, "commons_decay": decay}, bond=draft)


def apply_slash(payload: Mapping[str, Any]) -> Effect:
    """Forfeit the next scheduled claim from frozen cover after the response window."""
    current = frame()
    books = current.books
    row = current.journal.bond_by_frozen(str(payload["frozen_account"]))
    if row is None:
        raise JournalError("bond is not posted")
    _require_ledger_authority(current.journal, current.principal_id, row.bond_account, "BOND_SLASH")
    payee = str(payload["payee_account"])
    if payee != row.claimant_account:
        raise JournalError("slash payee must be the bond claimant")
    _require_claimant(payee, "claimant")
    decision = str(payload["decision_digest"])
    if row.freeze_decision != decision or row.freeze_epoch is None:
        raise JournalError("slash must cite the decision that froze the cover")
    if current.journal.decision(decision) is None:
        raise JournalError("decision is not recorded")
    if books.epoch < row.freeze_epoch + row.response_window:
        raise JournalError("response window has not elapsed")
    findings = row.slashed_findings + 1
    raw_claim = scheduled_loss(BondTerms(row.loss_unit), findings)
    claim = min(raw_claim, row.cap_amount)
    if parse_amount(payload["amount"]) != claim:
        raise JournalError("slash amount is not the scheduled loss")
    requested = current.supplement.get("restitution")
    try:
        result = forfeit(
            _as_bond(books, row.bond_account, row.frozen_account),
            BondTerms(loss_unit=claim),
            books.epoch,
            1,
            restitution=None if requested is None else int(requested),
        )
    except ValueError as exc:
        raise JournalError(str(exc)) from exc
    if result.scheduled_loss != claim:
        raise JournalError("scheduled loss did not match the capped claim")
    if requested is not None and result.restitution_amount != int(requested):
        raise JournalError("restitution exceeds forfeited cover")
    if result.destination_amount:
        raise JournalError("the slash payload does not name a destination account")
    books.set_to(row.bond_account, result.bond.free.booked, result.bond.free.ref)
    books.set_to(row.frozen_account, result.bond.frozen.booked, result.bond.frozen.ref)
    if result.commons_decay:
        books.add_live("commons:collector", result.commons_decay)
    if result.restitution_amount:
        books.add_live(payee, result.restitution_amount)
    overrides: dict[str, Any] = {"slashed_findings": findings}
    if result.bond.frozen.booked == 0:
        overrides["freeze_epoch"] = None
        overrides["freeze_decision"] = None
    draft = project_bond(current.journal, books, row.bond_account, **overrides)
    return Effect(
        books.postings(),
        books.accounts(),
        {
            "scheduled": claim,
            "forfeited": result.forfeited,
            "shortfall": result.shortfall,
            "restitution": result.restitution_amount,
        },
        bond=draft,
    )

"""DEMURRAGE_SWEEP: re-anchor one spendable or bond account at the clock.

Spec p. 159 sends decay to the commons. ``vouch`` is not involved; the amount
is ``decay_at`` / ``sweep`` from ``demurrage_q64``, one step from the stored
anchor to the current epoch. ``interval_epochs`` is recorded and does not
change the amount. Holds and liens are refused: sweeping them is what leaves
a hold short (plan departure from SYS-009 of v5.3, p. 158).
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from wwaa_core.canonical import parse_amount, parse_index
from wwaa_core.demurrage_q64 import Account, decay_at, sweep
from wwaa_core.errors import ReasonCode

from wwaa_ledger.handlers.bond import project_bond
from wwaa_ledger.handlers.books import kind_of
from wwaa_ledger.handlers.context import frame
from wwaa_ledger.journal import JournalError
from wwaa_ledger.sql.effects import BondDraft, Effect

_SWEEPABLE = frozenset({"spendable", "bond_free", "bond_frozen"})


def apply_sweep(payload: Mapping[str, Any]) -> Effect:
    """Move the decay due on ``source_account`` to ``commons:collector``."""
    current = frame()
    source = str(payload["source_account"])
    kind = kind_of(source)
    if kind not in _SWEEPABLE:
        raise JournalError("a hold or lien is not swept; only a spendable or bond account is")
    source_owner = source.split(":", 1)[1]
    ledger_principal = current.journal.ledger_principal
    if ledger_principal is not None:
        if kind == "spendable":
            if current.principal_id not in (source_owner, ledger_principal):
                raise JournalError(
                    "an account may sweep only its own spendable balance",
                    reason=ReasonCode.PRINCIPAL_MISMATCH,
                )
        elif current.principal_id != ledger_principal:
            raise JournalError(
                "only the ledger authority may sweep a bond account",
                reason=ReasonCode.GRANT_RESTRICTED,
            )
    elif current.principal_id != source_owner and (
        current.journal.account(f"spendable:{current.principal_id}") is not None
        or current.journal.policy(current.principal_id) is not None
    ):
        raise JournalError(
            "an account may sweep only its own spendable balance",
            reason=ReasonCode.PRINCIPAL_MISMATCH,
        )
    if payload["collector_account"] != "commons:collector":
        raise JournalError("collector must be the commons collector")
    row = current.journal.account(source)
    if row is None:
        raise JournalError("account has no balance to sweep")
    if parse_index(payload["balance_version"]) != row.version:
        raise JournalError("balance version does not match the account")
    accrual_key = str(payload["accrual_key"])
    if current.journal.sweep_known(accrual_key):
        raise JournalError("accrual key was already used")
    interval = parse_index(payload["interval_epochs"])
    anchored = Account(row.booked, row.ref_epoch)
    try:
        swept = sweep(anchored, current.books.epoch)
        decay = decay_at(anchored, current.books.epoch)
    except ValueError as exc:
        raise JournalError(str(exc)) from exc
    if swept.decay != decay:
        raise JournalError("sweep and decay_at disagree")
    if parse_amount(payload["amount"]) != decay:
        raise JournalError("sweep amount is not the decay due")
    if decay <= 0:
        raise JournalError("nothing to sweep")
    current.books.set_to(source, swept.account.booked, swept.account.ref)
    current.books.add_live("commons:collector", decay)
    bond: BondDraft | None = None
    if kind != "spendable":
        bond = project_bond(current.journal, current.books, source)
    return Effect(
        current.books.postings(),
        current.books.accounts(),
        {"amount": decay, "interval_epochs": interval},
        bond=bond,
        sweep_key=accrual_key,
    )

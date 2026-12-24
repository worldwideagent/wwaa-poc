"""Ledger operation names, account refs, and the fail-closed dispatch table.

This module imports only the standard library. It does not post, balance, or
read a database. Payload records live in ``wwaa_core.types`` under the type
ids in ``PAYLOAD_TYPE``; the two sides cannot import each other, and the
contract tests lock the spellings.

Account grammar matches ``wwaa_core.types.refs``. Decaying kinds are
``spendable``, ``hold``, ``lien``, ``bond_free``, ``bond_frozen``. Exempt
names are ``commons:collector``, ``commons:reserve``, ``issuer``, and
``suspense``. Appendix C.2's ``carry_lien`` and ``dispute_reserve`` lost to
the C3 names. ``HOLD_FREEZE_SLICE`` is the plan's spelling; appendix C.3's
``HOLD_FREEZE`` lost.

A missing handler fails closed with ``DispatchClosed``. That is not a gate
reason code: nothing is posted.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Mapping
from enum import Enum
from typing import Any


class LedgerOp(Enum):
    """Closed journal operations. Zero-posting ops carry an empty posting list.

    ``HOLD_FREEZE_SLICE`` is not one of those ops. The form of the transaction
    record allows that op an empty posting list or a balanced pair. This ledger
    writes the empty list and refuses the pair.
    """

    ISSUE_FIXTURE = "ISSUE_FIXTURE"
    BOND_POST = "BOND_POST"
    BOND_RELEASE = "BOND_RELEASE"
    HOLD_OPEN = "HOLD_OPEN"
    HOLD_SETTLE = "HOLD_SETTLE"
    HOLD_RELEASE = "HOLD_RELEASE"
    HOLD_REFUND_BREACH = "HOLD_REFUND_BREACH"
    HOLD_FREEZE_SLICE = "HOLD_FREEZE_SLICE"
    HOLD_DISPOSE = "HOLD_DISPOSE"
    DEMURRAGE_SWEEP = "DEMURRAGE_SWEEP"
    BOND_FREEZE = "BOND_FREEZE"
    BOND_SLASH = "BOND_SLASH"
    BOND_UNFREEZE = "BOND_UNFREEZE"
    CLOCK_ADVANCE = "CLOCK_ADVANCE"
    DECISION_RECORD = "DECISION_RECORD"
    POLICY_UPDATE = "POLICY_UPDATE"


ZERO_POSTING_OPS: frozenset[LedgerOp] = frozenset(
    {
        LedgerOp.CLOCK_ADVANCE,
        LedgerOp.DECISION_RECORD,
        LedgerOp.POLICY_UPDATE,
    }
)

PAYLOAD_TYPE: dict[LedgerOp, str] = {op: "ledger.payload." + op.value.lower() for op in LedgerOp}

DECAYING_KINDS: tuple[str, ...] = ("spendable", "hold", "lien", "bond_free", "bond_frozen")
EXEMPT_ACCOUNTS: tuple[str, ...] = ("commons:collector", "commons:reserve", "issuer", "suspense")

_IDENT = r"[a-z0-9][a-z0-9._:-]{0,127}"
_DECAYING = r"(?:spendable|hold|lien|bond_free|bond_frozen):" + _IDENT
_EXEMPT = r"commons:collector|commons:reserve|issuer|suspense"
ACCOUNT_REF_PATTERN = rf"^(?:{_DECAYING}|{_EXEMPT})$"

_ACCOUNT_RE = re.compile(ACCOUNT_REF_PATTERN)

Handler = Callable[[Mapping[str, Any]], Any]
_HANDLERS: dict[LedgerOp, Handler] = {}


class DispatchClosed(Exception):
    """No handler is registered for this operation. The journal must not post."""

    def __init__(self, op: LedgerOp) -> None:
        self.op = op
        super().__init__(f"no handler for {op.value}")


def account_ref(kind: str, ident: str) -> str:
    """Build a decaying account ref. Exempt names have no kind argument."""
    if kind not in DECAYING_KINDS:
        raise ValueError("unknown decaying account kind")
    ref = kind + ":" + ident
    if not is_account_ref(ref) or not is_decaying(ref):
        raise ValueError("account ref is not a decaying account")
    return ref


def is_account_ref(ref: str) -> bool:
    """True when ``ref`` matches the frozen account grammar."""
    return isinstance(ref, str) and _ACCOUNT_RE.fullmatch(ref) is not None


def is_decaying(ref: str) -> bool:
    """True for ``kind:ident`` accounts. Exempt names return false."""
    if not is_account_ref(ref) or ":" not in ref:
        return False
    kind, _ident = ref.split(":", 1)
    return kind in DECAYING_KINDS


def is_exempt(ref: str) -> bool:
    """True for the four accounts that do not decay."""
    return ref in EXEMPT_ACCOUNTS


def register_handler(op: LedgerOp, handler: Handler) -> None:
    """Register the one handler for ``op``. A second registration is rejected."""
    if not isinstance(op, LedgerOp):
        raise TypeError("op must be a LedgerOp")
    if op in _HANDLERS:
        raise ValueError(f"handler already registered for {op.value}")
    _HANDLERS[op] = handler


def reset_handlers() -> None:
    """Drop every handler. Tests use this; a node process registers once."""
    _HANDLERS.clear()


def dispatch(op: LedgerOp, payload: Mapping[str, Any]) -> Any:
    """Call the handler for ``op`` or fail closed.

    Does not validate ``payload``. The caller validates it against
    ``PAYLOAD_TYPE[op]`` first. A missing handler raises ``DispatchClosed``
    and does not call anything.
    """
    if not isinstance(op, LedgerOp):
        raise TypeError("op must be a LedgerOp")
    handler = _HANDLERS.get(op)
    if handler is None:
        raise DispatchClosed(op)
    return handler(payload)

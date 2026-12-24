"""Operation identity and the explicit stage machine.

Stage names are the plan's frozen list. The arrows are a PoC reading of the
workflow summarised from spec p.431 (research note 05 §9):

    DRAFT → ELIGIBLE → RESERVED → DISPATCHED → CONFIRMED → SETTLED
                                    ↓            ↓
                                 UNKNOWN    DENIED
                                    ↓
                                 DENIED

SETTLED, DENIED and EXPIRED have no outgoing edge. UNKNOWN has no expire
edge: a lost acknowledgement is not released on a local timeout (spec p.38
CORE-09, p.274). An authenticated final rejection is the DENY edge out of
DISPATCHED and out of UNKNOWN. Anything short of a final effect leaves
UNKNOWN. Nothing is sent again on its own. An owner may ask for one more
delivery of the same stored bytes.

Appendix B.6's order and payment machines are a different vocabulary and are
not this table.

The operation id is the hex of the draft's object digest (64 bytes, 128 hex
characters, which is the longest ident the frozen grammar allows). The
``s512:`` prefix does not fit an ident, so it is omitted. A byte-identical
draft is the same operation; a changed draft is a different one. Retries of a
lost acknowledgement reuse the id and do not allocate another (spec p.458,
fixture note on p.580).
"""

from __future__ import annotations

import copy
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from enum import Enum
from types import MappingProxyType
from typing import Any

from wwaa_core.errors import Stage
from wwaa_core.types import record_digest, validate


class OpEvent(Enum):
    """Events the table names. An event with no edge is not a transition."""

    QUALIFY = "QUALIFY"
    RESERVE = "RESERVE"
    DISPATCH = "DISPATCH"
    LOSE_ACK = "LOSE_ACK"
    CONFIRM = "CONFIRM"
    SETTLE = "SETTLE"
    DENY = "DENY"
    EXPIRE = "EXPIRE"
    REDISPATCH = "REDISPATCH"


class ReconcileOutcome(Enum):
    """What ``reconcile`` found for an operation sitting in UNKNOWN."""

    CONFIRMED = "CONFIRMED"
    DENIED = "DENIED"
    REDISPATCH = "REDISPATCH"


class LookupVerdict(Enum):
    """How the caller classified one lookup answer. A bare value is not a verdict.

    ``FINAL`` is a final ledger effect, or a peer's signed record of one.
    ``REJECTION`` is an authenticated final rejection. ``UNRESOLVED`` is
    everything else: accepted but not final, no answer, or an answer that
    did not verify.
    """

    FINAL = "FINAL"
    REJECTION = "REJECTION"
    UNRESOLVED = "UNRESOLVED"


@dataclass(frozen=True, slots=True)
class LookupAnswer:
    """One tagged lookup result. ``record`` is the authenticated body, or None.

    Authenticated, for a ledger answer, means the caller took it from the
    ledger as that ledger's own final effect or final rejection. A body that
    merely arrived, including an accepted-but-not-final status, is not
    authenticated. Authenticated, for a peer's answer, means the caller
    verified that peer's signature over the record. An answer that does not
    verify is ``UNRESOLVED``.

    ``reconcile`` does not authenticate. It trusts the tag the caller passes
    and treats any other return value as ``UNRESOLVED``.
    """

    verdict: LookupVerdict
    record: Mapping[str, Any] | None = None


# (source, event, destination). One row per legal edge. Destinations are only
# members of Stage; there is no extra state.
_ROWS: tuple[tuple[Stage, OpEvent, Stage], ...] = (
    (Stage.DRAFT, OpEvent.QUALIFY, Stage.ELIGIBLE),
    (Stage.DRAFT, OpEvent.DENY, Stage.DENIED),
    (Stage.DRAFT, OpEvent.EXPIRE, Stage.EXPIRED),
    (Stage.ELIGIBLE, OpEvent.RESERVE, Stage.RESERVED),
    (Stage.ELIGIBLE, OpEvent.DENY, Stage.DENIED),
    (Stage.ELIGIBLE, OpEvent.EXPIRE, Stage.EXPIRED),
    (Stage.RESERVED, OpEvent.DISPATCH, Stage.DISPATCHED),
    (Stage.RESERVED, OpEvent.DENY, Stage.DENIED),
    (Stage.RESERVED, OpEvent.EXPIRE, Stage.EXPIRED),
    (Stage.DISPATCHED, OpEvent.CONFIRM, Stage.CONFIRMED),
    (Stage.DISPATCHED, OpEvent.DENY, Stage.DENIED),
    (Stage.DISPATCHED, OpEvent.LOSE_ACK, Stage.UNKNOWN),
    (Stage.UNKNOWN, OpEvent.CONFIRM, Stage.CONFIRMED),
    (Stage.UNKNOWN, OpEvent.DENY, Stage.DENIED),
    (Stage.UNKNOWN, OpEvent.REDISPATCH, Stage.DISPATCHED),
    (Stage.CONFIRMED, OpEvent.SETTLE, Stage.SETTLED),
)

TERMINAL_STAGES: frozenset[Stage] = frozenset({Stage.SETTLED, Stage.DENIED, Stage.EXPIRED})


def _table() -> Mapping[tuple[Stage, OpEvent], Stage]:
    found: dict[tuple[Stage, OpEvent], Stage] = {}
    for source, event, destination in _ROWS:
        if destination in TERMINAL_STAGES and any(row[0] is destination for row in _ROWS):
            raise RuntimeError(f"{destination.value} is terminal and has an outgoing edge")
        key = (source, event)
        if key in found:
            raise RuntimeError(f"duplicate edge {source.value} on {event.value}")
        found[key] = destination
    return MappingProxyType(found)


TRANSITIONS: Mapping[tuple[Stage, OpEvent], Stage] = _table()


class IllegalTransition(Exception):
    """The event is not an edge out of this stage. The operation is unchanged."""

    def __init__(self, stage: Stage, event: OpEvent) -> None:
        self.stage = stage
        self.event = event
        super().__init__(f"{stage.value} has no transition on {event.value}")


class EffectConflict(Exception):
    """A different effect was offered for an operation id that already has one.

    Identical replay returns the stored effect. A changed body is a conflict
    (spec pp.87, 470) and does not create a second row.
    """

    def __init__(self, operation_id: str) -> None:
        self.operation_id = operation_id
        super().__init__(f"operation {operation_id} already has a different effect")


@dataclass(frozen=True, slots=True)
class Operation:
    """One operation id at one stage. The id does not change when the stage does."""

    operation_id: str
    stage: Stage


@dataclass(frozen=True, slots=True)
class ReconcileResult:
    """The operation after a lost-acknowledgement lookup. The id is unchanged.

    ``effect`` is the authenticated record when the outcome is CONFIRMED or
    DENIED, and None when the lookup had no final answer. On REDISPATCH the
    operation remains UNKNOWN. The name says that a second delivery of the
    stored bytes is possible. It does not ask the caller to send them.
    """

    operation: Operation
    outcome: ReconcileOutcome
    effect: Mapping[str, Any] | None


class EffectTable:
    """At most one admitted effect per operation id.

    ``admit`` is what a ledger reply does. ``reconcile`` only reads. A retry
    that calls ``admit`` again with the same body gets the original effect
    back. A different body raises ``EffectConflict`` and leaves the row.
    """

    def __init__(self) -> None:
        self._rows: dict[str, dict[str, Any]] = {}

    def admit(self, operation_id: str, effect: Mapping[str, Any]) -> dict[str, Any]:
        if not isinstance(effect, Mapping):
            raise TypeError("effect must be a mapping")
        stored = copy.deepcopy(dict(effect))
        existing = self._rows.get(operation_id)
        if existing is None:
            self._rows[operation_id] = stored
            return copy.deepcopy(stored)
        if existing != stored:
            raise EffectConflict(operation_id)
        return copy.deepcopy(existing)

    def lookup(self, operation_id: str) -> dict[str, Any] | None:
        row = self._rows.get(operation_id)
        if row is None:
            return None
        return copy.deepcopy(row)

    def __len__(self) -> int:
        return len(self._rows)


def operation_id_for_draft(draft: Mapping[str, Any]) -> str:
    """Deterministic id of a draft. A retry of the same draft returns the same id."""
    validated = validate("draft_intent", draft)
    return record_digest("draft_intent", validated).hex()


def begin(draft: Mapping[str, Any]) -> Operation:
    """Open an operation at DRAFT. The id is ``operation_id_for_draft``."""
    return Operation(operation_id=operation_id_for_draft(draft), stage=Stage.DRAFT)


def apply_event(operation: Operation, event: OpEvent) -> Operation:
    """Follow one table edge. Raise ``IllegalTransition`` when there is none.

    The input operation is not modified. A terminal stage has no edges, so
    every event raises and the caller keeps the terminal stage.
    """
    try:
        destination = TRANSITIONS[(operation.stage, event)]
    except KeyError as exc:
        raise IllegalTransition(operation.stage, event) from exc
    return Operation(operation_id=operation.operation_id, stage=destination)


def reconcile(
    operation: Operation,
    lookup: Callable[[str], LookupAnswer],
) -> ReconcileResult:
    """Resolve UNKNOWN by the original id. Never allocates an id or a signature.

    ``lookup`` returns a :class:`LookupAnswer`. Only ``FINAL`` confirms. Only
    ``REJECTION`` denies; the caller then releases the reservation exactly
    once. ``UNRESOLVED``, and any return value that is not a ``LookupAnswer``,
    leaves the stage UNKNOWN. This function neither sends nor writes. A second
    delivery is a separate, explicit request that uses the same stored bytes
    and no new signature.
    """
    if operation.stage is not Stage.UNKNOWN:
        raise IllegalTransition(operation.stage, OpEvent.CONFIRM)
    found = lookup(operation.operation_id)
    if isinstance(found, LookupAnswer) and found.verdict is LookupVerdict.FINAL and found.record is not None:
        return ReconcileResult(
            operation=apply_event(operation, OpEvent.CONFIRM),
            outcome=ReconcileOutcome.CONFIRMED,
            effect=dict(found.record),
        )
    if isinstance(found, LookupAnswer) and found.verdict is LookupVerdict.REJECTION:
        record = None if found.record is None else dict(found.record)
        return ReconcileResult(
            operation=apply_event(operation, OpEvent.DENY),
            outcome=ReconcileOutcome.DENIED,
            effect=record,
        )
    return ReconcileResult(
        operation=operation,
        outcome=ReconcileOutcome.REDISPATCH,
        effect=None,
    )

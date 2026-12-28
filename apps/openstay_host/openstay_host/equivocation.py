"""The warning that the owner's node signed two different statements about one observation."""

from collections.abc import Iterable
from dataclasses import dataclass, replace

from .models import Event, Operation

EQUIVOCATION = "EQUIVOCATION_PROVEN"


@dataclass(frozen=True, slots=True)
class DoubleStatement:
    """One affected operation. The hold is named only by the node's event."""

    operation_id: str
    hold_id: str | None
    term_cid: str | None


def announces_it(event: Event) -> bool:
    """True for the node's one-time event. It has no stage and is not a step of the stay."""
    return event.kind == "operation.updated" and event.payload.get("reason") == EQUIVOCATION


def double_statements(operations: Iterable[Operation], events: Iterable[Event]) -> tuple[DoubleStatement, ...]:
    """One entry for each operation, whether its reason code, the event or both report it."""
    found = {
        item.operation_id: DoubleStatement(item.operation_id, None, item.term_cid)
        for item in operations
        if EQUIVOCATION in item.reason_codes
    }
    for event in filter(announces_it, events):
        operation_id = event.operation_id or event.payload.get("operation_id")
        if not isinstance(operation_id, str) or not operation_id:
            continue
        entry = found.get(operation_id) or DoubleStatement(operation_id, None, event.term_cid)
        hold_id = event.payload.get("hold_id")
        if isinstance(hold_id, str) and hold_id:
            entry = replace(entry, hold_id=hold_id)
        found[operation_id] = replace(entry, term_cid=entry.term_cid or event.term_cid)
    return tuple(found.values())

"""Read which operations carry two signed statements about one observation."""

from __future__ import annotations

from dataclasses import dataclass

from wwaaa_client.port import EventView, LocalAgentPort
from wwaaa_client.sdk_port import NodeAccessError

SIGNED_TWICE = "EQUIVOCATION_PROVEN"


@dataclass(frozen=True)
class Alarm:
    """One affected operation. ``hold_id`` is empty when only the reason code is known."""

    operation_id: str
    hold_id: str
    term_cid: str


def alarms(port: LocalAgentPort, events: tuple[EventView, ...] | None = None) -> tuple[Alarm, ...]:
    """Every affected operation, once. Either source is enough when the node does not give the other."""
    return read_alarms(port, events)[0]


def read_alarms(
    port: LocalAgentPort, events: tuple[EventView, ...] | None = None
) -> tuple[tuple[Alarm, ...], bool]:
    """Return the warnings and whether the operation list could be read."""
    by_id: dict[str, Alarm] = {}
    try:
        for operation in port.list_operations():
            if SIGNED_TWICE in operation.reason_codes:
                by_id[operation.operation_id] = Alarm(operation.operation_id, "", operation.term_cid or "")
    except NodeAccessError:
        if events is None:
            # A second node request would only delay a page whose first check already failed.
            return (), False
        readable = False
    else:
        readable = True
    if events is None and by_id:
        # The event adds the hold id. Without an affected operation this read is unnecessary.
        try:
            events = port.events(None).events
        except NodeAccessError:
            events = ()
    for event in events or ():
        if event.reason != SIGNED_TWICE or not event.operation_id:
            continue
        known = by_id.get(event.operation_id, Alarm(event.operation_id, "", ""))
        by_id[event.operation_id] = Alarm(
            event.operation_id, event.hold_id or known.hold_id, known.term_cid or event.term_cid or ""
        )
    return tuple(by_id.values()), readable


def for_term(found: tuple[Alarm, ...], term_cid: str | None) -> tuple[Alarm, ...]:
    """Those of one booking."""
    return tuple(item for item in found if term_cid and item.term_cid == term_cid)


def steps_only(events: tuple[EventView, ...], found: tuple[Alarm, ...]) -> tuple[EventView, ...]:
    """The events that may show as stay steps. An affected operation is never a finished one."""
    affected = {item.operation_id for item in found}
    return tuple(
        event
        for event in events
        if event.reason != SIGNED_TWICE
        and not (event.kind == "operation.updated" and event.operation_id in affected and event.stage != "UNKNOWN")
    )

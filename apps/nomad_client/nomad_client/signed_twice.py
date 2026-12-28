"""Find the operations whose observation the owner's node has signed in two different ways."""

from __future__ import annotations

from collections.abc import Sequence
from typing import NamedTuple

from nomad_client.port import EQUIVOCATION_PROVEN, EventItem, NomadNodePort, OperationView
from nomad_client.sdk_port import NodeConnectionError


class SignedTwice(NamedTuple):
    """One affected operation, with the words that name it on a page."""

    operation_id: str
    term_cid: str | None = None
    hold_id: str | None = None


def read_signed_twice(
    port: NomadNodePort,
    operations: Sequence[OperationView] | None = None,
    events: Sequence[EventItem] | None = None,
) -> list[SignedTwice]:
    """Merge the reason codes with the node's event. Lists the page already has are not read again."""
    list_failed = False
    if operations is None:
        try:
            operations = port.list_operations()
        except NodeConnectionError:
            operations = []
            list_failed = True
    rows = {
        op.operation_id: SignedTwice(op.operation_id, op.term_cid)
        for op in operations
        if EQUIVOCATION_PROVEN in op.reason_codes
    }
    if events is None:
        # Read events only when the operation list already flags something, to find its hold.
        if list_failed or not rows:
            events = []
        else:
            try:
                events = port.get_events(cursor=None).events
            except NodeConnectionError:
                events = []
    for item in events:
        if item.reason == EQUIVOCATION_PROVEN and item.operation_id:
            row = rows.get(item.operation_id, SignedTwice(item.operation_id))
            rows[item.operation_id] = row._replace(
                term_cid=row.term_cid or item.term_cid, hold_id=item.hold_id or row.hold_id
            )
    return list(rows.values())

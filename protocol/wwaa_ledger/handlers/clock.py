"""CLOCK_ADVANCE: move the logical clock forward by one epoch.

The public draft treats time as an input to rules rather than a wall clock
the ledger reads (the plan's epoch bullet). This handler posts nothing.
It refuses to pass an open hold whose pinned limit has been reached: the
default named on that hold has to run as its own operation.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from wwaa_core.canonical import parse_index

from wwaa_ledger.handlers.context import frame
from wwaa_ledger.journal import ClockRejected
from wwaa_ledger.sql.effects import Effect


def apply_clock(payload: Mapping[str, Any]) -> Effect:
    """Accept ``from_epoch -> from_epoch + 1`` when it matches the stored clock."""
    current = frame()
    start = parse_index(payload["from_epoch"])
    end = parse_index(payload["to_epoch"])
    if start != current.books.epoch or end != start + 1:
        raise ClockRejected("clock advance must be the next epoch")
    # Ruling 18 (R1): a frozen-only slice (principal == frozen_slice > 0) does not stop
    # the clock at limit_epoch; it waits until bilateral disposition or slice limit
    # (funded_epoch: limit_epoch + claim_window_epochs).
    due = tuple(
        hold
        for hold in current.journal.due_holds()
        if not (hold.frozen_slice > 0 and hold.principal == hold.frozen_slice)
    )
    if due:
        hold = due[0]
        raise ClockRejected(
            f"hold {hold.hold_id} is at its time limit; the pinned default is {hold.default_action}"
        )
    return Effect((), (), {"from_epoch": start, "to_epoch": end}, clock=end)

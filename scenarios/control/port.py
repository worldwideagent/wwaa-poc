"""ControlPort: the narrow boundary between the demo control page and demo hooks.

Because the node-side and sequencer-side demo-control listeners (separate
listener on the harness-only ``hooks`` network, closed list of controls, own
token, forward-only clock, every use recorded in the ledger journal; PLAN.md
Rule 14) are built in later work packages, the demo control page depends only
on this small ``Protocol`` interface.

Implementations:
- ``InMemoryControlPort`` (``scenarios.control.fixture_port``): deterministic
  in-memory fixture for tests and standalone demo mode.
- ``HttpControlPort`` (``scenarios.control.http_port``): HTTP adapter targeting
  the ``hooks`` and ``harness`` endpoints defined in Reference C3 section 8.

There is deliberately NO method on ``ControlPort`` to move the clock backwards
or to call any application endpoint.
"""

from __future__ import annotations

from typing import Protocol, runtime_checkable

from scenarios.control.models import (
    AttackId,
    AttackResult,
    ClockAdvanceResult,
    ControlSnapshot,
    ExitDrillResult,
    FaultResult,
    FaultTarget,
)


@runtime_checkable
class ControlPort(Protocol):
    """Minimal operations required by the demo control page."""

    def get_snapshot(self) -> ControlSnapshot:
        """Return the current demo control state, clock, faults, drill, attacks and journal."""
        ...

    def advance_clock(self, hours: int, *, reason: str = "") -> ClockAdvanceResult:
        """Advance the demo ledger clock strictly forward by ``hours`` (> 0)."""
        ...

    def inject_drop_ack_once(self, target_node: FaultTarget = "sam-node") -> FaultResult:
        """Arm the one-shot acknowledgement-drop fault on ``target_node``."""
        ...

    def start_exit_drill(self) -> ExitDrillResult:
        """Fence the first client and export its active-state bundle (node then exits itself)."""
        ...

    def run_attack(self, attack_id: AttackId) -> AttackResult:
        """Run one of the six red-team attacks (``rt1``..``rt6``) and return its result."""
        ...

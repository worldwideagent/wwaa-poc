"""ControlPort: the narrow boundary between the demo control page and demo hooks.

The demo control page depends only on this small ``Protocol``. It does not
import protocol code. PLAN.md rule 14 still holds: separate listener, own
token, closed list, forward-only clock, every use journaled, 404 when off.

Implementations:
- ``InMemoryControlPort`` (``scenarios.control.fixture_port``): deterministic
  in-memory fixture for tests and standalone demo mode.
- ``HttpControlPort`` (``scenarios.control.http_port``): HTTP adapter for the
  frozen hooks routes (``GET /demo/v1/log``, ``POST /demo/v1/clock/advance``,
  ``POST /demo/v1/faults``) and the red-team actor on the harness network.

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

    def advance_clock(
        self,
        hours: int,
        *,
        reason: str = "",
        step: str = "",
        basis_epoch: int | None = None,
    ) -> ClockAdvanceResult:
        """Advance the demo ledger clock strictly forward by ``hours`` (> 0).

        ``step`` and ``basis_epoch`` name the button that was clicked and the
        epoch that button was rendered against. The HTTP adapter derives its
        hook Idempotency-Key from that pair so a retried click is a replay.
        """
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

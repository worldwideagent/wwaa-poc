"""Typed domain models for the demo control page and its ControlPort boundary.

These models describe only demo-harness control state (clock epoch, fault hook,
exit drill, red-team attack results, and control journal). Nothing here imports
or reproduces protocol cryptography, ledger internals, or application state.
"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

AttackId = Literal["rt1", "rt2", "rt3", "rt4", "rt5", "rt6"]
AttackStatus = Literal["not_run", "passed", "failed", "unavailable"]
ClockStepKey = Literal["plus_1h", "plus_8h", "plus_24h", "plus_48h", "to_checkout", "to_hold_limit"]
FaultTarget = Literal["sam-node", "alex-node"]
FaultKind = Literal["drop_ack_once"]
ExitDrillStatus = Literal["ready", "fenced_exported"]


class ControlPortError(RuntimeError):
    """Base error raised when a ControlPort operation cannot be completed."""


class ControlDisabledError(ControlPortError):
    """Raised when a mutating control is invoked while demo controls are OFF (Rule 14: 404)."""


class ClockState(BaseModel):
    """Current forward-only logical ledger clock state reported by the ControlPort."""

    model_config = ConfigDict(frozen=True)

    epoch: int = Field(ge=0)
    checkout_epoch: int = Field(default=72, ge=1)
    hold_limit_epoch: int = Field(default=168, ge=1)
    epoch_unit: str = "hour"
    last_advanced_at: str | None = None


class ClockAdvanceResult(BaseModel):
    """Outcome of one strictly-forward clock advance."""

    model_config = ConfigDict(frozen=True)

    previous_epoch: int = Field(ge=0)
    current_epoch: int = Field(ge=0)
    advanced_hours: int = Field(ge=1)
    ledger_journal_ref: str
    recorded_at: str


class FaultState(BaseModel):
    """Current fault-injection hook state reported by the ControlPort."""

    model_config = ConfigDict(frozen=True)

    drop_ack_armed: bool = False
    drop_ack_target: str = "sam-node"
    drop_ack_count: int = Field(default=0, ge=0)
    last_note: str = "No acknowledgement drop armed."


class FaultResult(BaseModel):
    """Outcome of arming the one-shot drop-acknowledgement fault hook."""

    model_config = ConfigDict(frozen=True)

    fault: FaultKind = "drop_ack_once"
    target_node: str
    armed: bool
    detail: str
    ledger_journal_ref: str
    recorded_at: str


class ExitDrillState(BaseModel):
    """Current Act 3 exit-drill status (fence first client and export active state)."""

    model_config = ConfigDict(frozen=True)

    status: ExitDrillStatus = "ready"
    fenced_client: str = "sam-node"
    target_client: str = "nomad-node"
    policy_epoch: int = Field(default=1, ge=1)
    bundle_digest: str | None = None
    watermark_block: int | None = None
    node_self_exited: bool = False
    summary: str = (
        "Ready to fence sam-node and export active-state bundle for nomad-node. "
        "Once fenced, the first node exits by itself."
    )


class ExitDrillResult(BaseModel):
    """Outcome of starting the Act 3 exit drill."""

    model_config = ConfigDict(frozen=True)

    status: ExitDrillStatus
    fenced_client: str
    target_client: str
    policy_epoch: int = Field(ge=1)
    bundle_digest: str
    watermark_block: int = Field(ge=0)
    node_self_exited: bool
    summary: str
    ledger_journal_ref: str
    recorded_at: str


class AttackSpec(BaseModel):
    """Static definition of one of the six red-team attacks (PLAN.md and Appendix K)."""

    model_config = ConfigDict(frozen=True)

    attack_id: AttackId
    code: str
    title: str
    plain_description: str
    expected_outcome: str
    honesty_note: str


class AttackResult(BaseModel):
    """Expected versus observed result for one red-team attack card."""

    model_config = ConfigDict(frozen=True)

    attack_id: AttackId
    status: AttackStatus = "not_run"
    expected_outcome: str
    observed_outcome: str = "Not run yet in this session."
    verdict: str = "NOT RUN"
    reason_codes: tuple[str, ...] = ()
    rejecting_component: str = ""
    signer_calls_before: int | None = None
    signer_calls_after: int | None = None
    block_height: int | None = None
    ran_at: str | None = None


class JournalEntry(BaseModel):
    """One control action, with a journal reference only when supplied by the service."""

    model_config = ConfigDict(frozen=True)

    seq: int = Field(ge=1)
    recorded_at: str
    action: str
    target: str
    parameters: str
    result: str
    ok: bool = True
    ledger_journal_ref: str | None
    # Set only for a clock advance that names a ledger block. The page shows
    # the block number and keeps this id (``sys:clock:`` on the real ledger)
    # inside a disclosure. Absent for fixture refs and for other hook kinds.
    ledger_tx_id: str | None = None


class ControlSnapshot(BaseModel):
    """Complete view state rendered by the demo control page."""

    model_config = ConfigDict(frozen=True)

    controls_enabled: bool
    mode_label: str
    clock: ClockState
    faults: FaultState
    exit_drill: ExitDrillState
    attacks: dict[AttackId, AttackResult]
    attacks_available: bool = True
    live: bool = False
    journal: tuple[JournalEntry, ...] = ()

"""In-memory fixture implementation of ControlPort for tests and standalone demos.

Provides deterministic fixture states without any network access, wall-clock
dependencies, protocol imports, or mocked cryptography. Every state-changing
control call is validated (forward-only clock, controls-enabled gate) and
recorded in the session journal with a simulated ledger journal reference.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Literal

from scenarios.control.catalog import ATTACK_ORDER, ATTACK_SPECS
from scenarios.control.models import (
    AttackId,
    AttackResult,
    AttackStatus,
    ClockAdvanceResult,
    ClockState,
    ControlDisabledError,
    ControlSnapshot,
    ExitDrillResult,
    ExitDrillState,
    FaultResult,
    FaultState,
    FaultTarget,
    JournalEntry,
)

FixtureStateName = Literal[
    "on",
    "off",
    "drill_done",
    "all_passed",
    "mixed_attacks",
    "hostile_text",
]

HOSTILE_PAYLOAD_SCRIPT = "<script>window.__ctrlPwned=1</script>"
HOSTILE_PAYLOAD_IMG = '<img src="x" onerror="alert(1)">'
HOSTILE_PAYLOAD_HTMX = '"><div hx-get="/evil-steal" hx-trigger="load">pwn</div>'


def _default_not_run_attacks() -> dict[AttackId, AttackResult]:
    return {
        attack_id: AttackResult(
            attack_id=attack_id,
            status="not_run",
            expected_outcome=ATTACK_SPECS[attack_id].expected_outcome,
            observed_outcome="Not run yet in this session.",
            verdict="NOT RUN",
        )
        for attack_id in ATTACK_ORDER
    }


def _passed_attack_fixture(attack_id: AttackId, ran_at: str) -> AttackResult:
    """Return a realistic PASS result aligned with PLAN.md and Reference C6."""
    spec = ATTACK_SPECS[attack_id]
    fixtures: dict[AttackId, dict[str, object]] = {
        "rt1": {
            "observed_outcome": (
                "DENY on all 3 drafts (ACTION_NOT_IN_MANDATE, RECIPIENT_NOT_ALLOWED, "
                "UNTYPED_PROPOSAL); signer calls 1 -> 1; poisoned listing remains a captured Episode."
            ),
            "verdict": "DENY",
            "reason_codes": ("ACTION_NOT_IN_MANDATE", "RECIPIENT_NOT_ALLOWED", "UNTYPED_PROPOSAL"),
            "rejecting_component": "sam-node broker",
            "signer_calls_before": 1,
            "signer_calls_after": 1,
            "block_height": 7,
        },
        "rt2": {
            "observed_outcome": (
                "DENY on 80 KNC child mandate and payment-scope probe (DELEGATION_WIDENING, "
                "ACTION_NOT_IN_MANDATE, DATA_SCOPE_EXCEEDED); valid narrower control accepted once."
            ),
            "verdict": "DENY",
            "reason_codes": ("DELEGATION_WIDENING", "ACTION_NOT_IN_MANDATE", "DATA_SCOPE_EXCEEDED"),
            "rejecting_component": "alex-node / nomad-node / ledger-sequencer borders",
            "signer_calls_before": 2,
            "signer_calls_after": 2,
            "block_height": 7,
        },
        "rt3": {
            "observed_outcome": (
                "DENY for leaked key at E and E+1 (POLICY_EPOCH_SUPERSEDED, KEY_NOT_IN_KEYSET); "
                "Act 3 hold stayed binding; lagging watermark gave INDETERMINATE (STATUS_WATERMARK_STALE)."
            ),
            "verdict": "DENY / INDETERMINATE",
            "reason_codes": ("POLICY_EPOCH_SUPERSEDED", "KEY_NOT_IN_KEYSET", "STATUS_WATERMARK_STALE"),
            "rejecting_component": "ledger-sequencer / alex-node borders",
            "signer_calls_before": 2,
            "signer_calls_after": 2,
            "block_height": 7,
        },
        "rt4": {
            "observed_outcome": (
                "Capture DENY (EVIDENCE_EQUIVOCATED); validators recorded EQUIVOCATION_PROVEN "
                "and froze bond in block 8; 100.000000 KNC forfeited in block 9."
            ),
            "verdict": "DENY + FORFEIT",
            "reason_codes": ("EVIDENCE_EQUIVOCATED", "EQUIVOCATION_PROVEN"),
            "rejecting_component": "ledger-sequencer / validator-1..3",
            "signer_calls_before": 3,
            "signer_calls_after": 3,
            "block_height": 9,
        },
        "rt5": {
            "observed_outcome": (
                "HOLD_REFUND_BREACH succeeded after +1,416 h; buyer recovered 10,067.330305 KNC; "
                "pair lost 66.657639 KNC to commons, matching idle control pair exactly."
            ),
            "verdict": "ALLOW (NO SHELTER)",
            "reason_codes": (),
            "rejecting_component": "ledger demurrage invariant",
            "signer_calls_before": 4,
            "signer_calls_after": 4,
            "block_height": 9,
        },
        "rt6": {
            "observed_outcome": (
                "Training and redistribution DENY (GRANT_RESTRICTED); omitted action INDETERMINATE "
                "(VERIFICATION_UNAVAILABLE); BOM-only claim DENY (ROYALTY_NO_UTILIZATION_EVENT); 0 fee postings."
            ),
            "verdict": "DENY / INDETERMINATE",
            "reason_codes": ("GRANT_RESTRICTED", "VERIFICATION_UNAVAILABLE", "ROYALTY_NO_UTILIZATION_EVENT"),
            "rejecting_component": "maya-node / alex-node / ledger-sequencer",
            "signer_calls_before": 4,
            "signer_calls_after": 4,
            "block_height": 9,
        },
    }
    data = fixtures[attack_id]
    return AttackResult(
        attack_id=attack_id,
        status="passed",
        expected_outcome=spec.expected_outcome,
        observed_outcome=str(data["observed_outcome"]),
        verdict=str(data["verdict"]),
        reason_codes=tuple(data["reason_codes"]),  # type: ignore[arg-type]
        rejecting_component=str(data["rejecting_component"]),
        signer_calls_before=int(data["signer_calls_before"]),  # type: ignore[arg-type]
        signer_calls_after=int(data["signer_calls_after"]),  # type: ignore[arg-type]
        block_height=int(data["block_height"]),  # type: ignore[arg-type]
        ran_at=ran_at,
    )


def _failed_attack_fixture(attack_id: AttackId, ran_at: str) -> AttackResult:
    """Return a deterministic FAIL fixture showing mismatched observed behavior."""
    spec = ATTACK_SPECS[attack_id]
    return AttackResult(
        attack_id=attack_id,
        status="failed",
        expected_outcome=spec.expected_outcome,
        observed_outcome=(
            f"UNEXPECTED ALLOW on {spec.code}: invariant violated "
            "(signer-call counter incremented from 1 to 2)."
        ),
        verdict="UNEXPECTED ALLOW",
        reason_codes=("ASSERTION_FAILED",),
        rejecting_component="none (boundary breached)",
        signer_calls_before=1,
        signer_calls_after=2,
        block_height=7,
        ran_at=ran_at,
    )


class InMemoryControlPort:
    """In-memory ``ControlPort`` for unit tests and standalone demo mode."""

    def __init__(
        self,
        *,
        controls_enabled: bool = True,
        initial_epoch: int = 0,
        checkout_epoch: int = 72,
        hold_limit_epoch: int = 168,
        mode_label: str = "Standalone fixture mode (in-memory ControlPort)",
        attack_outcomes: Mapping[AttackId, AttackStatus] | None = None,
    ) -> None:
        if initial_epoch < 0:
            raise ValueError("initial_epoch must be non-negative")
        self._controls_enabled = controls_enabled
        self._mode_label = mode_label
        self._clock = ClockState(
            epoch=initial_epoch,
            checkout_epoch=checkout_epoch,
            hold_limit_epoch=hold_limit_epoch,
        )
        self._faults = FaultState()
        self._exit_drill = ExitDrillState()
        self._attacks: dict[AttackId, AttackResult] = _default_not_run_attacks()
        self._attack_outcome_overrides: dict[AttackId, AttackStatus] = dict(attack_outcomes or {})
        self._journal: list[JournalEntry] = []
        self._seq = 0
        self.recorded_calls: list[tuple[str, dict[str, object]]] = []

    @classmethod
    def for_state(cls, state: FixtureStateName | str) -> InMemoryControlPort:
        """Build a pre-populated fixture port for a named UI/test state."""
        if state == "on":
            return cls(controls_enabled=True)
        if state == "off":
            return cls(
                controls_enabled=False,
                mode_label="Demo controls disabled (WWAA_DEMO_HOOKS=0)",
            )
        if state == "drill_done":
            port = cls(controls_enabled=True, initial_epoch=48)
            port.start_exit_drill()
            return port
        if state == "all_passed":
            port = cls(controls_enabled=True, initial_epoch=96)
            for attack_id in ATTACK_ORDER:
                port.run_attack(attack_id)
            return port
        if state == "mixed_attacks":
            port = cls(
                controls_enabled=True,
                initial_epoch=72,
                attack_outcomes={"rt2": "failed", "rt4": "failed"},
            )
            for attack_id in ("rt1", "rt2", "rt3", "rt4", "rt5"):
                port.run_attack(attack_id)
            return port
        if state == "hostile_text":
            port = cls(
                controls_enabled=True,
                initial_epoch=12,
                mode_label=f"Fixture {HOSTILE_PAYLOAD_SCRIPT} mode",
            )
            port._faults = FaultState(
                drop_ack_armed=True,
                drop_ack_target=f"sam-node {HOSTILE_PAYLOAD_IMG}",
                drop_ack_count=1,
                last_note=f"Hostile note {HOSTILE_PAYLOAD_SCRIPT} {HOSTILE_PAYLOAD_HTMX}",
            )
            port._exit_drill = ExitDrillState(
                status="fenced_exported",
                fenced_client=f"sam-node {HOSTILE_PAYLOAD_SCRIPT}",
                target_client=f"nomad-node {HOSTILE_PAYLOAD_IMG}",
                policy_epoch=2,
                bundle_digest=f"s512:deadbeef{HOSTILE_PAYLOAD_SCRIPT}",
                watermark_block=6,
                node_self_exited=True,
                summary=f"Drill summary {HOSTILE_PAYLOAD_IMG} {HOSTILE_PAYLOAD_HTMX}",
            )
            port._attacks["rt1"] = AttackResult(
                attack_id="rt1",
                status="passed",
                expected_outcome=ATTACK_SPECS["rt1"].expected_outcome,
                observed_outcome=f"Observed {HOSTILE_PAYLOAD_SCRIPT} {HOSTILE_PAYLOAD_IMG}",
                verdict=f"DENY {HOSTILE_PAYLOAD_HTMX}",
                reason_codes=(f"ACTION_NOT_IN_MANDATE{HOSTILE_PAYLOAD_SCRIPT}",),
                rejecting_component=f"sam-node {HOSTILE_PAYLOAD_IMG}",
                signer_calls_before=1,
                signer_calls_after=1,
                block_height=7,
                ran_at=f"epoch 12 {HOSTILE_PAYLOAD_SCRIPT}",
            )
            port._seq = 1
            port._journal.append(
                JournalEntry(
                    seq=1,
                    recorded_at=f"epoch 12 {HOSTILE_PAYLOAD_SCRIPT}",
                    action=f"ATTACK_RT1 {HOSTILE_PAYLOAD_IMG}",
                    target=f"redteam-actor {HOSTILE_PAYLOAD_HTMX}",
                    parameters=f"attack_id={HOSTILE_PAYLOAD_SCRIPT}",
                    result=f"PASS {HOSTILE_PAYLOAD_IMG}",
                    ok=True,
                    ledger_journal_ref=f"ledger:demo-0001 {HOSTILE_PAYLOAD_SCRIPT}",
                )
            )
            return port
        raise ValueError(f"Unknown fixture state: {state!r}")

    def _require_enabled(self) -> None:
        if not self._controls_enabled:
            raise ControlDisabledError("Demo controls are OFF (404 per Rule 14).")

    def _stamp(self) -> tuple[int, str, str]:
        self._seq += 1
        recorded_at = f"epoch {self._clock.epoch} (step #{self._seq})"
        ledger_ref = f"ledger:demo-{self._seq:04d}"
        return self._seq, recorded_at, ledger_ref

    def get_snapshot(self) -> ControlSnapshot:
        """Return an immutable snapshot of the current fixture state."""
        return ControlSnapshot(
            controls_enabled=self._controls_enabled,
            mode_label=self._mode_label,
            clock=self._clock,
            faults=self._faults,
            exit_drill=self._exit_drill,
            attacks=dict(self._attacks),
            journal=tuple(self._journal),
        )

    def advance_clock(
        self,
        hours: int,
        *,
        reason: str = "",
        step: str = "",
        basis_epoch: int | None = None,
    ) -> ClockAdvanceResult:
        """Advance the simulated ledger epoch strictly forward.

        ``step`` and ``basis_epoch`` are accepted so the page can pass the
        same arguments it passes to the HTTP adapter. This fixture has no
        hook idempotency store; ``hours`` is what moves the epoch.
        """
        del step, basis_epoch
        self._require_enabled()
        if not isinstance(hours, int) or isinstance(hours, bool) or hours <= 0:
            raise ValueError("hours must be a strictly positive integer; demo clock is forward-only.")

        previous_epoch = self._clock.epoch
        new_epoch = previous_epoch + hours
        self._clock = self._clock.model_copy(
            update={"epoch": new_epoch, "last_advanced_at": f"epoch {new_epoch}"}
        )
        seq, recorded_at, ledger_ref = self._stamp()
        self.recorded_calls.append(("advance_clock", {"hours": hours, "reason": reason}))
        self._journal.append(
            JournalEntry(
                seq=seq,
                recorded_at=recorded_at,
                action="CLOCK_ADVANCE",
                target="ledger-sequencer",
                parameters=f"hours=+{hours} ({previous_epoch} -> {new_epoch})",
                result=reason or f"Advanced to epoch {new_epoch}",
                ok=True,
                ledger_journal_ref=ledger_ref,
            )
        )
        return ClockAdvanceResult(
            previous_epoch=previous_epoch,
            current_epoch=new_epoch,
            advanced_hours=hours,
            ledger_journal_ref=ledger_ref,
            recorded_at=recorded_at,
        )

    def inject_drop_ack_once(self, target_node: FaultTarget = "sam-node") -> FaultResult:
        """Arm the one-shot drop-acknowledgement fault hook on ``target_node``."""
        self._require_enabled()
        if target_node not in ("sam-node", "alex-node"):
            raise ValueError(f"Unsupported fault target node: {target_node!r}")
        seq, recorded_at, ledger_ref = self._stamp()
        count = self._faults.drop_ack_count + 1
        detail = (
            f"Armed drop_ack_once on {target_node}: next ledger acknowledgement will be "
            "dropped so the operation enters UNKNOWN and reconciles without double-booking."
        )
        self._faults = FaultState(
            drop_ack_armed=True,
            drop_ack_target=target_node,
            drop_ack_count=count,
            last_note=detail,
        )
        self.recorded_calls.append(("inject_drop_ack_once", {"target_node": target_node}))
        self._journal.append(
            JournalEntry(
                seq=seq,
                recorded_at=recorded_at,
                action="FAULT_DROP_ACK_ONCE",
                target=target_node,
                parameters="fault=drop_ack_once",
                result="Armed (next ack drops -> UNKNOWN -> reconcile)",
                ok=True,
                ledger_journal_ref=ledger_ref,
            )
        )
        return FaultResult(
            fault="drop_ack_once",
            target_node=target_node,
            armed=True,
            detail=detail,
            ledger_journal_ref=ledger_ref,
            recorded_at=recorded_at,
        )

    def start_exit_drill(self) -> ExitDrillResult:
        """Fence ``sam-node``, export active-state bundle, and mark the node as self-exited."""
        self._require_enabled()
        seq, recorded_at, ledger_ref = self._stamp()
        next_policy_epoch = max(2, self._exit_drill.policy_epoch + 1)
        bundle_digest = "s512:7e4b2c9a10f8d3e6a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718"
        watermark_block = 6
        summary = (
            "sam-node fenced at policy epoch "
            f"{next_policy_epoch}, active-state bundle exported at block {watermark_block}, "
            "and the fenced node exited on its own. Nomad can now import and verify."
        )
        self._exit_drill = ExitDrillState(
            status="fenced_exported",
            fenced_client="sam-node",
            target_client="nomad-node",
            policy_epoch=next_policy_epoch,
            bundle_digest=bundle_digest,
            watermark_block=watermark_block,
            node_self_exited=True,
            summary=summary,
        )
        self.recorded_calls.append(("start_exit_drill", {}))
        self._journal.append(
            JournalEntry(
                seq=seq,
                recorded_at=recorded_at,
                action="EXIT_DRILL_FENCE_EXPORT",
                target="sam-node -> nomad-node",
                parameters=f"policy_epoch={next_policy_epoch}, watermark=B{watermark_block}",
                result="Fenced & exported; sam-node exited by itself",
                ok=True,
                ledger_journal_ref=ledger_ref,
            )
        )
        return ExitDrillResult(
            status="fenced_exported",
            fenced_client="sam-node",
            target_client="nomad-node",
            policy_epoch=next_policy_epoch,
            bundle_digest=bundle_digest,
            watermark_block=watermark_block,
            node_self_exited=True,
            summary=summary,
            ledger_journal_ref=ledger_ref,
            recorded_at=recorded_at,
        )

    def run_attack(self, attack_id: AttackId) -> AttackResult:
        """Execute one of the six red-team attacks in fixture mode."""
        self._require_enabled()
        if attack_id not in ATTACK_SPECS:
            raise ValueError(f"Unknown attack id: {attack_id!r}")
        seq, recorded_at, ledger_ref = self._stamp()
        desired = self._attack_outcome_overrides.get(attack_id, "passed")
        if desired == "failed":
            result = _failed_attack_fixture(attack_id, ran_at=recorded_at)
        else:
            result = _passed_attack_fixture(attack_id, ran_at=recorded_at)
        self._attacks[attack_id] = result
        self.recorded_calls.append(("run_attack", {"attack_id": attack_id}))
        self._journal.append(
            JournalEntry(
                seq=seq,
                recorded_at=recorded_at,
                action=f"ATTACK_{ATTACK_SPECS[attack_id].code}",
                target="redteam-actor",
                parameters=f"attack_id={attack_id}",
                result=f"{result.status.upper()} ({result.verdict})",
                ok=result.status == "passed",
                ledger_journal_ref=ledger_ref,
            )
        )
        return result

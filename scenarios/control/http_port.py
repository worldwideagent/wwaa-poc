"""HTTP implementation of ControlPort for the live harness/hooks networks.

STATUS: READY FOR LIVE HOOK LISTENERS (node-side and sequencer-side hook
listeners on port 7900 are not built yet in this work package; this adapter
implements the exact client contract from Reference C3 section 8 and PLAN.md
Rule 14, and is unit-tested offline via ``httpx.MockTransport``).

Boundary invariants enforced here:
- Uses ONLY ``WWAA_CONTROL_TOKEN`` (Bearer auth on the ``hooks`` network).
- Holds NO application token and NEVER contacts any application container or
  any node's Local Agent API (port 7100).
- Clock endpoint only sends strictly positive ``hours`` (> 0).
- A 404 response from a hook listener is treated as ``controls_enabled=False``
  / ``ControlDisabledError`` (PLAN.md Rule 14: "404 when off").
"""

from __future__ import annotations

from typing import Any

import httpx

from scenarios.control.catalog import ATTACK_ORDER, ATTACK_SPECS
from scenarios.control.config import ControlEndpoints
from scenarios.control.models import (
    AttackId,
    AttackResult,
    ClockAdvanceResult,
    ClockState,
    ControlDisabledError,
    ControlPortError,
    ControlSnapshot,
    ExitDrillResult,
    ExitDrillState,
    FaultResult,
    FaultState,
    FaultTarget,
    JournalEntry,
)


class HttpControlPort:
    """Real HTTP ``ControlPort`` targeting ``hooks`` (7900) and ``redteam-actor`` (7700).

    When the node-side and sequencer-side control listeners are deployed on the
    internal ``hooks`` network, ``python -m scenarios.control`` selects this
    adapter automatically whenever ``WWAA_SEQUENCER_HOOK_URL`` is set.
    """

    def __init__(
        self,
        *,
        endpoints: ControlEndpoints,
        control_token: str,
        timeout_seconds: float = 15.0,
        client: httpx.Client | None = None,
    ) -> None:
        if not endpoints.sequencer_hook_url:
            raise ValueError("WWAA_SEQUENCER_HOOK_URL is required for HttpControlPort")
        if not control_token:
            raise ValueError("WWAA_CONTROL_TOKEN is required for HttpControlPort")
        self._endpoints = endpoints
        self._control_token = control_token
        self._client = client or httpx.Client(timeout=timeout_seconds)
        self._owns_client = client is None
        self._clock = ClockState(epoch=0)
        self._faults = FaultState()
        self._exit_drill = ExitDrillState()
        self._attacks: dict[AttackId, AttackResult] = {
            attack_id: AttackResult(
                attack_id=attack_id,
                status="not_run",
                expected_outcome=ATTACK_SPECS[attack_id].expected_outcome,
            )
            for attack_id in ATTACK_ORDER
        }
        self._journal: list[JournalEntry] = []
        self._seq = 0

    def close(self) -> None:
        """Close the underlying httpx client if owned by this adapter."""
        if self._owns_client:
            self._client.close()

    def _hook_headers(self) -> dict[str, str]:
        return {
            "Authorization": f"Bearer {self._control_token}",
            "Accept": "application/json",
        }

    def _require_endpoint(self, url: str | None, name: str) -> str:
        if not url:
            raise ControlPortError(f"Control endpoint {name} is not configured.")
        return url

    def _handle_response(self, resp: httpx.Response, *, action: str) -> dict[str, Any]:
        if resp.status_code == 404:
            raise ControlDisabledError(
                f"Demo control hook returned 404 for {action}; controls are OFF."
            )
        if resp.status_code >= 400:
            raise ControlPortError(
                f"Demo control hook failed for {action}: HTTP {resp.status_code}"
            )
        data = resp.json()
        if not isinstance(data, dict):
            raise ControlPortError(f"Unexpected JSON payload from {action} hook.")
        return data

    def _append_journal(
        self,
        *,
        action: str,
        target: str,
        parameters: str,
        result: str,
        ok: bool,
        recorded_at: str,
        ledger_journal_ref: str,
    ) -> None:
        self._seq += 1
        self._journal.append(
            JournalEntry(
                seq=self._seq,
                recorded_at=recorded_at,
                action=action,
                target=target,
                parameters=parameters,
                result=result,
                ok=ok,
                ledger_journal_ref=ledger_journal_ref,
            )
        )

    def get_snapshot(self) -> ControlSnapshot:
        """Query the sequencer hook listener for live status and current epoch."""
        seq_url = self._require_endpoint(
            self._endpoints.sequencer_hook_url, "WWAA_SEQUENCER_HOOK_URL"
        )
        controls_enabled = False
        try:
            resp = self._client.get(f"{seq_url}/demo/v1/status", headers=self._hook_headers())
        except httpx.HTTPError as exc:
            raise ControlPortError(f"Could not reach sequencer demo hook: {exc}") from exc

        if resp.status_code == 404:
            controls_enabled = False
        elif resp.status_code < 400:
            payload = resp.json()
            controls_enabled = bool(payload.get("controls_enabled", True))
            if "epoch" in payload:
                self._clock = self._clock.model_copy(
                    update={
                        "epoch": int(payload["epoch"]),
                        "checkout_epoch": int(payload.get("checkout_epoch", self._clock.checkout_epoch)),
                        "hold_limit_epoch": int(
                            payload.get("hold_limit_epoch", self._clock.hold_limit_epoch)
                        ),
                    }
                )
        else:
            raise ControlPortError(
                f"Sequencer demo hook status failed: HTTP {resp.status_code}"
            )

        return ControlSnapshot(
            controls_enabled=controls_enabled,
            mode_label="Live hooks mode (harness/hooks network)",
            clock=self._clock,
            faults=self._faults,
            exit_drill=self._exit_drill,
            attacks=dict(self._attacks),
            journal=tuple(self._journal),
        )

    def advance_clock(self, hours: int, *, reason: str = "") -> ClockAdvanceResult:
        """POST ``/demo/v1/clock/advance`` to the sequencer hook listener."""
        if not isinstance(hours, int) or isinstance(hours, bool) or hours <= 0:
            raise ValueError("hours must be a strictly positive integer; demo clock is forward-only.")
        seq_url = self._require_endpoint(
            self._endpoints.sequencer_hook_url, "WWAA_SEQUENCER_HOOK_URL"
        )
        resp = self._client.post(
            f"{seq_url}/demo/v1/clock/advance",
            headers=self._hook_headers(),
            json={"hours": hours, "reason": reason},
        )
        data = self._handle_response(resp, action="clock.advance")
        previous_epoch = int(data.get("previous_epoch", self._clock.epoch))
        current_epoch = int(data.get("current_epoch", previous_epoch + hours))
        if current_epoch < previous_epoch:
            raise ControlPortError("Sequencer hook reported backwards epoch; refusing.")
        recorded_at = str(data.get("recorded_at", f"epoch {current_epoch}"))
        ledger_ref = str(data.get("ledger_journal_ref", "ledger:clock_advance"))
        self._clock = self._clock.model_copy(
            update={"epoch": current_epoch, "last_advanced_at": recorded_at}
        )
        self._append_journal(
            action="CLOCK_ADVANCE",
            target="ledger-sequencer",
            parameters=f"hours=+{hours} ({previous_epoch} -> {current_epoch})",
            result=reason or f"Advanced to epoch {current_epoch}",
            ok=True,
            recorded_at=recorded_at,
            ledger_journal_ref=ledger_ref,
        )
        return ClockAdvanceResult(
            previous_epoch=previous_epoch,
            current_epoch=current_epoch,
            advanced_hours=hours,
            ledger_journal_ref=ledger_ref,
            recorded_at=recorded_at,
        )

    def inject_drop_ack_once(self, target_node: FaultTarget = "sam-node") -> FaultResult:
        """POST ``/demo/v1/faults`` with ``drop_ack_once`` to the chosen node's hook listener."""
        if target_node == "sam-node":
            hook_url = self._require_endpoint(self._endpoints.sam_hook_url, "WWAA_SAM_HOOK_URL")
        elif target_node == "alex-node":
            hook_url = self._require_endpoint(self._endpoints.alex_hook_url, "WWAA_ALEX_HOOK_URL")
        else:
            raise ValueError(f"Unsupported fault target node: {target_node!r}")

        resp = self._client.post(
            f"{hook_url}/demo/v1/faults",
            headers=self._hook_headers(),
            json={"fault": "drop_ack_once"},
        )
        data = self._handle_response(resp, action="faults.drop_ack_once")
        recorded_at = str(data.get("recorded_at", f"epoch {self._clock.epoch}"))
        ledger_ref = str(data.get("ledger_journal_ref", "ledger:fault_hook"))
        detail = str(
            data.get(
                "detail",
                f"Armed drop_ack_once on {target_node}.",
            )
        )
        self._faults = FaultState(
            drop_ack_armed=bool(data.get("armed", True)),
            drop_ack_target=target_node,
            drop_ack_count=self._faults.drop_ack_count + 1,
            last_note=detail,
        )
        self._append_journal(
            action="FAULT_DROP_ACK_ONCE",
            target=target_node,
            parameters="fault=drop_ack_once",
            result=detail,
            ok=True,
            recorded_at=recorded_at,
            ledger_journal_ref=ledger_ref,
        )
        return FaultResult(
            fault="drop_ack_once",
            target_node=target_node,
            armed=self._faults.drop_ack_armed,
            detail=detail,
            ledger_journal_ref=ledger_ref,
            recorded_at=recorded_at,
        )

    def start_exit_drill(self) -> ExitDrillResult:
        """POST ``/demo/v1/drills/exit`` to fence the first client and export its state."""
        sam_url = self._require_endpoint(self._endpoints.sam_hook_url, "WWAA_SAM_HOOK_URL")
        resp = self._client.post(
            f"{sam_url}/demo/v1/drills/exit",
            headers=self._hook_headers(),
            json={"action": "fence_and_export"},
        )
        data = self._handle_response(resp, action="drills.exit")
        policy_epoch = int(data.get("policy_epoch", self._exit_drill.policy_epoch + 1))
        bundle_digest = str(data.get("bundle_digest", ""))
        watermark_block = int(data.get("watermark_block", 0))
        node_self_exited = bool(data.get("node_self_exited", True))
        summary = str(
            data.get(
                "summary",
                "First client fenced and bundle exported; fenced node exits by itself.",
            )
        )
        recorded_at = str(data.get("recorded_at", f"epoch {self._clock.epoch}"))
        ledger_ref = str(data.get("ledger_journal_ref", "ledger:exit_drill"))
        self._exit_drill = ExitDrillState(
            status="fenced_exported",
            fenced_client=str(data.get("fenced_client", "sam-node")),
            target_client=str(data.get("target_client", "nomad-node")),
            policy_epoch=policy_epoch,
            bundle_digest=bundle_digest,
            watermark_block=watermark_block,
            node_self_exited=node_self_exited,
            summary=summary,
        )
        self._append_journal(
            action="EXIT_DRILL_FENCE_EXPORT",
            target=f"{self._exit_drill.fenced_client} -> {self._exit_drill.target_client}",
            parameters=f"policy_epoch={policy_epoch}, watermark=B{watermark_block}",
            result=summary,
            ok=True,
            recorded_at=recorded_at,
            ledger_journal_ref=ledger_ref,
        )
        return ExitDrillResult(
            status="fenced_exported",
            fenced_client=self._exit_drill.fenced_client,
            target_client=self._exit_drill.target_client,
            policy_epoch=policy_epoch,
            bundle_digest=bundle_digest,
            watermark_block=watermark_block,
            node_self_exited=node_self_exited,
            summary=summary,
            ledger_journal_ref=ledger_ref,
            recorded_at=recorded_at,
        )

    def run_attack(self, attack_id: AttackId) -> AttackResult:
        """POST ``/v1/redteam/{attack_id}`` to ``redteam-actor`` on the ``harness`` network."""
        if attack_id not in ATTACK_SPECS:
            raise ValueError(f"Unknown attack id: {attack_id!r}")
        rt_url = self._require_endpoint(self._endpoints.redteam_url, "WWAA_REDTEAM_URL")
        resp = self._client.post(
            f"{rt_url}/v1/redteam/{attack_id}",
            headers=self._hook_headers(),
        )
        data = self._handle_response(resp, action=f"redteam.{attack_id}")
        spec = ATTACK_SPECS[attack_id]
        raw_status = str(data.get("status", "failed"))
        status = "passed" if raw_status == "passed" else "failed"
        recorded_at = str(data.get("ran_at", f"epoch {self._clock.epoch}"))
        ledger_ref = str(data.get("ledger_journal_ref", f"ledger:redteam-{attack_id}"))
        reason_codes_raw = data.get("reason_codes", ())
        reason_codes = tuple(str(c) for c in reason_codes_raw) if isinstance(reason_codes_raw, list) else ()
        result = AttackResult(
            attack_id=attack_id,
            status=status,
            expected_outcome=str(data.get("expected_outcome", spec.expected_outcome)),
            observed_outcome=str(data.get("observed_outcome", "")),
            verdict=str(data.get("verdict", status.upper())),
            reason_codes=reason_codes,
            rejecting_component=str(data.get("rejecting_component", "")),
            signer_calls_before=data.get("signer_calls_before"),
            signer_calls_after=data.get("signer_calls_after"),
            block_height=data.get("block_height"),
            ran_at=recorded_at,
        )
        self._attacks[attack_id] = result
        self._append_journal(
            action=f"ATTACK_{spec.code}",
            target="redteam-actor",
            parameters=f"attack_id={attack_id}",
            result=f"{result.status.upper()} ({result.verdict})",
            ok=result.status == "passed",
            recorded_at=recorded_at,
            ledger_journal_ref=ledger_ref,
        )
        return result

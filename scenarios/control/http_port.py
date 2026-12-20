"""HTTP ControlPort for the live hooks listeners (port 7900).

Speaks the frozen hooks contract (``hooks_sequencer.v1`` and ``hooks_node.v1``):

- ``GET {sequencer}/demo/v1/log``. 200 means controls are on. The epoch is
  ``recorded_epoch`` of the last ``clock_advance`` entry, or 0 when the log
  has none. 404 means the listener mounted no routes (controls off). 401
  raises ``ControlPortError('control token rejected')``.
- ``POST {sequencer}/demo/v1/clock/advance`` with ``Idempotency-Key``
  ``ctrl-clock-<epoch>-<step>`` (or ``ctrl-clock-<epoch>-h<hours>`` when the
  caller did not name a step). The epoch is the snapshot the button was
  rendered against, so a retried click is a replay. When the response carries
  ``checkpoint_seq``, the journal reference is ``Ledger block #<checkpoint_seq>`` and the
  ``tx_id`` (``sys:clock:`` on the real ledger) is kept beside it for the
  page to disclose. A null ``checkpoint_seq`` leaves the reference as the
  ``tx_id`` alone. The clock response has no ``ledger_journal_ref``.
- ``POST {node}/demo/v1/faults`` with an ``Idempotency-Key`` and body
  ``{"fault": "drop_ack_once", "active": true}``. The recorded fields are
  ``recorded_seq``, ``node_id``, ``fault``, ``active`` and ``recorded_epoch``.
- ``POST /demo/v1/drills/exit`` is not a node route. A 404 is reported as
  ``exit drill hook not available``, not as controls being off (ruling 17:
  an unknown hook name answers 404).

There is no ``GET /demo/v1/status`` route. An enabled listener answers 404.

Pass an ``httpx.Client`` or a transport so a cross-check can mount the real
hooks apps over ASGI without opening a socket. This adapter holds only
``WWAA_CONTROL_TOKEN`` and never calls an application or a Local Agent API.
"""

from __future__ import annotations

import re
from typing import Any, Literal
from uuid import uuid4

import httpx
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from scenarios.control.catalog import ATTACK_ORDER, ATTACK_SPECS
from scenarios.control.config import CLOCK_READ_TIMEOUT_SECONDS, ControlEndpoints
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

# IndexStr and IdentStr from the frozen service models. Epochs and sequences
# arrive as decimal strings, not JSON numbers.
_INDEX_RE = re.compile(r"^(?:0|[1-9][0-9]{0,19})$")
_IDENT_RE = re.compile(r"^[a-z0-9][a-z0-9._:-]{0,127}$")
# Closed clock-step names are plus_1h, plus_24h, to_checkout, to_hold_limit.
_CLOCK_STEP_RE = re.compile(r"^[a-z0-9_]{1,64}$")


class _DrillEvidence(BaseModel):
    """The actor supplies observations. The expected outcome always comes from the catalog."""

    model_config = ConfigDict(strict=True, str_strip_whitespace=True)
    attack_id: AttackId | None = None
    status: Literal["passed", "failed"]
    observed_outcome: str = Field(min_length=1)
    verdict: str = Field(min_length=1)
    reason_codes: list[str]
    rejecting_component: str = ""
    signer_calls_before: int | None = Field(default=None, ge=0)
    signer_calls_after: int | None = Field(default=None, ge=0)
    block_height: int | None = Field(default=None, ge=0)
    ran_at: str | None = None
    ledger_journal_ref: str | None = None


def clock_post_timeout(configured_seconds: float) -> httpx.Timeout:
    """Timeout for ``POST /demo/v1/clock/advance``.

    The read budget is at least two quorum waits plus margin
    (``CLOCK_READ_TIMEOUT_SECONDS``). A larger configured timeout is kept.
    Connect, write and pool stay short: a dead hook should fail quickly,
    and the long wait is only for the body the validators are signing.
    """
    read = max(float(configured_seconds), CLOCK_READ_TIMEOUT_SECONDS)
    return httpx.Timeout(connect=10.0, read=read, write=10.0, pool=10.0)


def _clock_idempotency_key(epoch: int, *, step: str, hours: int) -> str:
    """Stable hook key for one rendered clock button.

    The sequencer stores a clock hook by this key and returns the stored
    response when the same key arrives with the same body. A fresh uuid on
    every click is a new relative advance.
    """
    if step:
        if _CLOCK_STEP_RE.fullmatch(step) is None:
            raise ValueError(f"Unsupported clock step: {step!r}")
        label = step
    else:
        label = f"h{hours}"
    return f"ctrl-clock-{epoch}-{label}"


def _index_int(value: object, field: str) -> int:
    if not isinstance(value, str) or _INDEX_RE.fullmatch(value) is None:
        raise ControlPortError(f"Demo hook field {field} is not an index string.")
    return int(value)


def _ident(value: object, field: str) -> str:
    if not isinstance(value, str) or _IDENT_RE.fullmatch(value) is None:
        raise ControlPortError(f"Demo hook field {field} is not an identifier.")
    return value


def _require(data: dict[str, Any], key: str) -> Any:
    if key not in data:
        raise ControlPortError(f"Demo hook response is missing {key}.")
    return data[key]


def _epoch_from_hooks_log(payload: object) -> int:
    """Epoch is the last clock_advance recorded_epoch, or 0 when there is none.

    The sequencer journals each advance with ``recorded_epoch`` equal to the
    new epoch. Other hook kinds in the same log do not move the clock.
    """
    if not isinstance(payload, dict) or not isinstance(payload.get("entries"), list):
        raise ControlPortError("Demo hook log is missing entries.")
    epoch = 0
    for entry in payload["entries"]:
        if not isinstance(entry, dict):
            raise ControlPortError("Demo hook log entry is not an object.")
        if entry.get("hook_kind") != "clock_advance":
            continue
        if "recorded_epoch" not in entry:
            raise ControlPortError("Demo hook log entry is missing recorded_epoch.")
        epoch = _index_int(entry["recorded_epoch"], "recorded_epoch")
    return epoch


class HttpControlPort:
    """HTTP ``ControlPort`` for the hooks listeners and ``redteam-actor``.

    ``python -m scenarios.control`` selects this adapter when a sequencer hook
    URL and ``WWAA_CONTROL_TOKEN`` are both set. An empty token is the runner's
    concern: it keeps the off port instead of constructing this class.
    """

    def __init__(
        self,
        *,
        endpoints: ControlEndpoints,
        control_token: str,
        timeout_seconds: float = CLOCK_READ_TIMEOUT_SECONDS,
        client: httpx.Client | None = None,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        if client is not None and transport is not None:
            raise ValueError("Pass either an httpx client or a transport, not both.")
        if not endpoints.sequencer_hook_url:
            raise ValueError("WWAA_SEQUENCER_HOOK_URL is required for HttpControlPort")
        if not control_token:
            raise ValueError("WWAA_CONTROL_TOKEN is required for HttpControlPort")
        self._endpoints = endpoints
        self._control_token = control_token
        # Clock reads use this even when the caller passed a shorter client.
        # Other calls on an injected client keep that client's own timeout.
        self._clock_timeout = clock_post_timeout(timeout_seconds)
        if client is not None:
            self._client = client
            self._owns_client = False
        elif transport is not None:
            self._client = httpx.Client(transport=transport, timeout=self._clock_timeout)
            self._owns_client = True
        else:
            self._client = httpx.Client(timeout=self._clock_timeout)
            self._owns_client = True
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
        """Close the underlying httpx client if this adapter created it."""
        if self._owns_client:
            self._client.close()

    def _hook_headers(self) -> dict[str, str]:
        return {
            "Authorization": f"Bearer {self._control_token}",
            "Accept": "application/json",
        }

    def _mutation_headers(self, scope: str) -> dict[str, str]:
        # uuid4().hex is 32 lowercase hex characters. With the scope prefix the
        # key matches ^[A-Za-z0-9._:-]{1,128}$, which every hook POST requires.
        return {
            **self._hook_headers(),
            "Idempotency-Key": f"{scope}-{uuid4().hex}",
        }

    def _require_endpoint(self, url: str | None, name: str) -> str:
        if not url:
            raise ControlPortError(f"Control endpoint {name} is not configured.")
        return url

    def _json_object(self, resp: httpx.Response, action: str) -> dict[str, Any]:
        try:
            data = resp.json()
        except ValueError as exc:
            raise ControlPortError(f"Unexpected JSON payload from {action}.") from exc
        if not isinstance(data, dict):
            raise ControlPortError(f"Unexpected JSON payload from {action}.")
        return data

    def _handle_response(self, resp: httpx.Response, *, action: str) -> dict[str, Any]:
        if resp.status_code == 401:
            raise ControlPortError("control token rejected")
        if resp.status_code == 404:
            raise ControlDisabledError(
                f"Demo control hook returned 404 for {action}; controls are OFF."
            )
        if resp.status_code >= 400:
            raise ControlPortError(
                f"Demo control hook failed for {action}: HTTP {resp.status_code}"
            )
        return self._json_object(resp, action)

    def _append_journal(
        self,
        *,
        action: str,
        target: str,
        parameters: str,
        result: str,
        ok: bool,
        recorded_at: str,
        ledger_journal_ref: str | None,
        ledger_tx_id: str | None = None,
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
                ledger_tx_id=ledger_tx_id,
            )
        )

    def _clock_journal_ref(self, data: dict[str, Any], tx_id: str) -> tuple[str, str | None]:
        """Return ``(visible ref, tx id for the disclosure)``.

        The visible ref is the checkpoint the hook reported, as a ledger block
        number. The tx id is not invented and is not folded into that label.
        Without a checkpoint there is no block number, so the tx id is the
        whole reference.
        """
        checkpoint = data.get("checkpoint_seq")
        if checkpoint is None:
            return tx_id, None
        sequence = _index_int(checkpoint, "checkpoint_seq")
        return f"Ledger block #{sequence}", tx_id

    def get_snapshot(self) -> ControlSnapshot:
        """Read ``GET /demo/v1/log`` on the sequencer hook listener.

        200 is controls on, 404 is controls off, and 401 is a rejected token.
        A rejected token is not reported as controls off.
        """
        seq_url = self._require_endpoint(
            self._endpoints.sequencer_hook_url, "WWAA_SEQUENCER_HOOK_URL"
        )
        try:
            resp = self._client.get(f"{seq_url}/demo/v1/log", headers=self._hook_headers())
        except httpx.HTTPError as exc:
            raise ControlPortError(f"Could not reach sequencer demo hook: {exc}") from exc

        if resp.status_code == 401:
            raise ControlPortError("control token rejected")
        if resp.status_code == 404:
            # No routes are mounted, so there is no log and no epoch to read.
            controls_enabled = False
        elif resp.status_code >= 400:
            raise ControlPortError(
                f"Sequencer demo hook log failed: HTTP {resp.status_code}"
            )
        else:
            controls_enabled = True
            epoch = _epoch_from_hooks_log(self._json_object(resp, "demo hook log"))
            self._clock = self._clock.model_copy(update={"epoch": epoch})

        return ControlSnapshot(
            controls_enabled=controls_enabled,
            mode_label="Live hooks mode (harness/hooks network)",
            clock=self._clock,
            faults=self._faults,
            exit_drill=self._exit_drill,
            attacks=dict(self._attacks),
            attacks_available=bool(self._endpoints.redteam_url),
            live=True,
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
        """POST ``/demo/v1/clock/advance`` on the sequencer hook listener.

        The Idempotency-Key is ``ctrl-clock-<basis epoch>-<step>``. ``basis_epoch``
        is the epoch the button was rendered against; it defaults to the last
        snapshot this adapter read. A transport error means the commit may
        already have happened: the hook log is re-read, then the error is
        ``outcome unknown``.
        """
        if not isinstance(hours, int) or isinstance(hours, bool) or hours <= 0:
            raise ValueError("hours must be a strictly positive integer; demo clock is forward-only.")
        epoch = self._clock.epoch if basis_epoch is None else basis_epoch
        if isinstance(epoch, bool) or not isinstance(epoch, int) or epoch < 0:
            raise ValueError("basis epoch must be a non-negative integer")
        seq_url = self._require_endpoint(
            self._endpoints.sequencer_hook_url, "WWAA_SEQUENCER_HOOK_URL"
        )
        body: dict[str, Any] = {"hours": hours}
        if reason:
            body["reason"] = reason
        idempotency_key = _clock_idempotency_key(epoch, step=step, hours=hours)
        try:
            resp = self._client.post(
                f"{seq_url}/demo/v1/clock/advance",
                headers={**self._hook_headers(), "Idempotency-Key": idempotency_key},
                json=body,
                timeout=self._clock_timeout,
            )
        except httpx.HTTPError as exc:
            self._refresh_clock_from_log()
            raise ControlPortError("outcome unknown; re-read the hook log") from exc
        data = self._handle_response(resp, action="clock.advance")
        previous_epoch = _index_int(_require(data, "previous_epoch"), "previous_epoch")
        new_epoch = _index_int(_require(data, "new_epoch"), "new_epoch")
        tx_id = _ident(_require(data, "tx_id"), "tx_id")
        if new_epoch < previous_epoch:
            raise ControlPortError("Sequencer hook reported a backwards epoch; refusing.")
        ledger_ref, ledger_tx_id = self._clock_journal_ref(data, tx_id)
        recorded_at = f"epoch {new_epoch}"
        self._clock = self._clock.model_copy(
            update={"epoch": new_epoch, "last_advanced_at": recorded_at}
        )
        self._append_journal(
            action="CLOCK_ADVANCE",
            target="ledger-sequencer",
            parameters=f"hours=+{hours} ({previous_epoch} -> {new_epoch})",
            result=reason or f"Advanced to epoch {new_epoch}",
            ok=True,
            recorded_at=recorded_at,
            ledger_journal_ref=ledger_ref,
            ledger_tx_id=ledger_tx_id,
        )
        return ClockAdvanceResult(
            previous_epoch=previous_epoch,
            current_epoch=new_epoch,
            advanced_hours=hours,
            ledger_journal_ref=ledger_ref,
            recorded_at=recorded_at,
        )

    def _refresh_clock_from_log(self) -> None:
        """Re-read ``GET /demo/v1/log`` after a clock POST whose outcome is unknown.

        A read timeout can arrive after the sequencer has committed. The cached
        epoch follows the log when the re-read succeeds. A failed re-read leaves
        the cache alone; the caller still reports the outcome as unknown.
        """
        seq_url = self._endpoints.sequencer_hook_url
        if not seq_url:
            return
        try:
            resp = self._client.get(f"{seq_url}/demo/v1/log", headers=self._hook_headers())
        except httpx.HTTPError:
            return
        if resp.status_code != 200:
            return
        try:
            epoch = _epoch_from_hooks_log(self._json_object(resp, "demo hook log"))
        except ControlPortError:
            return
        self._clock = self._clock.model_copy(update={"epoch": epoch})

    def inject_drop_ack_once(self, target_node: FaultTarget = "sam-node") -> FaultResult:
        """POST ``/demo/v1/faults`` with ``drop_ack_once`` on the chosen node."""
        if target_node == "sam-node":
            hook_url = self._require_endpoint(self._endpoints.sam_hook_url, "WWAA_SAM_HOOK_URL")
        elif target_node == "alex-node":
            hook_url = self._require_endpoint(self._endpoints.alex_hook_url, "WWAA_ALEX_HOOK_URL")
        else:
            raise ValueError(f"Unsupported fault target node: {target_node!r}")

        resp = self._client.post(
            f"{hook_url}/demo/v1/faults",
            headers=self._mutation_headers("ctrl-fault"),
            json={"fault": "drop_ack_once", "active": True},
        )
        data = self._handle_response(resp, action="faults.drop_ack_once")
        recorded_seq = _require(data, "recorded_seq")
        _index_int(recorded_seq, "recorded_seq")
        node_id = _ident(_require(data, "node_id"), "node_id")
        fault = _ident(_require(data, "fault"), "fault")
        if fault != "drop_ack_once":
            raise ControlPortError(f"Demo hook recorded fault {fault!r}, not drop_ack_once.")
        active = _require(data, "active")
        if not isinstance(active, bool):
            raise ControlPortError("Demo hook field active is not a boolean.")
        recorded_epoch = _require(data, "recorded_epoch")
        _index_int(recorded_epoch, "recorded_epoch")
        ledger_ref = f"{node_id} recorded_seq={recorded_seq}"
        recorded_at = f"epoch {recorded_epoch}"
        detail = (
            f"{fault} on {node_id} active={str(active).lower()} recorded_epoch={recorded_epoch}"
        )
        self._faults = FaultState(
            drop_ack_armed=active,
            drop_ack_target=node_id,
            drop_ack_count=self._faults.drop_ack_count + (1 if active else 0),
            last_note=detail,
        )
        self._append_journal(
            action="FAULT_DROP_ACK_ONCE",
            target=node_id,
            parameters="fault=drop_ack_once active=true",
            result=detail,
            ok=True,
            recorded_at=recorded_at,
            ledger_journal_ref=ledger_ref,
        )
        return FaultResult(
            fault="drop_ack_once",
            target_node=node_id,
            armed=active,
            detail=detail,
            ledger_journal_ref=ledger_ref,
            recorded_at=recorded_at,
        )

    def start_exit_drill(self) -> ExitDrillResult:
        """Ask the sam node to fence and export. That route is not in the hooks contract.

        A 404 is ruling 17 (unknown hook), including when hooks are off and no
        routes are mounted. It is not "controls OFF".
        """
        sam_url = self._require_endpoint(self._endpoints.sam_hook_url, "WWAA_SAM_HOOK_URL")
        resp = self._client.post(
            f"{sam_url}/demo/v1/drills/exit",
            headers=self._mutation_headers("ctrl-exit"),
            json={"action": "fence_and_export"},
        )
        if resp.status_code == 404:
            raise ControlPortError("exit drill hook not available")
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
        """POST ``/v1/redteam/{attack_id}`` to ``redteam-actor`` on the harness network."""
        if attack_id not in ATTACK_SPECS:
            raise ValueError(f"Unknown attack id: {attack_id!r}")
        if not self.get_snapshot().controls_enabled:
            raise ControlDisabledError("Demo controls are off.")
        rt_url = self._require_endpoint(self._endpoints.redteam_url, "WWAA_REDTEAM_URL")
        spec = ATTACK_SPECS[attack_id]
        ledger_ref = None
        try:
            # A drill can span several signed blocks. Do not repeat a POST on timeout.
            resp = self._client.post(
                f"{rt_url}/v1/redteam/{attack_id}",
                headers=self._mutation_headers(f"drill-{attack_id}"),
                timeout=clock_post_timeout(max(self._clock_timeout.read or 0, 180)),
            )
            resp.raise_for_status()
            evidence = _DrillEvidence.model_validate_json(resp.content)
            if evidence.attack_id not in {None, attack_id}:
                raise ControlPortError("Response belongs to a different drill.")
            ledger_ref = evidence.ledger_journal_ref
            result = AttackResult(
                attack_id=attack_id, expected_outcome=spec.expected_outcome,
                **evidence.model_dump(exclude={"attack_id", "ledger_journal_ref"}),
            )
        except (httpx.HTTPError, ValidationError, ControlPortError) as exc:
            # Replace an earlier PASS with an explicit missing result. Never expose
            # the actor URL, response content or credentials in an error message.
            if isinstance(exc, httpx.HTTPStatusError):
                detail = f"The drill service returned HTTP {exc.response.status_code}."
            elif isinstance(exc, httpx.HTTPError):
                detail = "The drill service did not respond. Check the run before trying again."
            else:
                detail = "The drill service returned incomplete or mismatched evidence."
            result = AttackResult(
                attack_id=attack_id, expected_outcome=spec.expected_outcome,
                status="unavailable", verdict="NO RESULT", observed_outcome=detail,
            )
        self._attacks[attack_id] = result
        self._append_journal(
            action=f"ATTACK_{spec.code}",
            target="redteam-actor",
            parameters=f"attack_id={attack_id}",
            result=f"{result.status.upper()} ({result.verdict})",
            ok=result.status == "passed",
            recorded_at=result.ran_at or f"epoch {self._clock.epoch}",
            ledger_journal_ref=ledger_ref,
        )
        return result

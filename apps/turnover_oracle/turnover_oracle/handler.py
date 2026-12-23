"""Module publication workflow and consultation event-feed handler loop.

Two responsibilities:
1. `publish_module_to_node(port, operation_key)`: submits Maya's unsigned
   SPINE-BOM draft, unsigned module rights terms draft, and unsigned
   `PUBLISH` DraftIntent to `maya-node` through the data port.
2. `ConsultationHandlerLoop`: long-polls `maya-node`'s event feed
   (`GET /agent/v1/events` via `EventPoller`) for `request.evaluation` events,
   checks deadlines (never auto-accepting a missed deadline), runs the pure
   deterministic predicate `evaluate_turnover_predicate`, and submits the
   UNSIGNED `ATTEST` DraftIntent carrying `in_reply_to` back to `maya-node`.

Neither workflow ever hashes, signs, canonicalises, or touches money maths.
"""

from __future__ import annotations

import asyncio
import logging
import time
from dataclasses import dataclass
from threading import Lock

from pydantic import ValidationError

from turnover_oracle.fixtures import default_bom_contributors
from turnover_oracle.models import (
    AgentEvent,
    BomDraftReceipt,
    BomLimits,
    DraftSubmissionResult,
    NodePortError,
    TermsDraftReceipt,
    UnsignedBomDraft,
    UnsignedDraftIntent,
    UnsignedTermsDraft,
)
from turnover_oracle.port import PublisherDataPort
from turnover_oracle.predicate import (
    MODULE_ADDRESS,
    MODULE_TITLE,
    PREDICATE_VERSION,
    TelemetrySummary,
    TurnoverInvariants,
    UnsignedPredicateResult,
    evaluate_turnover_predicate,
)

_log = logging.getLogger(__name__)

# The same event is tried this often before the loop goes on without it.
_MAX_ATTEMPTS = 10
# While the node is busy or out of reach, the event gets at least this long.
_PATIENCE_SECONDS = 120.0


def _is_temporary(error: Exception) -> bool:
    # The idempotency key makes it safe to repeat an answer with an unknown outcome.
    return isinstance(error, NodePortError) and (
        error.retryable or error.code == "OUTCOME_UNKNOWN" or (error.status_code or 0) >= 500
    )


def _reason(error: Exception) -> str:
    return error.message if isinstance(error, NodePortError) else f"Unexpected {type(error).__name__}."


@dataclass(frozen=True)
class PublishOutcome:
    """Result of submitting Maya's unsigned module record and BOM to the node."""

    bom_receipt: BomDraftReceipt
    terms_receipt: TermsDraftReceipt
    draft_result: DraftSubmissionResult


@dataclass(frozen=True)
class HandledConsultation:
    """Audit record of one consultation request processed by the handler loop."""

    event_id: str
    request_operation_id: str | None
    predicate_result: UnsignedPredicateResult | None
    submission: DraftSubmissionResult | None
    error: str | None = None


def build_module_bom_draft() -> UnsignedBomDraft:
    """Build Maya's unsigned SPINE-BOM draft declaring the two upstream contributors."""
    return UnsignedBomDraft(
        bom_id="bom-pub-v1",
        bom_revision=1,
        module_address=MODULE_ADDRESS,
        module_title=MODULE_TITLE,
        predicate_version=PREDICATE_VERSION,
        limits=BomLimits(max_depth=1, max_nodes=2, max_edges=2, cycle_rule="REJECT"),
        contributors=default_bom_contributors(),
        completeness_label="COMPLETE_FOR_DECLARED_CLOSURE",
        publisher_share_bp="7000",
        upstream_pool_share_bp="2800",
        commons_share_bp="200",
        cascade="NONE",
    )


def build_module_terms_draft(
    *,
    bom_revision_digest: str,
    royalty_policy_digest: str | None,
) -> UnsignedTermsDraft:
    """Build Maya's unsigned WWAP-RIGHTS terms draft for `POST /terms-drafts`.

    All domain vocabulary stays strictly inside `app_terms`; `protocol_terms`
    carries only generic asset/fee/digest fields.
    """
    return UnsignedTermsDraft(
        protocol_terms={
            "fee_asset_id": "knc:fixture:wwaa-poc",
            "fee_exponent": 6,
            "fee_amount": "10000000",
            "bom_revision_digest": bom_revision_digest,
            "royalty_policy_digest": royalty_policy_digest,
        },
        app_schema_cid=None,
        app_terms={
            "module_title": MODULE_TITLE,
            "module_address": MODULE_ADDRESS,
            "predicate_version": PREDICATE_VERSION,
            "invariants": TurnoverInvariants().model_dump(mode="json"),
            "rights_catalogue": {
                "CONSULT_EXECUTE": "ALLOW",
                "AI_TRAINING": "DENY",
                "REDISTRIBUTE": "DENY",
            },
            "privacy_policy": "Summary decibel and HVAC readings only; raw audio forbidden.",
        },
    )


def publish_module_to_node(
    port: PublisherDataPort,
    *,
    operation_key: str,
) -> PublishOutcome:
    """Submit Maya's unsigned SPINE-BOM, rights terms and module offer draft to the node."""
    if not operation_key.strip():
        raise ValueError("operation_key must not be empty")

    bom_draft = build_module_bom_draft()
    bom_receipt = port.submit_bom_draft(
        bom_draft,
        idempotency_key=f"{operation_key}:bom",
    )

    terms_draft = build_module_terms_draft(
        bom_revision_digest=bom_receipt.bom_revision_digest,
        royalty_policy_digest=bom_receipt.royalty_policy_digest,
    )
    terms_receipt = port.submit_terms_draft(
        terms_draft,
        idempotency_key=f"{operation_key}:terms",
    )

    offer_draft = UnsignedDraftIntent(
        suggested_action="PUBLISH",
        purpose="rights:publish",
        data_scope=("rights:catalogue",),
        term_cid=terms_receipt.term_cid,
        bom_revision_digest=bom_receipt.bom_revision_digest,
        app_terms={
            "module_title": MODULE_TITLE,
            "module_address": MODULE_ADDRESS,
            "predicate_version": PREDICATE_VERSION,
            "invariants": TurnoverInvariants().model_dump(mode="json"),
            "rights_catalogue": {
                "CONSULT_EXECUTE": "ALLOW",
                "AI_TRAINING": "DENY",
                "REDISTRIBUTE": "DENY",
            },
        },
    )
    draft_result = port.submit_draft(
        offer_draft,
        idempotency_key=f"{operation_key}:publish",
    )
    return PublishOutcome(
        bom_receipt=bom_receipt,
        terms_receipt=terms_receipt,
        draft_result=draft_result,
    )


def _is_deadline_missed(deadline: str | None, watermark: str) -> bool:
    """Return True if an epoch-integer deadline has already passed at `watermark`.

    Deadlines and watermarks are protocol epoch counters (not money amounts).
    A missed deadline never auto-accepts an inbound consultation request.
    """
    if not deadline or not deadline.isascii() or not deadline.isdigit():
        return False
    if not watermark.isascii() or not watermark.isdigit():
        return False
    return int(watermark) > int(deadline)


class ConsultationHandlerLoop:
    """Long-polls Maya's node event feed for consultation requests and submits unsigned results.

    Follows Reference C3 §2 and PLAN.md Control Flow rule 5: the node never calls
    the app; the app polls `GET /agent/v1/events` (`read` capability) through
    `EventPoller` and answers each `request.evaluation` event with an unsigned
    `ATTEST` DraftIntent carrying `in_reply_to`.
    """

    def __init__(self, port: PublisherDataPort, *, initial_cursor: str | None = None) -> None:
        self._port = port
        self._cursor: str | None = initial_cursor
        self._handled: list[HandledConsultation] = []
        self._last_error: str | None = None
        self._poll_lock = Lock()
        self._failing: tuple[str, int, float] = ("", 0, 0.0)

    @property
    def cursor(self) -> str | None:
        """Current durable event-feed cursor."""
        return self._cursor

    @property
    def last_error(self) -> str | None:
        """Most recent transient polling error, if any."""
        return self._last_error

    @property
    def handled_history(self) -> tuple[HandledConsultation, ...]:
        """All consultation events handled by this loop instance."""
        return tuple(self._handled)

    def handle_event(self, event: AgentEvent) -> HandledConsultation:
        """Evaluate one `request.evaluation` event and submit its unsigned result draft."""
        principal = self._port.get_principal()
        if _is_deadline_missed(event.deadline, principal.watermark):
            record = HandledConsultation(
                event_id=event.event_id,
                request_operation_id=event.operation_id,
                predicate_result=None,
                submission=None,
                error=(
                    f"Evaluation request deadline {event.deadline} missed at watermark "
                    f"{principal.watermark}; declined without auto-accept"
                ),
            )
            self._handled.append(record)
            return record

        raw_telemetry = event.payload.get("telemetry")
        if not isinstance(raw_telemetry, dict):
            record = HandledConsultation(
                event_id=event.event_id,
                request_operation_id=event.operation_id,
                predicate_result=None,
                submission=None,
                error="Missing or invalid 'telemetry' object in evaluation request payload",
            )
            self._handled.append(record)
            return record

        try:
            summary = TelemetrySummary.model_validate(raw_telemetry)
        except ValidationError as exc:
            record = HandledConsultation(
                event_id=event.event_id,
                request_operation_id=event.operation_id,
                predicate_result=None,
                submission=None,
                error=f"Telemetry validation failed: {exc.errors()[0]['msg']}",
            )
            self._handled.append(record)
            return record

        predicate_result = evaluate_turnover_predicate(summary)
        snapshot = self._port.get_module_snapshot()
        in_reply_to = event.episode_id or event.operation_id
        req_ref = event.operation_id or event.event_id

        draft = UnsignedDraftIntent(
            suggested_action="ATTEST",
            purpose="rights:attest",
            data_scope=("rights:result",),
            recipient_authority_id=event.counterparty_authority_id,
            expires_at=event.deadline,
            term_cid=event.term_cid or snapshot.term_cid,
            in_reply_to=in_reply_to,
            bom_revision_digest=snapshot.bom.bom_revision_digest if snapshot.bom else None,
            app_terms={
                "predicate_result": predicate_result.model_dump(mode="json"),
                "utilization_event_id": event.payload.get("utilization_event_id"),
                "counterparty_authority_id": event.counterparty_authority_id,
                "counterparty_label": event.counterparty_label,
                "note": event.payload.get("note", ""),
            },
        )
        submission = self._port.submit_draft(
            draft,
            idempotency_key=f"eval-result:{req_ref}:{event.event_id}",
        )
        record = HandledConsultation(
            event_id=event.event_id,
            request_operation_id=event.operation_id,
            predicate_result=predicate_result,
            submission=submission,
            error=None,
        )
        self._handled.append(record)
        return record

    def process_once(self, *, wait_seconds: int = 0) -> list[HandledConsultation]:
        """Poll the event feed once and handle all `request.evaluation` events returned."""
        # Manual polls and the background loop must not process the same cursor.
        with self._poll_lock:
            return self._poll_and_submit(wait_seconds)

    def _poll_and_submit(self, wait_seconds: int) -> list[HandledConsultation]:
        batch = self._port.poll_events(
            cursor=self._cursor,
            wait_seconds=wait_seconds,
            kinds=("request.evaluation", "receipt.final", "operation.updated"),
        )
        self._last_error = None
        results: list[HandledConsultation] = []
        for event in batch.events:
            if event.kind == "request.evaluation":
                results.append(self._handle_or_park(event))
            # An event that failed is not passed, so the next poll starts with it.
            self._cursor = str(event.seq)
        self._cursor = batch.next_cursor
        return results

    def _handle_or_park(self, event: AgentEvent) -> HandledConsultation:
        """Handle one event, and give up on it after repeated failures so that later ones are answered."""
        try:
            return self.handle_event(event)
        except Exception as exc:
            now = time.monotonic()
            event_id, failures, since = self._failing
            if event_id != event.event_id:
                failures, since = 0, now
            failures += 1
            self._failing = (event.event_id, failures, since)
            if failures < _MAX_ATTEMPTS or (_is_temporary(exc) and now - since < _PATIENCE_SECONDS):
                raise
            _log.warning("evaluation request %s was not answered after %d attempts", event.event_id, failures)
            record = HandledConsultation(
                event_id=event.event_id,
                request_operation_id=event.operation_id,
                predicate_result=None,
                submission=None,
                error=f"Not answered after {failures} attempts. {_reason(exc)}",
            )
            self._handled.append(record)
            return record

    async def run_forever(
        self,
        *,
        stop_event: asyncio.Event | None = None,
        poll_interval_seconds: float = 2.0,
        poll_wait_seconds: int = 0,
    ) -> None:
        """Continuously long-poll the node event feed until cancelled or `stop_event` is set."""
        while stop_event is None or not stop_event.is_set():
            try:
                await asyncio.to_thread(self.process_once, wait_seconds=poll_wait_seconds)
            except Exception as exc:
                # The failed event comes first in the next poll. The loop must outlive it.
                if not isinstance(exc, NodePortError):
                    _log.exception("event polling failed")
                self._last_error = _reason(exc)
            if stop_event is not None:
                try:
                    await asyncio.wait_for(stop_event.wait(), timeout=poll_interval_seconds)
                except TimeoutError:
                    continue
            else:
                await asyncio.sleep(poll_interval_seconds)

"""Module publication workflow and consultation event-feed handler loop.

Two responsibilities:
1. `publish_module_to_node(port, operation_key)`: submits Maya's unsigned
   SPINE-BOM draft, unsigned module rights terms draft, and unsigned
   `OFFER_PUBLISH` DraftIntent to `maya-node` through the data port.
2. `ConsultationHandlerLoop`: polls `maya-node`'s event feed (`GET /agent/v1/events`)
   for `request.evaluation` events, runs the pure deterministic predicate
   `evaluate_turnover_predicate`, and submits the UNSIGNED `RESULT_SUBMIT`
   DraftIntent back to `maya-node` for signing as a `completion.attestation`.

Neither workflow ever hashes, signs, canonicalises, or touches money maths.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass

from pydantic import ValidationError

from turnover_oracle.fixtures import FIXTURE_APP_SCHEMA_CID, default_bom_contributors
from turnover_oracle.models import (
    AgentEvent,
    BomDraftReceipt,
    BomLimits,
    DraftSubmissionResult,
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
    UnsignedPredicateResult,
    evaluate_turnover_predicate,
)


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
    request_operation_id: str
    predicate_result: UnsignedPredicateResult | None
    submission: DraftSubmissionResult | None
    error: str | None = None


def build_module_bom_draft() -> UnsignedBomDraft:
    """Build Maya's unsigned SPINE-BOM draft declaring the two upstream contributors."""
    return UnsignedBomDraft(
        bom_id="bom-maya-turnover-verifier",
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


def build_module_terms_draft(*, bom_revision_digest: str, royalty_policy_digest: str) -> UnsignedTermsDraft:
    """Build Maya's unsigned WWAP-RIGHTS terms draft for `POST /terms-drafts`."""
    return UnsignedTermsDraft(
        protocol_terms={
            "fee_asset_id": "knc:fixture:wwaa-poc",
            "fee_exponent": 6,
            "fee_amount": "10000000",
            "rights_catalogue": {
                "CONSULT_EXECUTE": "ALLOW",
                "AI_TRAINING": "DENY",
                "REDISTRIBUTE": "DENY",
            },
            "bom_revision_digest": bom_revision_digest,
            "royalty_policy_digest": royalty_policy_digest,
            "royalty_split_bp": {
                "publisher": "7000",
                "upstream_pool": "2800",
                "commons_reserve": "200",
            },
            "upstream_weights_bp": {
                "acoustic_lab": "6000",
                "hvac_coop": "4000",
            },
            "cascade": "NONE",
        },
        app_schema_cid=FIXTURE_APP_SCHEMA_CID,
        app_terms={
            "module_title": MODULE_TITLE,
            "module_address": MODULE_ADDRESS,
            "predicate_version": PREDICATE_VERSION,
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
        suggested_action="OFFER_PUBLISH",
        purpose="rights:module.publish",
        data_scope=("rights:catalogue", "spine:bom.declared"),
        term_cid=terms_receipt.term_cid,
        bom_revision_digest=bom_receipt.bom_revision_digest,
        app_terms={
            "module_title": MODULE_TITLE,
            "module_address": MODULE_ADDRESS,
            "predicate_version": PREDICATE_VERSION,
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


class ConsultationHandlerLoop:
    """Polls Maya's node event feed for consultation requests and submits unsigned results.

    Follows Reference C3 §2 and PLAN.md Control Flow rule 5: the node never calls
    the app; the app polls `GET /agent/v1/events` (`read` capability) and answers
    each `request.evaluation` event with an unsigned `RESULT_SUBMIT` DraftIntent.
    """

    def __init__(self, port: PublisherDataPort, *, initial_cursor: str | None = None) -> None:
        self._port = port
        self._cursor: str | None = initial_cursor
        self._handled: list[HandledConsultation] = []

    @property
    def cursor(self) -> str | None:
        """Current durable event-feed cursor."""
        return self._cursor

    @property
    def handled_history(self) -> tuple[HandledConsultation, ...]:
        """All consultation events handled by this loop instance."""
        return tuple(self._handled)

    def handle_event(self, event: AgentEvent) -> HandledConsultation:
        """Evaluate one `request.evaluation` event and submit its unsigned result draft."""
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

        draft = UnsignedDraftIntent(
            suggested_action="RESULT_SUBMIT",
            purpose="rights:module.consultation_result",
            data_scope=("commerce:completion.result",),
            term_cid=event.term_cid or snapshot.term_cid,
            in_reply_to=event.operation_id,
            bom_revision_digest=snapshot.bom.bom_revision_digest,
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
            idempotency_key=f"eval-result:{event.operation_id}:{event.event_id}",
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
        batch = self._port.poll_events(
            cursor=self._cursor,
            wait_seconds=wait_seconds,
            kinds=("request.evaluation",),
        )
        results: list[HandledConsultation] = []
        for event in batch.events:
            if event.kind != "request.evaluation":
                continue
            results.append(self.handle_event(event))
        self._cursor = batch.next_cursor
        return results

    async def run_forever(
        self,
        *,
        stop_event: asyncio.Event | None = None,
        poll_interval_seconds: float = 2.0,
    ) -> None:
        """Continuously poll the node event feed until cancelled or `stop_event` is set."""
        while stop_event is None or not stop_event.is_set():
            await asyncio.to_thread(self.process_once, wait_seconds=0)
            if stop_event is not None:
                try:
                    await asyncio.wait_for(stop_event.wait(), timeout=poll_interval_seconds)
                except TimeoutError:
                    continue
            else:
                await asyncio.sleep(poll_interval_seconds)

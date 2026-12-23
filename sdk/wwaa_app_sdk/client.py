"""High-level hand-written Local Agent API v1 client.

Wraps the generated ``GeneratedApi`` with bearer-token authentication,
``httpx.Client`` lifecycle management, typed problem+json error decoding, and
an ``EventPoller`` helper.

A failed read raises the ``httpx`` transport error. A failed write raises
``NodeUnreachable`` when it was never sent, and ``OutcomeUnknown`` when it was
sent and no usable answer came back. Performs no hashing, signing, canonicalisation, or
arithmetic on amounts (boundary rule 4).
"""

from __future__ import annotations

from collections.abc import Sequence
from functools import partial
from types import TracebackType
from typing import Any, Literal, NamedTuple

import httpx

from wwaa_app_sdk.api import OPERATIONS, GeneratedApi
from wwaa_app_sdk.errors import error_from_response
from wwaa_app_sdk.models import (
    AgentEvent,
    AllocationResponse,
    ApprovalHandoff,
    AppSchemaRegisterRequest,
    AppSchemaRegisterResponse,
    BalancesResponse,
    BomDraftRequest,
    BomResponse,
    BundleExportRequest,
    BundleImportRequest,
    BundleImportsListResponse,
    BundleResponse,
    DraftDecisionResponse,
    DraftIntentRequest,
    EarningsResponse,
    EpisodeIngestRequest,
    EpisodeIngestResponse,
    EventFeedResponse,
    EventKind,
    HealthResponse,
    HoldsResponse,
    MandateRequestInput,
    MandateRequestResponse,
    MetaResponse,
    OperationResponse,
    OperationsListResponse,
    PeersResponse,
    PinnedTermsResponse,
    PrincipalResponse,
    PromotionProposalRequest,
    PromotionProposalResponse,
    ReconcileRequest,
    RedeliverRequest,
    RoyaltyPolicyResponse,
    SealedCreateRequest,
    SealedCreateResponse,
    SealedOpenRequest,
    SealedOpenResponse,
    SpineQueryResponse,
    SpineRevisionView,
    Stage,
    TermsDraftRequest,
)
from wwaa_app_sdk.poller import EventPoller

_DEFAULT_TIMEOUT_SECONDS = 30.0
_LARGEST_EVENT_PAGE = 200


class EventHistory(NamedTuple):
    """Events read in one pass. ``complete`` is False when more events remain after ``next_cursor``."""

    events: list[AgentEvent]
    next_cursor: str | None
    complete: bool


class AgentClient:
    """Synchronous HTTP client for an owner's Local Agent API v1 listener.

    ``http_client`` lets several users share connections. It is not changed and
    not closed. The token goes only to ``base_url``, whatever address, headers,
    credentials or redirect setting the supplied client has.
    """

    def __init__(
        self,
        base_url: str,
        token: str,
        *,
        timeout: Any = httpx.USE_CLIENT_DEFAULT,
        transport: httpx.BaseTransport | None = None,
        http_client: httpx.Client | None = None,
    ) -> None:
        if not base_url or not base_url.strip():
            raise ValueError("base_url must be a non-empty URL")
        address = httpx.URL(base_url.strip())
        if address.scheme not in {"http", "https"} or not address.host:
            raise ValueError("base_url must be a full address that starts with http:// or https://")
        if not token or not token.strip():
            raise ValueError("token must be a non-empty bearer token")
        if http_client is not None and transport is not None:
            raise ValueError("give either transport or http_client, not both")
        self._base_url = base_url.strip().rstrip("/")
        self._owns_client = http_client is None
        if http_client is None:
            own_timeout = _DEFAULT_TIMEOUT_SECONDS if timeout is httpx.USE_CLIENT_DEFAULT else timeout
            http_client = httpx.Client(timeout=own_timeout, transport=transport)
        self._http = http_client
        secret = token.strip()
        self.api = GeneratedApi(
            http_client,
            partial(error_from_response, secret=secret),
            base_url=self._base_url,
            headers={
                "Authorization": f"Bearer {secret}",
                "Accept": "application/json, application/problem+json",
            },
            timeout=timeout,
        )

    def __repr__(self) -> str:
        return f"AgentClient(base_url={self._base_url!r}, token='<redacted>')"

    def close(self) -> None:
        """Close the underlying ``httpx.Client`` if owned by this instance."""
        if self._owns_client:
            self._http.close()

    def __enter__(self) -> AgentClient:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.close()

    def poller(
        self,
        *,
        wait_ms: int = 5000,
        limit: int = 50,
        kinds: Sequence[EventKind] | None = None,
    ) -> EventPoller:
        """Return an ``EventPoller`` bound to this client."""
        return EventPoller(self, wait_ms=wait_ms, limit=limit, kinds=kinds)

    def get_health(self) -> HealthResponse:
        """Check node health and current watermark."""
        return self.api.get_health()

    def get_meta(self) -> MetaResponse:
        """Read API version, OpenAPI digest, action kinds and caller capabilities."""
        return self.api.get_meta()

    def get_principal(self) -> PrincipalResponse:
        """Read account policy epoch, active mandates and budget breakdowns."""
        return self.api.get_principal()

    def list_peers(self) -> PeersResponse:
        """Read genesis owner accounts that have a node, excluding this account."""
        return self.api.list_peers()

    def get_balances(self) -> BalancesResponse:
        """Read balances as reported by the owner's node (rule 15)."""
        return self.api.get_balances()

    def get_earnings(self) -> EarningsResponse:
        """Read cumulative per-payee credits across settled allocations."""
        return self.api.get_earnings()

    def list_holds(self) -> HoldsResponse:
        """Read holds as reported by the owner's node (rule 15)."""
        return self.api.list_holds()

    def request_mandate(
        self,
        body: MandateRequestInput,
        *,
        idempotency_key: str,
    ) -> MandateRequestResponse:
        """Request a new mandate; returns an owner-console hand-off link."""
        return self.api.request_mandate(body, idempotency_key=idempotency_key)

    def register_app_schema(
        self,
        body: AppSchemaRegisterRequest,
        *,
        idempotency_key: str,
    ) -> AppSchemaRegisterResponse:
        """Register an app JSON Schema; the node returns its ``app_schema_cid``."""
        return self.api.register_app_schema(body, idempotency_key=idempotency_key)

    def submit_terms_draft(
        self,
        body: TermsDraftRequest,
        *,
        idempotency_key: str,
    ) -> PinnedTermsResponse:
        """Submit an unsigned terms draft; the node canonicalises, hashes and signs it."""
        return self.api.submit_terms_draft(body, idempotency_key=idempotency_key)

    def get_terms(self, term_cid: str) -> PinnedTermsResponse:
        """Read pinned terms by ``term_cid``."""
        return self.api.get_terms(term_cid)

    def submit_draft(
        self,
        body: DraftIntentRequest,
        *,
        idempotency_key: str,
    ) -> DraftDecisionResponse:
        """Submit an unsigned ``DraftIntent`` to the node's deterministic gate."""
        return self.api.submit_draft(body, idempotency_key=idempotency_key)

    def submit_draft_raw(
        self,
        body: bytes,
        *,
        idempotency_key: str,
    ) -> DraftDecisionResponse:
        """Forward raw proposal bytes verbatim to ``POST /agent/v1/drafts``.

        Does not parse, canonicalise, or alter ``body`` so the node's strict
        parser is what refuses malformed, duplicate-key, or float-bearing
        AI-proposer payloads.
        """
        return self.submit_raw_draft(body, idempotency_key=idempotency_key)

    def submit_raw_draft(
        self,
        body: bytes,
        *,
        content_type: str = "application/json",
        idempotency_key: str | None = None,
    ) -> DraftDecisionResponse:
        """POST ``body`` to ``/agent/v1/drafts`` without parsing or validating it.

        ``content_type`` is sent as ``Content-Type``. ``Idempotency-Key`` is sent
        only when ``idempotency_key`` is given. The node's strict parser is what
        refuses malformed bytes. A 200 or 202 body is a ``DraftDecisionResponse``;
        any other status raises the problem mapped by ``error_from_response``.
        """
        if not isinstance(body, (bytes, bytearray)):
            raise TypeError("body must be bytes")
        headers = {"Content-Type": content_type}
        if idempotency_key is not None:
            headers["Idempotency-Key"] = idempotency_key
        method, path, _capability = OPERATIONS["submit_draft"]
        return self.api._send(
            "submit_draft",
            DraftDecisionResponse,
            method,
            path,
            expected_statuses=(200, 202),
            headers=headers,
            content=bytes(body),
        )

    def list_operations(
        self,
        *,
        stage: Stage | None = None,
        limit: int = 50,
    ) -> OperationsListResponse:
        """List operations known to the owner's node."""
        return self.api.list_operations(stage=stage, limit=limit)

    def get_operation(self, operation_id: str) -> OperationResponse:
        """Read one operation, its stage, exposure and receipts."""
        return self.api.get_operation(operation_id)

    def reconcile_operation(
        self,
        operation_id: str,
        *,
        idempotency_key: str,
        note: str | None = None,
    ) -> OperationResponse:
        """Ask the node for the recorded outcome of an ``UNKNOWN`` operation.

        This is a status query. It never signs and never sends the request
        again, so the operation stays ``UNKNOWN`` until an outcome is recorded.
        """
        return self.api.reconcile_operation(
            operation_id,
            ReconcileRequest(note=note),
            idempotency_key=idempotency_key,
        )

    def redeliver_operation(
        self,
        operation_id: str,
        *,
        intent_digest: str,
        confirm_execute: bool,
        idempotency_key: str,
    ) -> OperationResponse:
        """Send the stored signed bytes of an ``UNKNOWN`` operation again. This may be its first execution.

        Call this only when the owner still wants the action. ``intent_digest``
        is the ``action_intent_digest`` of the operation the owner looked at,
        and ``confirm_execute`` must be True. The operation id does not change,
        so a payment is applied once at most. The node refuses when the
        authority behind the stored bytes has ended. Use a new
        ``idempotency_key`` for each new attempt.
        """
        if confirm_execute is not True:
            raise ValueError("confirm_execute must be True: this call may carry out the operation")
        return self.api.redeliver_operation(
            operation_id,
            RedeliverRequest(intent_digest=intent_digest, confirm_execute=True),
            idempotency_key=idempotency_key,
        )

    def get_approval(self, approval_request_digest: str) -> ApprovalHandoff:
        """Read an owner-console hand-off link and its approval status."""
        return self.api.get_approval(approval_request_digest)

    def get_events(
        self,
        *,
        cursor: str | None = None,
        wait_ms: int = 0,
        limit: int = 50,
        kinds: list[EventKind] | None = None,
    ) -> EventFeedResponse:
        """Read one page of the durable-cursor event feed, waiting up to ``wait_ms`` for a first event."""
        return self.api.get_events(cursor=cursor, wait_ms=wait_ms, limit=limit, kinds=kinds)

    def read_events(
        self,
        *,
        cursor: str | None = None,
        kinds: list[EventKind] | None = None,
        max_events: int = 10_000,
    ) -> EventHistory:
        """Read every event after ``cursor`` that the node holds now, page by page.

        Reading stops after ``max_events``. ``complete`` is then False, and the
        caller must say so or go on from ``next_cursor``.
        """
        events: list[AgentEvent] = []
        while len(events) < max_events:
            size = min(_LARGEST_EVENT_PAGE, max_events - len(events))
            page = self.get_events(cursor=cursor, limit=size, kinds=kinds)
            events.extend(page.events)
            moved = page.next_cursor != cursor
            cursor = page.next_cursor
            if not page.has_more:
                return EventHistory(events, cursor, True)
            if not moved:
                break
        return EventHistory(events, cursor, False)

    def ingest_episode(
        self,
        body: EpisodeIngestRequest,
        *,
        idempotency_key: str,
    ) -> EpisodeIngestResponse:
        """Ingest external material as a captured, unpromoted SPINE Episode."""
        return self.api.ingest_episode(body, idempotency_key=idempotency_key)

    def request_promotion(
        self,
        body: PromotionProposalRequest,
        *,
        idempotency_key: str,
    ) -> PromotionProposalResponse:
        """Submit a SPINE promotion proposal (commit is never exposed to apps)."""
        return self.api.request_promotion(body, idempotency_key=idempotency_key)

    def get_promotion_proposal(self, proposal_id: str) -> PromotionProposalResponse:
        """Read a SPINE promotion proposal's current status and hand-off link."""
        return self.api.get_promotion_proposal(proposal_id)

    def query_spine(
        self,
        *,
        spine_class: Literal["STATE", "PROCEDURES", "INVARIANTS", "NOTES", "EPISODES"] | None = None,
        object_id: str | None = None,
        status: Literal[
            "CAPTURED",
            "EVALUATED",
            "PROMOTED",
            "REJECTED",
            "WITHDRAWN",
            "STALE",
            "GENESIS_SEEDED",
        ]
        | None = None,
        as_of_valid: str | None = None,
        as_of_observed: str | None = None,
        as_of_recorded: str | None = None,
        limit: int = 50,
    ) -> SpineQueryResponse:
        """Query SPINE revisions across the five classes and time axes."""
        return self.api.query_spine(
            spine_class=spine_class,
            object_id=object_id,
            status=status,
            as_of_valid=as_of_valid,
            as_of_observed=as_of_observed,
            as_of_recorded=as_of_recorded,
            limit=limit,
        )

    def get_spine_revision(self, revision_digest: str) -> SpineRevisionView:
        """Read one immutable SPINE revision by digest."""
        return self.api.get_spine_revision(revision_digest)

    def submit_bom_draft(
        self,
        body: BomDraftRequest,
        *,
        idempotency_key: str,
    ) -> BomResponse:
        """Submit an unsigned SPINE-BOM draft to the node."""
        return self.api.submit_bom_draft(body, idempotency_key=idempotency_key)

    def get_bom(self, bom_revision_digest: str) -> BomResponse:
        """Read an immutable SPINE-BOM manifest by digest."""
        return self.api.get_bom(bom_revision_digest)

    def create_sealed(
        self,
        body: SealedCreateRequest,
        *,
        idempotency_key: str,
    ) -> SealedCreateResponse:
        """Request broker-checked sealing of opaque plaintext to a recipient."""
        return self.api.create_sealed(body, idempotency_key=idempotency_key)

    def open_sealed(
        self,
        sealed_id: str,
        *,
        purpose: str,
        idempotency_key: str,
    ) -> SealedOpenResponse:
        """Open a sealed delivery addressed to this owner (requires ``sealed.open``)."""
        return self.api.open_sealed(
            sealed_id,
            SealedOpenRequest(purpose=purpose),
            idempotency_key=idempotency_key,
        )

    def request_bundle_export(
        self,
        body: BundleExportRequest,
        *,
        idempotency_key: str,
    ) -> BundleResponse:
        """Request an active-state bundle export (returns ``NEEDS_APPROVAL`` hand-off)."""
        return self.api.request_bundle_export(body, idempotency_key=idempotency_key)

    def request_bundle_import(
        self,
        body: BundleImportRequest,
        *,
        idempotency_key: str,
    ) -> BundleResponse:
        """Request an active-state bundle import from opaque bundle bytes."""
        return self.api.request_bundle_import(body, idempotency_key=idempotency_key)

    def list_bundle_imports(self, *, limit: int = 50) -> BundleImportsListResponse:
        """List active-state bundle import reports held by this node, newest first."""
        return self.api.list_bundle_imports(limit=limit)

    def get_bundle(self, bundle_id: str) -> BundleResponse:
        """Read bundle export/import status and verification report."""
        return self.api.get_bundle(bundle_id)

    def get_royalty_policy(self, royalty_policy_digest: str) -> RoyaltyPolicyResponse:
        """Read a signed royalty policy's basis-point split weights from the node."""
        return self.api.get_royalty_policy(royalty_policy_digest)

    def get_allocation(self, allocation_digest: str) -> AllocationResponse:
        """Read finalised ledger allocation payout legs from the node."""
        return self.api.get_allocation(allocation_digest)


__all__ = ["AgentClient", "EventHistory"]

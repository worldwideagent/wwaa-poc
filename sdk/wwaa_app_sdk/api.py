"""Generated low-level HTTP bindings for the Local Agent API v1.

DO NOT EDIT BY HAND. Regenerate with ``python3 tools/gen_sdk.py``.
Source: ``sdk/wwaa_app_sdk/openapi/local_agent_api.v1.openapi.json``.
Imports only the standard library, httpx and SDK modules.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any, Literal, TypeVar
from urllib.parse import quote

import httpx
from pydantic import BaseModel

from wwaa_app_sdk.errors import NodeUnreachable, OutcomeUnknown, operation_named_in, outcome_is_unclear
from wwaa_app_sdk.models import (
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

OPERATIONS: dict[str, tuple[str, str, str]] = {
    'get_allocation': ('GET', '/agent/v1/allocations/{allocation_digest}', 'read'),
    'register_app_schema': ('POST', '/agent/v1/app-schemas', 'draft'),
    'get_approval': ('GET', '/agent/v1/approvals/{approval_request_digest}', 'read'),
    'get_balances': ('GET', '/agent/v1/balances', 'read'),
    'request_bundle_export': ('POST', '/agent/v1/bundles/export-requests', 'draft'),
    'request_bundle_import': ('POST', '/agent/v1/bundles/import-requests', 'draft'),
    'list_bundle_imports': ('GET', '/agent/v1/bundles/imports', 'read'),
    'get_bundle': ('GET', '/agent/v1/bundles/{bundle_id}', 'read'),
    'submit_draft': ('POST', '/agent/v1/drafts', 'draft'),
    'get_earnings': ('GET', '/agent/v1/earnings', 'read'),
    'get_events': ('GET', '/agent/v1/events', 'read'),
    'get_health': ('GET', '/agent/v1/health', 'read'),
    'list_holds': ('GET', '/agent/v1/holds', 'read'),
    'request_mandate': ('POST', '/agent/v1/mandate-requests', 'draft'),
    'get_meta': ('GET', '/agent/v1/meta', 'read'),
    'list_operations': ('GET', '/agent/v1/operations', 'read'),
    'get_operation': ('GET', '/agent/v1/operations/{operation_id}', 'read'),
    'reconcile_operation': ('POST', '/agent/v1/operations/{operation_id}/reconcile', 'draft'),
    'redeliver_operation': ('POST', '/agent/v1/operations/{operation_id}/redeliver', 'draft'),
    'list_peers': ('GET', '/agent/v1/peers', 'read'),
    'get_principal': ('GET', '/agent/v1/principal', 'read'),
    'get_royalty_policy': ('GET', '/agent/v1/royalty-policies/{royalty_policy_digest}', 'read'),
    'create_sealed': ('POST', '/agent/v1/sealed', 'draft'),
    'open_sealed': ('POST', '/agent/v1/sealed/{sealed_id}/open', 'sealed.open'),
    'submit_bom_draft': ('POST', '/agent/v1/spine/bom-drafts', 'draft'),
    'get_bom': ('GET', '/agent/v1/spine/boms/{bom_revision_digest}', 'read'),
    'ingest_episode': ('POST', '/agent/v1/spine/episodes', 'ingest'),
    'request_promotion': ('POST', '/agent/v1/spine/promotion-proposals', 'draft'),
    'get_promotion_proposal': ('GET', '/agent/v1/spine/promotion-proposals/{proposal_id}', 'read'),
    'query_spine': ('GET', '/agent/v1/spine/query', 'read'),
    'get_spine_revision': ('GET', '/agent/v1/spine/revisions/{revision_digest}', 'read'),
    'submit_terms_draft': ('POST', '/agent/v1/terms-drafts', 'draft'),
    'get_terms': ('GET', '/agent/v1/terms/{term_cid}', 'read'),
}

_Model = TypeVar("_Model", bound=BaseModel)

# The node answers a long poll shortly after ``wait_ms``, so the read may take this much longer.
_LONG_POLL_MARGIN_SECONDS = 5.0

# Every other transport failure can happen after the node has received the request.
_NOT_SENT = (httpx.ConnectError, httpx.ConnectTimeout, httpx.PoolTimeout, httpx.UnsupportedProtocol)


class GeneratedApi:
    """Low-level typed caller for every operationId in Local Agent API v1."""

    def __init__(
        self,
        http_client: httpx.Client,
        error_factory: Callable[[httpx.Response], Exception],
        *,
        base_url: str = "",
        headers: dict[str, str] | None = None,
        timeout: Any = httpx.USE_CLIENT_DEFAULT,
    ) -> None:
        self._http = http_client
        self._error_factory = error_factory
        self._base_url = base_url
        self._headers = httpx.Headers(headers)
        self._timeout = timeout

    def _timeout_for(self, wait_ms: int | None) -> Any:
        if not wait_ms:
            return self._timeout
        given = self._http.timeout if self._timeout is httpx.USE_CLIENT_DEFAULT else httpx.Timeout(self._timeout)
        if given.read is None:
            return given
        read = max(given.read, wait_ms / 1000 + _LONG_POLL_MARGIN_SECONDS)
        return httpx.Timeout(connect=given.connect, read=read, write=given.write, pool=given.pool)

    def _send(
        self,
        operation: str,
        response_model: type[_Model],
        method: str,
        path: str,
        *,
        expected_statuses: tuple[int, ...],
        params: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
        json_body: dict[str, Any] | None = None,
        content: bytes | None = None,
        operation_id: str | None = None,
        wait_ms: int | None = None,
    ) -> _Model:
        """Send one request and return its checked body.

        A write that may have reached the node and has no usable answer raises
        ``OutcomeUnknown``. A read raises the ``httpx`` error unchanged.
        """
        is_write = method != "GET"

        def unknown(why: str, response: httpx.Response | None = None) -> OutcomeUnknown:
            proposal = json_body.get("proposal_id") if json_body else None
            named = operation_named_in(response) if response is not None else None
            return OutcomeUnknown(
                operation=operation,
                why=why,
                status_code=response.status_code if response is not None else 0,
                idempotency_key=(headers or {}).get("Idempotency-Key"),
                proposal_id=proposal if isinstance(proposal, str) else None,
                operation_id=operation_id or named,
            )

        merged = httpx.Headers(self._headers)
        merged.update(headers)
        try:
            response = self._http.request(
                method,
                f"{self._base_url}{path}",
                params=params,
                headers=merged,
                json=json_body,
                content=content,
                timeout=self._timeout_for(wait_ms),
                auth=None,
                follow_redirects=False,
            )
        except httpx.RequestError as exc:
            if not is_write:
                raise
            if isinstance(exc, _NOT_SENT):
                raise NodeUnreachable(operation=operation) from exc
            raise unknown(f"no complete answer ({type(exc).__name__})") from exc
        if response.status_code in expected_statuses:
            try:
                return response_model.model_validate(response.json())
            except ValueError as exc:
                if not is_write:
                    raise
                raise unknown("the answer could not be read", response) from exc
        error = self._error_factory(response)
        if is_write and outcome_is_unclear(response, error):
            why = f"HTTP {response.status_code} without a refusal from the node"
            raise unknown(why, response) from error
        raise error

    def get_allocation(
        self,
        allocation_digest: str,
    ) -> AllocationResponse:
        """Call ``GET /agent/v1/allocations/{allocation_digest}`` (capability: ``read``)."""
        path = '/agent/v1/allocations/{allocation_digest}'.replace('{allocation_digest}', quote(allocation_digest, safe=''))
        query = None
        headers = None
        payload = None
        return self._send(
            'get_allocation',
            AllocationResponse,
            'GET',
            path,
            expected_statuses=(200,),
            params=query,
            headers=headers,
            json_body=payload,
        )

    def register_app_schema(
        self,
        body: AppSchemaRegisterRequest,
        *,
        idempotency_key: str,
    ) -> AppSchemaRegisterResponse:
        """Call ``POST /agent/v1/app-schemas`` (capability: ``draft``)."""
        path = '/agent/v1/app-schemas'
        query = None
        headers = {"Idempotency-Key": idempotency_key}
        payload = body.model_dump(mode="json")
        return self._send(
            'register_app_schema',
            AppSchemaRegisterResponse,
            'POST',
            path,
            expected_statuses=(201,),
            params=query,
            headers=headers,
            json_body=payload,
        )

    def get_approval(
        self,
        approval_request_digest: str,
    ) -> ApprovalHandoff:
        """Call ``GET /agent/v1/approvals/{approval_request_digest}`` (capability: ``read``)."""
        path = '/agent/v1/approvals/{approval_request_digest}'.replace('{approval_request_digest}', quote(approval_request_digest, safe=''))
        query = None
        headers = None
        payload = None
        return self._send(
            'get_approval',
            ApprovalHandoff,
            'GET',
            path,
            expected_statuses=(200,),
            params=query,
            headers=headers,
            json_body=payload,
        )

    def get_balances(
        self,
    ) -> BalancesResponse:
        """Call ``GET /agent/v1/balances`` (capability: ``read``)."""
        path = '/agent/v1/balances'
        query = None
        headers = None
        payload = None
        return self._send(
            'get_balances',
            BalancesResponse,
            'GET',
            path,
            expected_statuses=(200,),
            params=query,
            headers=headers,
            json_body=payload,
        )

    def request_bundle_export(
        self,
        body: BundleExportRequest,
        *,
        idempotency_key: str,
    ) -> BundleResponse:
        """Call ``POST /agent/v1/bundles/export-requests`` (capability: ``draft``)."""
        path = '/agent/v1/bundles/export-requests'
        query = None
        headers = {"Idempotency-Key": idempotency_key}
        payload = body.model_dump(mode="json")
        return self._send(
            'request_bundle_export',
            BundleResponse,
            'POST',
            path,
            expected_statuses=(202,),
            params=query,
            headers=headers,
            json_body=payload,
        )

    def request_bundle_import(
        self,
        body: BundleImportRequest,
        *,
        idempotency_key: str,
    ) -> BundleResponse:
        """Call ``POST /agent/v1/bundles/import-requests`` (capability: ``draft``)."""
        path = '/agent/v1/bundles/import-requests'
        query = None
        headers = {"Idempotency-Key": idempotency_key}
        payload = body.model_dump(mode="json")
        return self._send(
            'request_bundle_import',
            BundleResponse,
            'POST',
            path,
            expected_statuses=(202,),
            params=query,
            headers=headers,
            json_body=payload,
        )

    def list_bundle_imports(
        self,
        *,
        limit: int = 50,
    ) -> BundleImportsListResponse:
        """Call ``GET /agent/v1/bundles/imports`` (capability: ``read``)."""
        path = '/agent/v1/bundles/imports'
        query: dict[str, Any] = {}
        if limit is not None:
            query['limit'] = limit.value if hasattr(limit, 'value') else limit
        headers = None
        payload = None
        return self._send(
            'list_bundle_imports',
            BundleImportsListResponse,
            'GET',
            path,
            expected_statuses=(200,),
            params=query,
            headers=headers,
            json_body=payload,
        )

    def get_bundle(
        self,
        bundle_id: str,
    ) -> BundleResponse:
        """Call ``GET /agent/v1/bundles/{bundle_id}`` (capability: ``read``)."""
        path = '/agent/v1/bundles/{bundle_id}'.replace('{bundle_id}', quote(bundle_id, safe=''))
        query = None
        headers = None
        payload = None
        return self._send(
            'get_bundle',
            BundleResponse,
            'GET',
            path,
            expected_statuses=(200,),
            params=query,
            headers=headers,
            json_body=payload,
        )

    def submit_draft(
        self,
        body: DraftIntentRequest,
        *,
        idempotency_key: str,
    ) -> DraftDecisionResponse:
        """Call ``POST /agent/v1/drafts`` (capability: ``draft``)."""
        path = '/agent/v1/drafts'
        query = None
        headers = {"Idempotency-Key": idempotency_key}
        payload = body.model_dump(mode="json")
        return self._send(
            'submit_draft',
            DraftDecisionResponse,
            'POST',
            path,
            expected_statuses=(200, 202),
            params=query,
            headers=headers,
            json_body=payload,
        )

    def get_earnings(
        self,
    ) -> EarningsResponse:
        """Call ``GET /agent/v1/earnings`` (capability: ``read``)."""
        path = '/agent/v1/earnings'
        query = None
        headers = None
        payload = None
        return self._send(
            'get_earnings',
            EarningsResponse,
            'GET',
            path,
            expected_statuses=(200,),
            params=query,
            headers=headers,
            json_body=payload,
        )

    def get_events(
        self,
        *,
        cursor: str | None = None,
        wait_ms: int = 0,
        limit: int = 50,
        kinds: list[Literal['request.quote', 'request.sealed_delivery', 'request.observation', 'request.evaluation', 'notice.acceptance', 'notice.dispute', 'operation.updated', 'approval.resolved', 'hold.updated', 'receipt.final', 'sealed.received', 'episode.captured', 'spine.status_changed', 'policy.epoch_changed', 'writer.fenced', 'bundle.updated']] | None = None,
    ) -> EventFeedResponse:
        """Call ``GET /agent/v1/events`` (capability: ``read``)."""
        path = '/agent/v1/events'
        query: dict[str, Any] = {}
        if cursor is not None:
            query['cursor'] = cursor.value if hasattr(cursor, 'value') else cursor
        if wait_ms is not None:
            query['wait_ms'] = wait_ms.value if hasattr(wait_ms, 'value') else wait_ms
        if limit is not None:
            query['limit'] = limit.value if hasattr(limit, 'value') else limit
        if kinds is not None:
            query['kinds'] = kinds.value if hasattr(kinds, 'value') else kinds
        headers = None
        payload = None
        return self._send(
            'get_events',
            EventFeedResponse,
            'GET',
            path,
            expected_statuses=(200,),
            params=query,
            headers=headers,
            json_body=payload,
            wait_ms=wait_ms,
        )

    def get_health(
        self,
    ) -> HealthResponse:
        """Call ``GET /agent/v1/health`` (capability: ``read``)."""
        path = '/agent/v1/health'
        query = None
        headers = None
        payload = None
        return self._send(
            'get_health',
            HealthResponse,
            'GET',
            path,
            expected_statuses=(200,),
            params=query,
            headers=headers,
            json_body=payload,
        )

    def list_holds(
        self,
    ) -> HoldsResponse:
        """Call ``GET /agent/v1/holds`` (capability: ``read``)."""
        path = '/agent/v1/holds'
        query = None
        headers = None
        payload = None
        return self._send(
            'list_holds',
            HoldsResponse,
            'GET',
            path,
            expected_statuses=(200,),
            params=query,
            headers=headers,
            json_body=payload,
        )

    def request_mandate(
        self,
        body: MandateRequestInput,
        *,
        idempotency_key: str,
    ) -> MandateRequestResponse:
        """Call ``POST /agent/v1/mandate-requests`` (capability: ``draft``)."""
        path = '/agent/v1/mandate-requests'
        query = None
        headers = {"Idempotency-Key": idempotency_key}
        payload = body.model_dump(mode="json")
        return self._send(
            'request_mandate',
            MandateRequestResponse,
            'POST',
            path,
            expected_statuses=(202,),
            params=query,
            headers=headers,
            json_body=payload,
        )

    def get_meta(
        self,
    ) -> MetaResponse:
        """Call ``GET /agent/v1/meta`` (capability: ``read``)."""
        path = '/agent/v1/meta'
        query = None
        headers = None
        payload = None
        return self._send(
            'get_meta',
            MetaResponse,
            'GET',
            path,
            expected_statuses=(200,),
            params=query,
            headers=headers,
            json_body=payload,
        )

    def list_operations(
        self,
        *,
        stage: Stage | None = None,
        limit: int = 50,
    ) -> OperationsListResponse:
        """Call ``GET /agent/v1/operations`` (capability: ``read``)."""
        path = '/agent/v1/operations'
        query: dict[str, Any] = {}
        if stage is not None:
            query['stage'] = stage.value if hasattr(stage, 'value') else stage
        if limit is not None:
            query['limit'] = limit.value if hasattr(limit, 'value') else limit
        headers = None
        payload = None
        return self._send(
            'list_operations',
            OperationsListResponse,
            'GET',
            path,
            expected_statuses=(200,),
            params=query,
            headers=headers,
            json_body=payload,
        )

    def get_operation(
        self,
        operation_id: str,
    ) -> OperationResponse:
        """Call ``GET /agent/v1/operations/{operation_id}`` (capability: ``read``)."""
        path = '/agent/v1/operations/{operation_id}'.replace('{operation_id}', quote(operation_id, safe=''))
        query = None
        headers = None
        payload = None
        return self._send(
            'get_operation',
            OperationResponse,
            'GET',
            path,
            expected_statuses=(200,),
            params=query,
            headers=headers,
            json_body=payload,
            operation_id=operation_id,
        )

    def reconcile_operation(
        self,
        operation_id: str,
        body: ReconcileRequest,
        *,
        idempotency_key: str,
    ) -> OperationResponse:
        """Call ``POST /agent/v1/operations/{operation_id}/reconcile`` (capability: ``draft``)."""
        path = '/agent/v1/operations/{operation_id}/reconcile'.replace('{operation_id}', quote(operation_id, safe=''))
        query = None
        headers = {"Idempotency-Key": idempotency_key}
        payload = body.model_dump(mode="json")
        return self._send(
            'reconcile_operation',
            OperationResponse,
            'POST',
            path,
            expected_statuses=(200,),
            params=query,
            headers=headers,
            json_body=payload,
            operation_id=operation_id,
        )

    def redeliver_operation(
        self,
        operation_id: str,
        body: RedeliverRequest,
        *,
        idempotency_key: str,
    ) -> OperationResponse:
        """Call ``POST /agent/v1/operations/{operation_id}/redeliver`` (capability: ``draft``)."""
        path = '/agent/v1/operations/{operation_id}/redeliver'.replace('{operation_id}', quote(operation_id, safe=''))
        query = None
        headers = {"Idempotency-Key": idempotency_key}
        payload = body.model_dump(mode="json")
        return self._send(
            'redeliver_operation',
            OperationResponse,
            'POST',
            path,
            expected_statuses=(200,),
            params=query,
            headers=headers,
            json_body=payload,
            operation_id=operation_id,
        )

    def list_peers(
        self,
    ) -> PeersResponse:
        """Call ``GET /agent/v1/peers`` (capability: ``read``)."""
        path = '/agent/v1/peers'
        query = None
        headers = None
        payload = None
        return self._send(
            'list_peers',
            PeersResponse,
            'GET',
            path,
            expected_statuses=(200,),
            params=query,
            headers=headers,
            json_body=payload,
        )

    def get_principal(
        self,
    ) -> PrincipalResponse:
        """Call ``GET /agent/v1/principal`` (capability: ``read``)."""
        path = '/agent/v1/principal'
        query = None
        headers = None
        payload = None
        return self._send(
            'get_principal',
            PrincipalResponse,
            'GET',
            path,
            expected_statuses=(200,),
            params=query,
            headers=headers,
            json_body=payload,
        )

    def get_royalty_policy(
        self,
        royalty_policy_digest: str,
    ) -> RoyaltyPolicyResponse:
        """Call ``GET /agent/v1/royalty-policies/{royalty_policy_digest}`` (capability: ``read``)."""
        path = '/agent/v1/royalty-policies/{royalty_policy_digest}'.replace('{royalty_policy_digest}', quote(royalty_policy_digest, safe=''))
        query = None
        headers = None
        payload = None
        return self._send(
            'get_royalty_policy',
            RoyaltyPolicyResponse,
            'GET',
            path,
            expected_statuses=(200,),
            params=query,
            headers=headers,
            json_body=payload,
        )

    def create_sealed(
        self,
        body: SealedCreateRequest,
        *,
        idempotency_key: str,
    ) -> SealedCreateResponse:
        """Call ``POST /agent/v1/sealed`` (capability: ``draft``)."""
        path = '/agent/v1/sealed'
        query = None
        headers = {"Idempotency-Key": idempotency_key}
        payload = body.model_dump(mode="json")
        return self._send(
            'create_sealed',
            SealedCreateResponse,
            'POST',
            path,
            expected_statuses=(202,),
            params=query,
            headers=headers,
            json_body=payload,
        )

    def open_sealed(
        self,
        sealed_id: str,
        body: SealedOpenRequest,
        *,
        idempotency_key: str,
    ) -> SealedOpenResponse:
        """Call ``POST /agent/v1/sealed/{sealed_id}/open`` (capability: ``sealed.open``)."""
        path = '/agent/v1/sealed/{sealed_id}/open'.replace('{sealed_id}', quote(sealed_id, safe=''))
        query = None
        headers = {"Idempotency-Key": idempotency_key}
        payload = body.model_dump(mode="json")
        return self._send(
            'open_sealed',
            SealedOpenResponse,
            'POST',
            path,
            expected_statuses=(200,),
            params=query,
            headers=headers,
            json_body=payload,
        )

    def submit_bom_draft(
        self,
        body: BomDraftRequest,
        *,
        idempotency_key: str,
    ) -> BomResponse:
        """Call ``POST /agent/v1/spine/bom-drafts`` (capability: ``draft``)."""
        path = '/agent/v1/spine/bom-drafts'
        query = None
        headers = {"Idempotency-Key": idempotency_key}
        payload = body.model_dump(mode="json")
        return self._send(
            'submit_bom_draft',
            BomResponse,
            'POST',
            path,
            expected_statuses=(201,),
            params=query,
            headers=headers,
            json_body=payload,
        )

    def get_bom(
        self,
        bom_revision_digest: str,
    ) -> BomResponse:
        """Call ``GET /agent/v1/spine/boms/{bom_revision_digest}`` (capability: ``read``)."""
        path = '/agent/v1/spine/boms/{bom_revision_digest}'.replace('{bom_revision_digest}', quote(bom_revision_digest, safe=''))
        query = None
        headers = None
        payload = None
        return self._send(
            'get_bom',
            BomResponse,
            'GET',
            path,
            expected_statuses=(200,),
            params=query,
            headers=headers,
            json_body=payload,
        )

    def ingest_episode(
        self,
        body: EpisodeIngestRequest,
        *,
        idempotency_key: str,
    ) -> EpisodeIngestResponse:
        """Call ``POST /agent/v1/spine/episodes`` (capability: ``ingest``)."""
        path = '/agent/v1/spine/episodes'
        query = None
        headers = {"Idempotency-Key": idempotency_key}
        payload = body.model_dump(mode="json")
        return self._send(
            'ingest_episode',
            EpisodeIngestResponse,
            'POST',
            path,
            expected_statuses=(201,),
            params=query,
            headers=headers,
            json_body=payload,
        )

    def request_promotion(
        self,
        body: PromotionProposalRequest,
        *,
        idempotency_key: str,
    ) -> PromotionProposalResponse:
        """Call ``POST /agent/v1/spine/promotion-proposals`` (capability: ``draft``)."""
        path = '/agent/v1/spine/promotion-proposals'
        query = None
        headers = {"Idempotency-Key": idempotency_key}
        payload = body.model_dump(mode="json")
        return self._send(
            'request_promotion',
            PromotionProposalResponse,
            'POST',
            path,
            expected_statuses=(202,),
            params=query,
            headers=headers,
            json_body=payload,
        )

    def get_promotion_proposal(
        self,
        proposal_id: str,
    ) -> PromotionProposalResponse:
        """Call ``GET /agent/v1/spine/promotion-proposals/{proposal_id}`` (capability: ``read``)."""
        path = '/agent/v1/spine/promotion-proposals/{proposal_id}'.replace('{proposal_id}', quote(proposal_id, safe=''))
        query = None
        headers = None
        payload = None
        return self._send(
            'get_promotion_proposal',
            PromotionProposalResponse,
            'GET',
            path,
            expected_statuses=(200,),
            params=query,
            headers=headers,
            json_body=payload,
        )

    def query_spine(
        self,
        *,
        spine_class: Literal['STATE', 'PROCEDURES', 'INVARIANTS', 'NOTES', 'EPISODES'] | None = None,
        object_id: str | None = None,
        status: Literal['CAPTURED', 'EVALUATED', 'PROMOTED', 'REJECTED', 'WITHDRAWN', 'STALE', 'GENESIS_SEEDED'] | None = None,
        as_of_valid: str | None = None,
        as_of_observed: str | None = None,
        as_of_recorded: str | None = None,
        limit: int = 50,
    ) -> SpineQueryResponse:
        """Call ``GET /agent/v1/spine/query`` (capability: ``read``)."""
        path = '/agent/v1/spine/query'
        query: dict[str, Any] = {}
        if spine_class is not None:
            query['spine_class'] = spine_class.value if hasattr(spine_class, 'value') else spine_class
        if object_id is not None:
            query['object_id'] = object_id.value if hasattr(object_id, 'value') else object_id
        if status is not None:
            query['status'] = status.value if hasattr(status, 'value') else status
        if as_of_valid is not None:
            query['as_of_valid'] = as_of_valid.value if hasattr(as_of_valid, 'value') else as_of_valid
        if as_of_observed is not None:
            query['as_of_observed'] = as_of_observed.value if hasattr(as_of_observed, 'value') else as_of_observed
        if as_of_recorded is not None:
            query['as_of_recorded'] = as_of_recorded.value if hasattr(as_of_recorded, 'value') else as_of_recorded
        if limit is not None:
            query['limit'] = limit.value if hasattr(limit, 'value') else limit
        headers = None
        payload = None
        return self._send(
            'query_spine',
            SpineQueryResponse,
            'GET',
            path,
            expected_statuses=(200,),
            params=query,
            headers=headers,
            json_body=payload,
        )

    def get_spine_revision(
        self,
        revision_digest: str,
    ) -> SpineRevisionView:
        """Call ``GET /agent/v1/spine/revisions/{revision_digest}`` (capability: ``read``)."""
        path = '/agent/v1/spine/revisions/{revision_digest}'.replace('{revision_digest}', quote(revision_digest, safe=''))
        query = None
        headers = None
        payload = None
        return self._send(
            'get_spine_revision',
            SpineRevisionView,
            'GET',
            path,
            expected_statuses=(200,),
            params=query,
            headers=headers,
            json_body=payload,
        )

    def submit_terms_draft(
        self,
        body: TermsDraftRequest,
        *,
        idempotency_key: str,
    ) -> PinnedTermsResponse:
        """Call ``POST /agent/v1/terms-drafts`` (capability: ``draft``)."""
        path = '/agent/v1/terms-drafts'
        query = None
        headers = {"Idempotency-Key": idempotency_key}
        payload = body.model_dump(mode="json")
        return self._send(
            'submit_terms_draft',
            PinnedTermsResponse,
            'POST',
            path,
            expected_statuses=(201,),
            params=query,
            headers=headers,
            json_body=payload,
        )

    def get_terms(
        self,
        term_cid: str,
    ) -> PinnedTermsResponse:
        """Call ``GET /agent/v1/terms/{term_cid}`` (capability: ``read``)."""
        path = '/agent/v1/terms/{term_cid}'.replace('{term_cid}', quote(term_cid, safe=''))
        query = None
        headers = None
        payload = None
        return self._send(
            'get_terms',
            PinnedTermsResponse,
            'GET',
            path,
            expected_statuses=(200,),
            params=query,
            headers=headers,
            json_body=payload,
        )

__all__ = ["GeneratedApi", "OPERATIONS"]

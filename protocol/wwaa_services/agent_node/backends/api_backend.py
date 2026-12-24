"""Thin Local Agent API adapter delegating ``NodeBackend`` calls to ``AgentNodeEngine``."""

from __future__ import annotations

from collections.abc import Sequence
from typing import TYPE_CHECKING

from wwaa_core.errors import Stage

from wwaa_services.agent_node.api_contract import (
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
    CallerAuth,
    DraftDecisionResponse,
    DraftIntentRequest,
    EarningsResponse,
    EpisodeIngestRequest,
    EpisodeIngestResponse,
    EventFeedResponse,
    EventKindName,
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
    SpineClassName,
    SpineQueryResponse,
    SpineRevisionView,
    SpineStatusName,
    TermsDraftRequest,
)

if TYPE_CHECKING:
    from wwaa_services.agent_node.runtime.engine import AgentNodeEngine


class AgentApiBackend:
    """Implements ``api_contract.NodeBackend`` by delegating to ``AgentNodeEngine``."""

    def __init__(self, engine: AgentNodeEngine) -> None:
        self._engine = engine

    def authenticate(self, token: str) -> CallerAuth | None:
        return self._engine.authenticate_app(token)

    def get_health(self, caller: CallerAuth) -> HealthResponse:
        return self._engine.get_health(caller)

    def get_meta(self, caller: CallerAuth) -> MetaResponse:
        return self._engine.get_meta(caller)

    def get_principal(self, caller: CallerAuth) -> PrincipalResponse:
        return self._engine.get_principal(caller)

    def list_peers(self, caller: CallerAuth) -> PeersResponse:
        return self._engine.list_peers(caller)

    def get_balances(self, caller: CallerAuth) -> BalancesResponse:
        return self._engine.get_balances(caller)

    def get_earnings(self, caller: CallerAuth) -> EarningsResponse:
        return self._engine.get_earnings(caller)

    def list_holds(self, caller: CallerAuth) -> HoldsResponse:
        return self._engine.list_holds(caller)

    def request_mandate(
        self,
        caller: CallerAuth,
        body: MandateRequestInput,
        *,
        idempotency_key: str,
    ) -> MandateRequestResponse:
        return self._engine.request_mandate(caller, body, idempotency_key=idempotency_key)

    def register_app_schema(
        self,
        caller: CallerAuth,
        body: AppSchemaRegisterRequest,
        *,
        idempotency_key: str,
    ) -> AppSchemaRegisterResponse:
        return self._engine.register_app_schema(caller, body, idempotency_key=idempotency_key)

    def submit_terms_draft(
        self,
        caller: CallerAuth,
        body: TermsDraftRequest,
        *,
        idempotency_key: str,
    ) -> PinnedTermsResponse:
        return self._engine.submit_terms_draft(caller, body, idempotency_key=idempotency_key)

    def get_terms(self, caller: CallerAuth, term_cid: str) -> PinnedTermsResponse:
        return self._engine.get_terms(caller, term_cid)

    def submit_draft(
        self,
        caller: CallerAuth,
        body: DraftIntentRequest,
        *,
        idempotency_key: str,
    ) -> DraftDecisionResponse:
        return self._engine.submit_draft(caller, body, idempotency_key=idempotency_key)

    def list_operations(
        self,
        caller: CallerAuth,
        *,
        stage: Stage | None = None,
        limit: int = 50,
    ) -> OperationsListResponse:
        return self._engine.list_operations(caller, stage=stage, limit=limit)

    def get_operation(self, caller: CallerAuth, operation_id: str) -> OperationResponse:
        return self._engine.get_operation(caller, operation_id)

    def reconcile_operation(
        self,
        caller: CallerAuth,
        operation_id: str,
        body: ReconcileRequest,
        *,
        idempotency_key: str,
    ) -> OperationResponse:
        return self._engine.reconcile_operation(
            caller, operation_id, body, idempotency_key=idempotency_key
        )

    def redeliver_operation(
        self,
        caller: CallerAuth,
        operation_id: str,
        body: RedeliverRequest,
        *,
        idempotency_key: str,
    ) -> OperationResponse:
        return self._engine.redeliver_operation(
            caller, operation_id, body, idempotency_key=idempotency_key
        )

    def get_approval(self, caller: CallerAuth, approval_request_digest: str) -> ApprovalHandoff:
        return self._engine.get_approval(caller, approval_request_digest)

    async def get_events(
        self,
        caller: CallerAuth,
        *,
        cursor: str | None = None,
        wait_ms: int = 0,
        limit: int = 50,
        kinds: Sequence[EventKindName] | None = None,
    ) -> EventFeedResponse:
        return await self._engine.get_events_async(
            caller,
            cursor=cursor,
            wait_ms=wait_ms,
            limit=limit,
            kinds=kinds,
        )

    def ingest_episode(
        self,
        caller: CallerAuth,
        body: EpisodeIngestRequest,
        *,
        idempotency_key: str,
    ) -> EpisodeIngestResponse:
        return self._engine.ingest_episode(caller, body, idempotency_key=idempotency_key)

    def request_promotion(
        self,
        caller: CallerAuth,
        body: PromotionProposalRequest,
        *,
        idempotency_key: str,
    ) -> PromotionProposalResponse:
        return self._engine.request_promotion(caller, body, idempotency_key=idempotency_key)

    def get_promotion_proposal(
        self,
        caller: CallerAuth,
        proposal_id: str,
    ) -> PromotionProposalResponse:
        return self._engine.get_promotion_proposal(caller, proposal_id)

    def query_spine(
        self,
        caller: CallerAuth,
        *,
        spine_class: SpineClassName | None = None,
        object_id: str | None = None,
        status: SpineStatusName | None = None,
        as_of_valid: str | None = None,
        as_of_observed: str | None = None,
        as_of_recorded: str | None = None,
        limit: int = 50,
    ) -> SpineQueryResponse:
        return self._engine.query_spine(
            caller,
            spine_class=spine_class,
            object_id=object_id,
            status=status,
            as_of_valid=as_of_valid,
            as_of_observed=as_of_observed,
            as_of_recorded=as_of_recorded,
            limit=limit,
        )

    def get_spine_revision(
        self,
        caller: CallerAuth,
        revision_digest: str,
    ) -> SpineRevisionView:
        return self._engine.get_spine_revision(caller, revision_digest)

    def submit_bom_draft(
        self,
        caller: CallerAuth,
        body: BomDraftRequest,
        *,
        idempotency_key: str,
    ) -> BomResponse:
        return self._engine.submit_bom_draft(caller, body, idempotency_key=idempotency_key)

    def get_bom(self, caller: CallerAuth, bom_revision_digest: str) -> BomResponse:
        return self._engine.get_bom(caller, bom_revision_digest)

    def create_sealed(
        self,
        caller: CallerAuth,
        body: SealedCreateRequest,
        *,
        idempotency_key: str,
    ) -> SealedCreateResponse:
        return self._engine.create_sealed(caller, body, idempotency_key=idempotency_key)

    def open_sealed(
        self,
        caller: CallerAuth,
        sealed_id: str,
        body: SealedOpenRequest,
        *,
        idempotency_key: str,
    ) -> SealedOpenResponse:
        return self._engine.open_sealed(
            caller, sealed_id, body, idempotency_key=idempotency_key
        )

    def request_bundle_export(
        self,
        caller: CallerAuth,
        body: BundleExportRequest,
        *,
        idempotency_key: str,
    ) -> BundleResponse:
        return self._engine.request_bundle_export(caller, body, idempotency_key=idempotency_key)

    def request_bundle_import(
        self,
        caller: CallerAuth,
        body: BundleImportRequest,
        *,
        idempotency_key: str,
    ) -> BundleResponse:
        return self._engine.request_bundle_import(caller, body, idempotency_key=idempotency_key)

    def list_bundle_imports(
        self,
        caller: CallerAuth,
        *,
        limit: int = 50,
    ) -> BundleImportsListResponse:
        return self._engine.list_bundle_imports(caller, limit=limit)

    def get_bundle(self, caller: CallerAuth, bundle_id: str) -> BundleResponse:
        return self._engine.get_bundle(caller, bundle_id)

    def get_royalty_policy(
        self,
        caller: CallerAuth,
        royalty_policy_digest: str,
    ) -> RoyaltyPolicyResponse:
        return self._engine.get_royalty_policy(caller, royalty_policy_digest)

    def get_allocation(
        self,
        caller: CallerAuth,
        allocation_digest: str,
    ) -> AllocationResponse:
        return self._engine.get_allocation(caller, allocation_digest)


__all__ = ["AgentApiBackend"]

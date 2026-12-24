"""Thin mesh owner-approval and read-only inspection adapters for ``AgentNodeEngine``."""

from __future__ import annotations

from typing import TYPE_CHECKING

from wwaa_services.agent_node.api_contract import ApprovalStatusName, SpineClassName
from wwaa_services.agent_node.mesh_contract import (
    ApprovalRequestCardResponse,
    ApprovalRequestsListResponse,
    ApprovalRequestSummary,
    InspectEffectsResponse,
    InspectFlowResponse,
    InspectHooksResponse,
    InspectImportResponse,
    InspectSpineResponse,
    OwnerApprovalAck,
    OwnerApprovalSubmission,
)

if TYPE_CHECKING:
    from wwaa_services.agent_node.runtime.engine import AgentNodeEngine


class OwnerServiceBackend:
    """Implements ``mesh_contract.OwnerBackend`` over ``AgentNodeEngine``."""

    def __init__(self, engine: AgentNodeEngine) -> None:
        self._engine = engine

    def list_approval_requests(
        self,
        *,
        status: ApprovalStatusName | None = None,
    ) -> ApprovalRequestsListResponse:
        return self._engine.list_approval_requests(status=status)

    def get_approval_request(self, approval_request_digest: str) -> ApprovalRequestCardResponse:
        return self._engine.get_approval_request_card(approval_request_digest)

    def submit_owner_approval(
        self,
        body: OwnerApprovalSubmission,
        *,
        idempotency_key: str,
    ) -> OwnerApprovalAck:
        return self._engine.submit_owner_approval(body, idempotency_key=idempotency_key)

    def request_key_change(self) -> ApprovalRequestSummary:
        return self._engine.approvals.request_key_change()


class InspectServiceBackend:
    """Implements strictly read-only ``mesh_contract.InspectBackend`` over ``AgentNodeEngine``."""

    def __init__(self, engine: AgentNodeEngine) -> None:
        self._engine = engine

    def get_inspect_flow(self, *, limit: int = 50) -> InspectFlowResponse:
        return self._engine.get_inspect_flow(limit=limit)

    def get_inspect_spine(
        self,
        *,
        spine_class: SpineClassName | None = None,
        limit: int = 100,
    ) -> InspectSpineResponse:
        return self._engine.get_inspect_spine(spine_class=spine_class, limit=limit)

    def get_inspect_effects(self) -> InspectEffectsResponse:
        return self._engine.get_inspect_effects()

    def get_inspect_hooks(self) -> InspectHooksResponse:
        return self._engine.get_inspect_hooks()

    def get_inspect_import(self, bundle_id: str) -> InspectImportResponse:
        return self._engine.get_inspect_import(bundle_id)


__all__ = ["InspectServiceBackend", "OwnerServiceBackend"]

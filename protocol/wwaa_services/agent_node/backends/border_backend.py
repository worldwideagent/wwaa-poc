"""Thin WWAP border adapter delegating ``BorderBackend`` calls to ``AgentNodeEngine``."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from wwaa_services.agent_node.border_contract import (
    BorderEnvelopeResponse,
    BorderHealthResponse,
    BorderManifestResponse,
    BorderNotificationsResponse,
    BorderOperationStatusResponse,
)

if TYPE_CHECKING:
    from wwaa_services.agent_node.runtime.engine import AgentNodeEngine


class BorderServiceBackend:
    """Implements ``border_contract.BorderBackend`` by delegating to ``AgentNodeEngine``."""

    def __init__(self, engine: AgentNodeEngine) -> None:
        self._engine = engine

    def get_healthz(self) -> BorderHealthResponse:
        return self._engine.get_border_healthz()

    def get_manifest(self) -> BorderManifestResponse:
        return self._engine.get_border_manifest()

    def post_route_interest(self, envelope: dict[str, Any]) -> BorderEnvelopeResponse:
        return self._engine.handle_border_envelope("route.interest", envelope)

    def post_quotes(self, envelope: dict[str, Any]) -> BorderEnvelopeResponse:
        return self._engine.handle_border_envelope("quotes", envelope)

    def post_consultations(self, envelope: dict[str, Any]) -> BorderEnvelopeResponse:
        return self._engine.handle_border_envelope("consultations", envelope)

    def post_spine_episode(self, envelope: dict[str, Any]) -> BorderEnvelopeResponse:
        return self._engine.handle_border_envelope("spine.episodes", envelope)

    def get_border_operation(self, operation_id: str) -> BorderOperationStatusResponse:
        return self._engine.get_border_operation(operation_id)

    def get_notifications(
        self,
        *,
        cursor: str | None = None,
        wait_ms: int = 0,
        limit: int = 50,
    ) -> BorderNotificationsResponse:
        return self._engine.get_border_notifications(
            cursor=cursor,
            wait_ms=wait_ms,
            limit=limit,
        )


__all__ = ["BorderServiceBackend"]

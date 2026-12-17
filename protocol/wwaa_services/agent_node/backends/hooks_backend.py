"""Thin governed demo-hooks adapter delegating ``NodeHooksBackend`` calls to ``AgentNodeEngine``."""

from __future__ import annotations

from typing import TYPE_CHECKING

from wwaa_services.agent_node.hooks_contract import (
    HooksLogResponse,
    NodeFaultRequest,
    NodeFaultResponse,
)

if TYPE_CHECKING:
    from wwaa_services.agent_node.runtime.engine import AgentNodeEngine


class NodeHooksServiceBackend:
    """Implements ``hooks_contract.NodeHooksBackend`` over ``AgentNodeEngine``."""

    def __init__(self, engine: AgentNodeEngine) -> None:
        self._engine = engine

    def authenticate(self, token: str) -> bool:
        return self._engine.authenticate_hooks(token)

    def trigger_node_fault(
        self,
        body: NodeFaultRequest,
        *,
        idempotency_key: str,
    ) -> NodeFaultResponse:
        return self._engine.trigger_node_fault(body, idempotency_key=idempotency_key)

    def get_hooks_log(self) -> HooksLogResponse:
        return self._engine.get_hooks_log()


__all__ = ["NodeHooksServiceBackend"]

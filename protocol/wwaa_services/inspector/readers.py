"""Read-only aggregation over the frozen ledger and node clients."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import httpx

from wwaa_services.agent_node.border_contract import ServiceClientError
from wwaa_services.agent_node.mesh_contract import InspectClient
from wwaa_services.ledger_node.contract import LedgerClientError


@dataclass(frozen=True, slots=True)
class HookNodeState:
    """One node's hook response or an explicit unavailable result."""

    node_id: str
    response: Any | None
    error: str | None


@dataclass(frozen=True, slots=True)
class HookSummary:
    """Fail-closed banner state and per-node demo-hook audit responses."""

    states: tuple[HookNodeState, ...]
    genesis_hooks_enabled: bool = False

    @property
    def enabled(self) -> bool | None:
        """True when genesis or a node reports enabled; None means indeterminate."""
        if self.genesis_hooks_enabled or any(
            state.response is not None and state.response.hooks_enabled for state in self.states
        ):
            return True
        if not self.states or any(state.error is not None for state in self.states):
            return None
        return False


def collect_hooks(
    nodes: dict[str, InspectClient],
    *,
    genesis_hooks_enabled: bool = False,
) -> HookSummary:
    """Read every configured node and retain failures beside successful responses."""
    states: list[HookNodeState] = []
    for node_id, client in sorted(nodes.items()):
        try:
            response = client.get_inspect_hooks()
        except (ServiceClientError, httpx.HTTPError, OSError, ValueError) as exc:
            states.append(HookNodeState(node_id, None, type(exc).__name__))
        else:
            states.append(HookNodeState(node_id, response, None))
    return HookSummary(tuple(states), genesis_hooks_enabled)


def unavailable_status(exc: Exception) -> int:
    """Preserve an upstream not-found result; refuse all other upstream failures."""
    if isinstance(exc, (LedgerClientError, ServiceClientError)) and exc.status_code == 404:
        return 404
    return 503

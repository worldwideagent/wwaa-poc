"""Thin HTTP contract adapters binding the four frozen router contracts to ``AgentNodeEngine``."""

from wwaa_services.agent_node.backends.api_backend import AgentApiBackend
from wwaa_services.agent_node.backends.border_backend import BorderServiceBackend
from wwaa_services.agent_node.backends.hooks_backend import NodeHooksServiceBackend
from wwaa_services.agent_node.backends.mesh_backend import (
    InspectServiceBackend,
    OwnerServiceBackend,
)

__all__ = [
    "AgentApiBackend",
    "BorderServiceBackend",
    "InspectServiceBackend",
    "NodeHooksServiceBackend",
    "OwnerServiceBackend",
]

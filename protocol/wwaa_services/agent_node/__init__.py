"""Agent-node runtime, storage, HTTP listeners, and frozen extension points.

The public names below are resolved on first use. Importing this package, or
one of its route-contract modules, must not import the runtime, the store or
any cryptography: the contract exporters run ``python -m`` on the contract
modules and read their standard output as JSON.
"""

from __future__ import annotations

from importlib import import_module
from typing import TYPE_CHECKING, Any

from wwaa_services.agent_node.ports import Port, call, register, reset

if TYPE_CHECKING:
    from wwaa_services.agent_node.app import (
        AgentNodeApps,
        build_api_app,
        build_border_only_app,
        build_hooks_app,
        build_inspect_only_app,
        build_mesh_app,
        build_node_apps,
        build_owner_only_app,
    )
    from wwaa_services.agent_node.config import (
        AgentNodeConfig,
        BindEndpoint,
        ConfigError,
        ensure_app_token,
        parse_bind,
    )
    from wwaa_services.agent_node.runtime.engine import AgentNodeEngine
    from wwaa_services.agent_node.store import NodeStore, SQLiteNonceStore

_LAZY_EXPORTS: dict[str, str] = {
    "AgentNodeApps": "wwaa_services.agent_node.app",
    "build_api_app": "wwaa_services.agent_node.app",
    "build_border_only_app": "wwaa_services.agent_node.app",
    "build_hooks_app": "wwaa_services.agent_node.app",
    "build_inspect_only_app": "wwaa_services.agent_node.app",
    "build_mesh_app": "wwaa_services.agent_node.app",
    "build_node_apps": "wwaa_services.agent_node.app",
    "build_owner_only_app": "wwaa_services.agent_node.app",
    "AgentNodeConfig": "wwaa_services.agent_node.config",
    "BindEndpoint": "wwaa_services.agent_node.config",
    "ConfigError": "wwaa_services.agent_node.config",
    "ensure_app_token": "wwaa_services.agent_node.config",
    "parse_bind": "wwaa_services.agent_node.config",
    "AgentNodeEngine": "wwaa_services.agent_node.runtime.engine",
    "NodeStore": "wwaa_services.agent_node.store",
    "SQLiteNonceStore": "wwaa_services.agent_node.store",
}

__all__ = [
    "AgentNodeApps",
    "AgentNodeConfig",
    "AgentNodeEngine",
    "BindEndpoint",
    "ConfigError",
    "NodeStore",
    "Port",
    "SQLiteNonceStore",
    "build_api_app",
    "build_border_only_app",
    "build_hooks_app",
    "build_inspect_only_app",
    "build_mesh_app",
    "build_node_apps",
    "build_owner_only_app",
    "call",
    "ensure_app_token",
    "parse_bind",
    "register",
    "reset",
]


def __getattr__(name: str) -> Any:
    """Import the module that defines ``name`` the first time it is asked for."""
    module_name = _LAZY_EXPORTS.get(name)
    if module_name is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    value = getattr(import_module(module_name), name)
    globals()[name] = value
    return value


def __dir__() -> list[str]:
    return sorted(__all__)

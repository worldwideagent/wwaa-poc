"""Recorded Local Agent API v1 stub node for application and SDK tests.

Imports nothing from ``protocol/`` and validates every request and response
against the committed OpenAPI snapshot.
"""

from __future__ import annotations

from tests.stubnode import act1
from tests.stubnode.server import (
    DEFAULT_SNAPSHOT_PATH,
    InjectedProblem,
    StubNode,
    StubToken,
    StubTransport,
    build_act1_stub_node,
)
from tests.stubnode.validator import MatchedOperation, OpenApiValidator, SchemaValidationError

__all__ = [
    "DEFAULT_SNAPSHOT_PATH",
    "InjectedProblem",
    "MatchedOperation",
    "OpenApiValidator",
    "SchemaValidationError",
    "StubNode",
    "StubToken",
    "StubTransport",
    "act1",
    "build_act1_stub_node",
]

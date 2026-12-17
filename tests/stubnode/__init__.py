"""Recorded Local Agent API v1 stub node for application and SDK tests.

Imports nothing from ``protocol/`` and validates every request and response
against the committed OpenAPI snapshot.
"""

from __future__ import annotations

from tests.stubnode import act1
from tests.stubnode.act1 import (
    NAMED_PERSONAS,
    PAYER_PERSONA,
    PROVIDER_PERSONA,
    PUBLISHER_PERSONA,
    StubPersona,
)
from tests.stubnode.server import (
    DEFAULT_SNAPSHOT_PATH,
    InjectedProblem,
    StubNode,
    StubToken,
    StubTransport,
    build_act1_provider_stub_node,
    build_act1_stub_node,
)
from tests.stubnode.validator import MatchedOperation, OpenApiValidator, SchemaValidationError

__all__ = [
    "DEFAULT_SNAPSHOT_PATH",
    "NAMED_PERSONAS",
    "PAYER_PERSONA",
    "PROVIDER_PERSONA",
    "PUBLISHER_PERSONA",
    "InjectedProblem",
    "MatchedOperation",
    "OpenApiValidator",
    "SchemaValidationError",
    "StubNode",
    "StubPersona",
    "StubToken",
    "StubTransport",
    "act1",
    "build_act1_provider_stub_node",
    "build_act1_stub_node",
]

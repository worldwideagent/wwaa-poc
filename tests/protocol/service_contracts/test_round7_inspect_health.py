"""Round 7 inspect memory chain and sequencer halt details."""

from __future__ import annotations

from typing import Any

import pytest
from wwaa_services.agent_node.mesh_contract import export_inspect_openapi
from wwaa_services.ledger_node.contract import export_sequencer_openapi


def _optional(schema: dict[str, Any], name: str) -> dict[str, Any]:
    assert name in schema["properties"], name
    assert name not in schema.get("required", ())
    return schema["properties"][name]


@pytest.mark.xfail(strict=True, reason="round 7: inspect spine has no memory chain fields yet")
@pytest.mark.unit
def test_inspect_spine_exposes_memory_chain_head() -> None:
    """The inspector can read the hash-chained memory head and its position."""
    schema = export_inspect_openapi()["components"]["schemas"]["InspectSpineResponse"]
    head = _optional(schema, "memory_chain_head")
    position = _optional(schema, "memory_chain_position")
    assert head.get("type") == "string" or any(
        branch.get("type") == "string" for branch in head.get("anyOf", ())
    )
    assert position.get("type") == "string" or any(
        branch.get("type") == "string" for branch in position.get("anyOf", ())
    )


@pytest.mark.xfail(strict=True, reason="round 7: sequencer health has no halt fields yet")
@pytest.mark.unit
def test_sequencer_health_exposes_halt_details() -> None:
    """A halted sequencer reports sequence, body digest, and registry reason codes."""
    schema = export_sequencer_openapi()["components"]["schemas"]["SequencerHealthResponse"]
    _optional(schema, "halted_sequence")
    _optional(schema, "halted_body_digest")
    codes = _optional(schema, "halted_reason_codes")
    assert codes.get("type") == "array" or any(
        branch.get("type") == "array" for branch in codes.get("anyOf", ())
    )

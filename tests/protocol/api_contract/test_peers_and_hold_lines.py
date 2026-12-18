"""Round 9: peer directory route and hold-line close fields on the committed snapshot.

The snapshot is the contract the SDK is generated from. Real engines are proved
by NODE's tests/protocol/node/test_r11_* suite, not here.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[3]
PROTOCOL_SNAPSHOT = REPO_ROOT / "protocol" / "schemas" / "openapi" / "local_agent_api.v1.openapi.json"

_HOLD_CLOSE_FIELDS = ("default_action", "claim_window_epochs", "settle_slot")


def _snapshot() -> dict:
    return json.loads(PROTOCOL_SNAPSHOT.read_text(encoding="utf-8"))


def _assert_optional(schema: dict, names: tuple[str, ...]) -> None:
    required = set(schema.get("required", ()))
    for name in names:
        assert name in schema["properties"], name
        assert name not in required, name


@pytest.mark.unit
def test_snapshot_peers_route_is_read_only_directory() -> None:
    """GET /agent/v1/peers is a read of account and node ids only."""
    document = _snapshot()
    operation = document["paths"]["/agent/v1/peers"]["get"]
    assert operation["operationId"] == "list_peers"
    assert operation["x-wwaa-capability"] == "read"

    schemas = document["components"]["schemas"]
    peer = schemas["PeerEntry"]
    assert set(peer["properties"]) == {"account_id", "node_id"}
    assert peer.get("additionalProperties") is False
    peers = schemas["PeersResponse"]
    assert set(peers["properties"]) == {"account_id", "peers"}
    assert "address" not in json.dumps(peer)
    assert "port" not in json.dumps(peer)


@pytest.mark.unit
def test_snapshot_hold_lines_carry_optional_close_fields() -> None:
    """TermsHoldLine and its view mirror the frozen core hold line."""
    schemas = _snapshot()["components"]["schemas"]
    for name in ("TermsHoldLine", "TermsHoldLineView"):
        _assert_optional(schemas[name], _HOLD_CLOSE_FIELDS)
    action = schemas["TermsHoldLine"]["properties"]["default_action"]
    encoded = json.dumps(action)
    assert "release" in encoded
    assert "settle" in encoded

    bond = schemas["ProtocolTermsInput"]["properties"]["bond_ref"]
    description = bond.get("description") or ""
    assert "genesis bond" in description
    assert "422" in description

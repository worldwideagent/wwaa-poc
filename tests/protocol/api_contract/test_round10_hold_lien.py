"""Round 10: bond-lien display twin on hold.updated, and the reconcile/OPEN notes.

The amount is optional. When it is present the display twin is required.
``operation.updated`` on reconcile and ``hold.updated`` OPEN are contract text
only: both already fit the existing payload and ``HoldStateName``.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError
from wwaa_services.agent_node.api_contract import HoldUpdatedPayload, export_openapi_schema

REPO_ROOT = Path(__file__).resolve().parents[3]
PROTOCOL_SNAPSHOT = REPO_ROOT / "protocol" / "schemas" / "openapi" / "local_agent_api.v1.openapi.json"
SDK_SNAPSHOT = REPO_ROOT / "sdk" / "wwaa_app_sdk" / "openapi" / "local_agent_api.v1.openapi.json"
SERVICE_CONTRACTS = REPO_ROOT / "docs" / "design" / "SERVICE-CONTRACTS.md"

_LIEN = "313418"
_LIEN_DISPLAY = "0.313418 KNC"


def _hold_updated(schema: dict[str, Any]) -> dict[str, Any]:
    payload = schema["components"]["schemas"]["HoldUpdatedPayload"]
    assert payload.get("additionalProperties") is False
    return payload


def _assert_lien_twin(schema: dict[str, Any]) -> None:
    payload = _hold_updated(schema)
    properties = payload["properties"]
    assert "bond_lien_released" in properties
    assert "bond_lien_released_display" in properties
    assert payload["dependentRequired"]["bond_lien_released"] == ["bond_lien_released_display"]
    assert "bond_lien_released" not in payload.get("required", [])


@pytest.mark.unit
@pytest.mark.boundary
def test_bond_lien_released_requires_its_display_twin() -> None:
    """The live export and both committed snapshots reject the amount without its twin."""
    _assert_lien_twin(export_openapi_schema())
    _assert_lien_twin(json.loads(PROTOCOL_SNAPSHOT.read_text(encoding="utf-8")))
    _assert_lien_twin(json.loads(SDK_SNAPSHOT.read_text(encoding="utf-8")))

    HoldUpdatedPayload.model_validate(
        {
            "state": "SETTLED",
            "bond_lien_released": _LIEN,
            "bond_lien_released_display": _LIEN_DISPLAY,
        }
    )
    with pytest.raises(ValidationError):
        HoldUpdatedPayload.model_validate({"state": "SETTLED", "bond_lien_released": _LIEN})


@pytest.mark.unit
def test_service_contracts_record_reconcile_and_open_hold_events() -> None:
    """Round 10 records the reconcile event and the payee OPEN hold without a new field."""
    text = SERVICE_CONTRACTS.read_text(encoding="utf-8")
    assert "bond_lien_released" in text
    assert "reconciled: true" in text
    assert "on the sender after DELIVER_SEALED" in text
    assert "first time the ledger reports a known hold OPEN" in text

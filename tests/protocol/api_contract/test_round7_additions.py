"""Round 7 additive contract fields: memory status, pinned totals, dispute, earnings."""

from __future__ import annotations

from typing import Any, get_args

import pytest
from wwaa_services.agent_node.api_contract import SpineStatusName, export_openapi_schema
from wwaa_services.agent_node.mesh_contract import export_inspect_openapi

_MEMORY_STATUSES = frozenset(
    {"CAPTURED", "EVALUATED", "PROMOTED", "REJECTED", "WITHDRAWN", "STALE"}
)
_PINNED_PAIRS = (
    ("carry_buffer_total", "carry_buffer_total_display"),
    ("seller_lien", "seller_lien_display"),
    ("refundable_hold_principal", "refundable_hold_principal_display"),
)
_DISPUTE_PAIRS = (
    ("payer_receives_limit", "payer_receives_limit_display"),
    ("payee_receives_limit", "payee_receives_limit_display"),
    ("proposed_payer_amount", "proposed_payer_amount_display"),
    ("proposed_payee_amount", "proposed_payee_amount_display"),
)


def _enum_lists(node: Any) -> list[list[str]]:
    found: list[list[str]] = []
    if isinstance(node, dict):
        enum = node.get("enum")
        if isinstance(enum, list) and all(isinstance(item, str) for item in enum):
            found.append(list(enum))
        for value in node.values():
            found.extend(_enum_lists(value))
    elif isinstance(node, list):
        for item in node:
            found.extend(_enum_lists(item))
    return found


def _assert_optional_twins(schema: dict[str, Any], pairs: tuple[tuple[str, str], ...]) -> None:
    props = schema["properties"]
    required = set(schema.get("required", ()))
    dependent = schema.get("dependentRequired", {})
    for amount, display in pairs:
        assert amount in props, amount
        assert display in props, display
        assert amount not in required
        assert display not in required
        assert dependent.get(amount) == [display]


@pytest.mark.xfail(strict=True, reason="round 7: GENESIS_SEEDED is not a memory status yet")
@pytest.mark.unit
def test_memory_status_enums_include_genesis_seeded() -> None:
    """Amendment 10: every memory-status enum accepts GENESIS_SEEDED."""
    assert "GENESIS_SEEDED" in get_args(SpineStatusName)
    allowed = _MEMORY_STATUSES | {"GENESIS_SEEDED"}
    for document in (export_openapi_schema(), export_inspect_openapi()):
        hits = [
            enum
            for enum in _enum_lists(document)
            if _MEMORY_STATUSES <= set(enum) <= allowed
        ]
        assert hits
        for enum in hits:
            assert "GENESIS_SEEDED" in enum


@pytest.mark.xfail(strict=True, reason="round 7: pinned-terms aggregates are not on the contract yet")
@pytest.mark.unit
def test_pinned_terms_aggregate_amounts_have_display_twins() -> None:
    """Carry total, seller lien, and refundable principal are optional twins."""
    schema = export_openapi_schema()["components"]["schemas"]["PinnedTermsResponse"]
    _assert_optional_twins(schema, _PINNED_PAIRS)


@pytest.mark.xfail(strict=True, reason="round 7: dispute party amounts are not on the contract yet")
@pytest.mark.unit
def test_dispute_projection_party_amounts_have_display_twins() -> None:
    """Pinned party limits and proposed party amounts are optional twins."""
    schema = export_openapi_schema()["components"]["schemas"]["DisputeNoticeProjection"]
    _assert_optional_twins(schema, _DISPUTE_PAIRS)


@pytest.mark.xfail(strict=True, reason="round 7: earnings route and per-use shares are not on the contract yet")
@pytest.mark.unit
def test_earnings_route_and_royalty_per_use_shares() -> None:
    """Settled-allocation earnings and per-use royalty shares are readable."""
    document = export_openapi_schema()
    schemas = document["components"]["schemas"]
    assert "get" in document["paths"]["/agent/v1/earnings"]
    earnings = schemas["EarningsResponse"]
    assert "payees" in earnings["properties"]
    assert "commons_demurrage" in earnings["properties"]
    assert "commons_demurrage_display" in earnings["properties"]
    assert earnings.get("dependentRequired", {}).get("commons_demurrage") == [
        "commons_demurrage_display"
    ]
    _assert_optional_twins(
        schemas["RoyaltySplitWeight"],
        (("per_use_amount", "per_use_amount_display"),),
    )

"""Round 6: amount-bearing event payloads and the stub display helper.

Event payloads were untyped objects. Ruling 17 requires a ``<f>_display`` twin
whenever an amount field is present. The app-test image cannot import
``wwaa_core``, so the stub keeps ``format_stub_display`` and this module checks
it against ``format_display`` for every fixture amount the stub serves.
"""

from __future__ import annotations

from typing import Any, get_args

import pytest
from pydantic import ValidationError
from wwaa_core.canonical import CanonicalError, format_display
from wwaa_services.agent_node.api_contract import (
    DISPLAY_AMOUNT_PATTERN,
    AgentEvent,
    EventKindName,
    EventVerification,
    export_openapi_schema,
)

from tests.stubnode import act1
from tests.stubnode.act1 import FIXTURE_ASSET_ID, format_stub_display

_TYPED_KINDS = ("hold.updated", "receipt.final", "notice.acceptance")

_HOLD_AMOUNTS = (
    "principal_amount",
    "locked_amount",
    "payee_amount",
    "demurrage",
    "rebate",
    "returned",
)
_RECEIPT_AMOUNTS = ("payer_net_cost", "payee_amount")
_NOTICE_AMOUNTS = ("max_total",)

_DIGEST = "s512:" + "ab" * 64


def _string_branch(schema: dict[str, Any]) -> dict[str, Any]:
    if schema.get("type") == "string":
        return schema
    branches = [branch for branch in schema.get("anyOf", ()) if branch.get("type") == "string"]
    assert len(branches) == 1, schema
    return branches[0]


def _description(schema: dict[str, Any]) -> str:
    text = schema.get("description")
    if isinstance(text, str) and text:
        return text
    return str(_string_branch(schema).get("description") or "")


def _payload_schema(schemas: dict[str, Any], mapping: dict[str, str], kind: str) -> dict[str, Any]:
    event_name = mapping[kind].rsplit("/", 1)[-1]
    payload = schemas[event_name]["properties"]["payload"]
    assert "$ref" in payload, f"{kind} payload must be a named schema"
    return schemas[payload["$ref"].rsplit("/", 1)[-1]]


def _assert_conditional_twins(payload: dict[str, Any], amounts: tuple[str, ...]) -> None:
    assert payload.get("additionalProperties") is False
    props = payload["properties"]
    dependent = payload["dependentRequired"]
    for amount in amounts:
        twin = f"{amount}_display"
        assert amount in props, amount
        assert twin in props, twin
        assert dependent[amount] == [twin]
        assert amount not in payload.get("required", [])
        branch = _string_branch(props[twin])
        assert branch.get("pattern") == DISPLAY_AMOUNT_PATTERN
        description = _description(props[twin])
        assert "KNC" in description and "six" in description.lower()


@pytest.mark.unit
@pytest.mark.boundary
@pytest.mark.xfail(
    strict=True,
    reason="round 6: amount-bearing event payloads are still untyped and have no display twins",
)
def test_amount_bearing_event_payloads_are_a_kind_union_with_display_twins() -> None:
    """``GET /agent/v1/events`` types each amount-bearing kind and twins its amounts."""
    snapshot = export_openapi_schema()
    schemas = snapshot["components"]["schemas"]
    agent = schemas["AgentEvent"]
    assert "oneOf" in agent
    discriminator = agent["discriminator"]
    assert discriminator["propertyName"] == "kind"
    mapping = discriminator["mapping"]
    assert set(mapping) == set(get_args(EventKindName))

    typed_targets = {mapping[kind] for kind in _TYPED_KINDS}
    assert len(typed_targets) == len(_TYPED_KINDS)
    untyped_targets = {mapping[kind] for kind in mapping if kind not in _TYPED_KINDS}
    assert len(untyped_targets) == 1
    untyped_name = next(iter(untyped_targets)).rsplit("/", 1)[-1]
    untyped_payload = schemas[untyped_name]["properties"]["payload"]
    assert untyped_payload.get("type") == "object"
    assert untyped_payload.get("additionalProperties", True) is not False

    seen: set[str] = set()
    for ref in agent["oneOf"]:
        branch = schemas[ref["$ref"].rsplit("/", 1)[-1]]
        kind_schema = branch["properties"]["kind"]
        if "const" in kind_schema:
            seen.add(kind_schema["const"])
        if "enum" in kind_schema:
            seen.update(kind_schema["enum"])
        assert branch.get("additionalProperties") is False
    assert seen == set(get_args(EventKindName))

    hold = _payload_schema(schemas, mapping, "hold.updated")
    _assert_conditional_twins(hold, _HOLD_AMOUNTS)
    for field in ("hold_id", "hold_ids", "state", "term_cid"):
        assert field in hold["properties"]
    assert "state" in hold["required"]

    receipt = _payload_schema(schemas, mapping, "receipt.final")
    _assert_conditional_twins(receipt, _RECEIPT_AMOUNTS)
    for field in (
        "receipt_digest",
        "bom_revision_digest",
        "operation_id",
        "term_cid",
        "checkpoint_seq",
        "finality_basis",
    ):
        assert field in receipt["properties"]

    notice = _payload_schema(schemas, mapping, "notice.acceptance")
    _assert_conditional_twins(notice, _NOTICE_AMOUNTS)
    for field in ("quote_digest", "term_cid", "stage"):
        assert field in notice["properties"]


def _event(kind: str, payload: dict[str, Any]) -> AgentEvent:
    return AgentEvent(
        seq="1",
        event_id="evt-1",
        kind=kind,
        verification=EventVerification(verified=True, sender_authority_id="acct-alex", policy_epoch="1"),
        payload=payload,
    )


@pytest.mark.unit
@pytest.mark.boundary
@pytest.mark.xfail(
    strict=True,
    reason="round 6: AgentEvent still accepts amount payloads with no display twin",
)
def test_agent_event_requires_display_twin_only_when_the_amount_is_present() -> None:
    dispute = AgentEvent(
        seq="5",
        event_id="evt-5",
        kind="notice.dispute",
        verification=EventVerification(verified=True),
    )
    assert dispute.payload == {}

    settled = {
        "hold_id": "hold-act1-primary",
        "state": "SETTLED",
        "payee_amount": act1.ACT1_PRIMARY_PRINCIPAL,
        "demurrage": act1.ACT1_PRIMARY_DEMURRAGE,
        "rebate": act1.ACT1_PRIMARY_REBATE,
    }
    with pytest.raises(ValidationError):
        _event("hold.updated", settled)

    with_twins = {
        **settled,
        "payee_amount_display": "400.000000 KNC",
        "demurrage_display": "0.134292 KNC",
        "rebate_display": "0.178986 KNC",
    }
    checked = _event("hold.updated", with_twins)
    assert checked.payload == with_twins

    opened = _event(
        "hold.updated",
        {"hold_ids": ["hold-act1-primary", "hold-act1-secondary"], "state": "OPEN"},
    )
    assert opened.payload == {
        "hold_ids": ["hold-act1-primary", "hold-act1-secondary"],
        "state": "OPEN",
    }

    node_hold = {
        "hold_id": "hold-act1-primary",
        "state": "RELEASED",
        "term_cid": _DIGEST,
        "principal_amount": act1.ACT1_PRIMARY_PRINCIPAL,
        "locked_amount": act1.ACT1_PRIMARY_LOCKED,
        "demurrage": act1.ACT1_PRIMARY_DEMURRAGE,
        "returned": act1.ACT1_SECONDARY_RETURNED,
    }
    with pytest.raises(ValidationError):
        _event("hold.updated", node_hold)

    bare_receipt = {
        "operation_id": "op-act1-1",
        "term_cid": _DIGEST,
        "payer_net_cost": act1.ACT1_PAYER_NET_COST,
        "bom_revision_digest": None,
        "checkpoint_seq": "2",
        "finality_basis": _DIGEST,
    }
    with pytest.raises(ValidationError):
        _event("receipt.final", bare_receipt)
    receipt = _event(
        "receipt.final",
        {**bare_receipt, "payer_net_cost_display": "400.179054 KNC"},
    )
    assert receipt.payload["bom_revision_digest"] is None
    assert "payee_amount" not in receipt.payload
    assert receipt.payload["payer_net_cost_display"] == "400.179054 KNC"

    accepted = _event(
        "notice.acceptance",
        {"stage": "QUOTE_ACCEPTED", "term_cid": act1.ACT1_TERM_CID},
    )
    assert accepted.payload == {"stage": "QUOTE_ACCEPTED", "term_cid": act1.ACT1_TERM_CID}
    with pytest.raises(ValidationError):
        _event("notice.acceptance", {"quote_digest": _DIGEST, "max_total": "500000000", "term_cid": None})


def _served_fixture_amounts() -> set[str]:
    """Every fixture-asset integer string the recorded stub formats."""
    amounts = {
        "0",
        "10000000",
        "7000000",
        "1680000",
        "1120000",
        "62350",
        "50000000",
        act1.ACT1_MANDATE_LIMIT,
        act1.ACT1_PRIMARY_PRINCIPAL,
        act1.ACT1_PRIMARY_CARRY,
        act1.ACT1_PRIMARY_LOCKED,
        act1.ACT1_PRIMARY_DEMURRAGE,
        act1.ACT1_PRIMARY_REBATE,
        act1.ACT1_SECONDARY_PRINCIPAL,
        act1.ACT1_SECONDARY_CARRY,
        act1.ACT1_SECONDARY_LOCKED,
        act1.ACT1_SECONDARY_DEMURRAGE,
        act1.ACT1_SECONDARY_RETURNED,
        act1.ACT1_TOTAL_LOCKED,
        act1.ACT1_REMAINING_WHILE_LOCKED,
        act1.ACT1_PAYER_NET_COST,
        act1.ACT1_REMAINING_AFTER_SETTLE,
        act1.ACT1_INITIAL_SPENDABLE,
        act1.ACT1_SPENDABLE_WHILE_LOCKED,
        act1.ACT1_SPENDABLE_AFTER_SETTLE,
        act1.ACT1_PROVIDER_INITIAL_SPENDABLE,
        act1.ACT1_PROVIDER_SPENDABLE_AFTER_SETTLE,
        act1.ACT1_PROVIDER_BOND_FREE,
    }
    for persona in act1.NAMED_PERSONAS.values():
        amounts.add(persona.budget_limit)
        amounts.add(persona.initial_spendable)
        if persona.bond_free is not None:
            amounts.add(persona.bond_free)
        for item in persona.per_action_limits:
            amounts.add(item["max_amount"])
    return amounts


@pytest.mark.unit
@pytest.mark.boundary
def test_stub_display_helper_matches_format_display_for_served_amounts() -> None:
    """The stub image cannot import ``wwaa_core``; its helper must still match."""
    amounts = _served_fixture_amounts()
    assert len(amounts) >= 20
    for amount in sorted(amounts, key=int):
        assert format_stub_display(amount, FIXTURE_ASSET_ID) == format_display(int(amount), FIXTURE_ASSET_ID)
    with pytest.raises(CanonicalError):
        format_display(1, "not-a-registered-asset")
    # The local helper invents a label for an id format_display refuses.
    assert format_stub_display("1", "not-a-registered-asset") == "0.000001 NOT-A-REGISTERED-ASSET"

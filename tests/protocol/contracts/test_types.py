"""Every frozen record: the example is valid, canonical, and closed."""

from __future__ import annotations

import pytest
from wwaa_core.canonical import dumps, loads_strict
from wwaa_core.errors import Decision, DecisionError, ReasonCode
from wwaa_core.types import (
    MANDATE_ALIASES,
    REGISTRY,
    SchemaError,
    example_for,
    record_digest,
    validate,
)
from wwaa_core.types.commerce import HOLD_OP_ALIASES

pytestmark = pytest.mark.unit


@pytest.mark.parametrize("type_id", sorted(REGISTRY))
def test_example_round_trips(type_id: str) -> None:
    validated = validate(type_id, example_for(type_id))
    raw = dumps(validated)
    assert loads_strict(raw, reject_noncanonical=True) == validated


@pytest.mark.parametrize("type_id", sorted(REGISTRY))
def test_unknown_field_is_rejected(type_id: str) -> None:
    body = example_for(type_id)
    body["not_a_field"] = 1
    with pytest.raises(SchemaError):
        validate(type_id, body)


def test_mandate_alias_table_and_parent_rule() -> None:
    assert list(MANDATE_ALIASES) == [
        "mandate_id",
        "principal_pubkey_hash",
        "delegate_pubkey_hash",
        "epoch",
        "allowed_actions",
        "allowed_counterparties",
        "max_budget_units",
        "expiry_epoch",
        "parent_mandate_sig",
    ]
    root = example_for("auth.mandate")
    root["attenuation"]["parent_mandate_digest"] = example_for("auth.child_mandate")["attenuation"][
        "parent_mandate_digest"
    ]
    with pytest.raises(SchemaError):
        validate("auth.mandate", root)
    child = example_for("auth.child_mandate")
    child["attenuation"]["parent_mandate_digest"] = None
    with pytest.raises(SchemaError):
        validate("auth.child_mandate", child)


def test_terms_label_order_changes_the_digest_and_key_order_does_not() -> None:
    original = example_for("terms")
    permuted = example_for("terms")
    permuted["observation_slots"] = list(reversed(original["observation_slots"]))
    assert record_digest("terms", original) != record_digest("terms", permuted)
    reordered = {key: original[key] for key in reversed(list(original))}
    assert record_digest("terms", original) == record_digest("terms", reordered)


def test_quote_and_disposition_must_balance() -> None:
    quote = example_for("commerce.quote")
    quote["total"] = "1"
    with pytest.raises(SchemaError):
        validate("commerce.quote", quote)
    disposition = example_for("dispute.disposition")
    disposition["release_amount"] = "1"
    with pytest.raises(SchemaError):
        validate("dispute.disposition", disposition)
    disposition = example_for("dispute.disposition")
    disposition["respondent_authority_id"] = disposition["claimant_authority_id"]
    with pytest.raises(SchemaError):
        validate("dispute.disposition", disposition)


def test_a_disposition_may_name_a_party_at_fault() -> None:
    """Without the field the bytes, and so the digest, are those of a record that never had it."""
    disposition = example_for("dispute.disposition")
    assert "fault_authority_id" not in validate("dispute.disposition", disposition)
    fault = {"fault_authority_id": disposition["respondent_authority_id"], "max_fault_cost": "7"}
    named = {**disposition, **fault}
    assert validate("dispute.disposition", named) == named
    assert record_digest("dispute.disposition", named) != record_digest("dispute.disposition", disposition)
    for value in ("acct-stranger", "", None):
        with pytest.raises(SchemaError):
            validate("dispute.disposition", {**named, "fault_authority_id": value})
    # A fault without its highest cost is no question that an owner could answer, and the reverse says nothing.
    for name in fault:
        with pytest.raises(SchemaError, match="come together"):
            validate("dispute.disposition", {**disposition, name: fault[name]})
    for bad in ("-1", "07", 7, None):
        with pytest.raises(SchemaError):
            validate("dispute.disposition", {**named, "max_fault_cost": bad})


def test_gate_allow_carries_no_reason() -> None:
    gate = example_for("gate.decision")
    gate["reason_codes"] = ["GRANT_RESTRICTED"]
    with pytest.raises(SchemaError):
        validate("gate.decision", gate)
    denied = example_for("gate.decision")
    denied["decision"] = "DENY"
    denied["reason_codes"] = ["GRANT_RESTRICTED"]
    denied["signer_invoked"] = False
    validate("gate.decision", denied)


def test_handler_is_not_a_capability() -> None:
    token = example_for("token")
    token["capabilities"] = ["handler"]
    with pytest.raises(SchemaError):
        validate("token", token)


def test_envelope_attestations_are_outside_the_digest() -> None:
    bare = example_for("wwap.envelope")
    signed = example_for("wwap.envelope")
    signed["att"] = [example_for("signature.block")]
    assert record_digest("wwap.envelope", bare) == record_digest("wwap.envelope", signed)
    signed["payload"]["not_a_field"] = 1
    with pytest.raises(SchemaError):
        validate("wwap.envelope", signed)


def test_procedure_promotion_requires_approval() -> None:
    body = example_for("spine.promotion_decision")
    body["spine_class"] = "PROCEDURES"
    body["outcome"] = "PROMOTE"
    with pytest.raises(SchemaError):
        validate("spine.promotion_decision", body)
    body["owner_approval_digest"] = body["target_revision_digest"]
    validate("spine.promotion_decision", body)


def test_hold_opcode_aliases() -> None:
    assert HOLD_OP_ALIASES == {
        "CAPTURE": "HOLD_SETTLE",
        "RELEASE": "HOLD_RELEASE",
        "REFUND": "HOLD_REFUND_BREACH",
    }


def test_decision_error_is_never_allow() -> None:
    with pytest.raises(ValueError):
        DecisionError(Decision.ALLOW, (ReasonCode.GRANT_RESTRICTED,))


def test_memory_event_chain_starts_at_one() -> None:
    body = example_for("spine.memory_event")
    body["prev_digest"] = body["subject_rev"]
    with pytest.raises(SchemaError):
        validate("spine.memory_event", body)


def test_royalty_basis_points_must_sum() -> None:
    body = example_for("royalty_policy")
    body["fee_split"][0]["basis_points"] = 7001
    with pytest.raises(SchemaError):
        validate("royalty_policy", body)


def test_bond_cap_is_at_least_the_base() -> None:
    body = example_for("bond.terms")
    body["cap_amount"] = "1"
    with pytest.raises(SchemaError):
        validate("bond.terms", body)


def test_sealed_box_nonce_length() -> None:
    body = example_for("access.release")
    body["aead_nonce"] = "aa"
    with pytest.raises(SchemaError):
        validate("access.release", body)

"""Amendment 5: constant types, outbound binding, gated evidence, retired dispatch names."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from wwaa_core.canonical import CanonicalError, dumps, loads_strict
from wwaa_core.dst import digest_text
from wwaa_core.errors import (
    API_ERROR_STATUS,
    BORDER_REASONS,
    DENY_REASONS,
    POC_REASONS,
    ApiErrorCode,
    ReasonCode,
)
from wwaa_core.types import REGISTRY, SchemaError, example_for, record_digest, validate
from wwaa_core.types.examples import D
from wwaa_core.types.signing import (
    NOT_PRODUCED,
    SIGNING_USE_NOTE,
    KeyRole,
    SignerOp,
    SignPurpose,
    admit,
)

pytestmark = pytest.mark.unit

_CHECKPOINT_DIGEST = (
    "s512:71cebbd3dedad18bc83d195ab0cf1454c260e737dc5d92f7841e29d7b15f11dc"
    "ae3cc54e85015a54c835bef49f352897c0efa3fd51fc4f715d5b42783a0ab5a7"
)
_CONTEXT_DIGEST = (
    "s512:a0ceaabdc595d3dfc91232ef0f7586995efb42683a181b3bc6a5fe9356b5540e"
    "5dadb2d01861fafe9165d482ef9f8cdab1832caa57848f5454b164fdcabb18ec"
)
_REGISTRY = Path("protocol/schemas/registry")


def _digest(type_id: str) -> str:
    return digest_text(record_digest(type_id, example_for(type_id)))


def test_every_committed_example_still_validates() -> None:
    """Re-validate each registered example. Constant checking must not move a digest."""
    names = sorted(REGISTRY)
    assert names
    for type_id in names:
        validate(type_id, example_for(type_id))
    assert _digest("ledger.checkpoint") == _CHECKPOINT_DIGEST
    assert _digest("signed.context") == _CONTEXT_DIGEST
    assert "effect_payload_type" not in example_for("action_intent")
    assert "effect_payload_digest" not in example_for("action_intent")
    assert "action_intent" not in example_for("signer.request")["evidence"]
    assert "authorization" not in example_for("signer.request")["evidence"]


def test_integer_constant_rejects_json_true_and_a_float() -> None:
    raw = dumps(example_for("wwap.envelope"))
    parsed = loads_strict(raw.replace(b'"v":1', b'"v":true', 1))
    assert parsed["v"] is True
    with pytest.raises(SchemaError, match="expected 1"):
        validate("wwap.envelope", parsed)
    direct = example_for("wwap.envelope")
    direct["v"] = 1.0
    with pytest.raises(SchemaError, match="expected 1"):
        validate("wwap.envelope", direct)
    with pytest.raises(CanonicalError):
        loads_strict(b'{"v":1.0}')
    assert validate("wwap.envelope", example_for("wwap.envelope"))["v"] == 1


def test_verify_request_version_rejects_json_true() -> None:
    request = example_for("verify.request")
    request["v"] = True
    with pytest.raises(SchemaError, match="expected 1"):
        validate("verify.request", request)
    assert validate("verify.request", example_for("verify.request"))["v"] == 1


def test_boolean_constant_rejects_an_integer() -> None:
    allocation = example_for("royalty.allocation")
    allocation["finalized"] = 1
    with pytest.raises(SchemaError, match="expected True"):
        validate("royalty.allocation", allocation)
    assert validate("royalty.allocation", example_for("royalty.allocation"))["finalized"] is True


def test_effect_payload_is_both_or_neither() -> None:
    intent = example_for("action_intent")
    intent["effect_payload_type"] = "route.interest"
    with pytest.raises(SchemaError, match="supplied together"):
        validate("action_intent", intent)
    intent = example_for("action_intent")
    intent["effect_payload_digest"] = D(80)
    with pytest.raises(SchemaError, match="supplied together"):
        validate("action_intent", intent)
    intent = example_for("action_intent")
    intent["effect_payload_type"] = "not-a-record"
    intent["effect_payload_digest"] = D(80)
    with pytest.raises(SchemaError, match="closed set"):
        validate("action_intent", intent)
    payload = example_for("route.interest")
    payload_digest = digest_text(record_digest("route.interest", payload))
    intent = example_for("action_intent")
    intent["effect_payload_type"] = "route.interest"
    intent["effect_payload_digest"] = payload_digest
    validated = validate("action_intent", intent)
    assert validated["effect_payload_digest"] == payload_digest


def _gated_request(*, payload_digest: str | None = None, effect: bool = True) -> dict:
    payload = example_for("route.interest")
    bound = digest_text(record_digest("route.interest", payload))
    intent = example_for("action_intent")
    if effect:
        intent["effect_payload_type"] = "route.interest"
        intent["effect_payload_digest"] = bound
    authorization = example_for("authorization")
    authorization["action_intent_digest"] = digest_text(record_digest("action_intent", intent))
    context = example_for("signed.context")
    context["purpose"] = "WWAP_ENVELOPE"
    context["payload_digest"] = bound if payload_digest is None else payload_digest
    request = example_for("signer.request")
    request["type"] = "SIGN_WWAP_ENVELOPE"
    request["m"] = context
    request["payload_type"] = "route.interest"
    request["payload"] = payload
    request["evidence"]["action_intent"] = intent
    request["evidence"]["authorization"] = authorization
    return request


def test_envelope_request_carries_the_intent_the_authorization_and_the_outbound_record() -> None:
    admitted = admit(
        frozenset({SignerOp.SIGN_WWAP_ENVELOPE}),
        KeyRole.DELEGATE,
        _gated_request(),
    )
    assert admitted["payload_type"] == "route.interest"
    assert admitted["m"]["payload_digest"] == admitted["evidence"]["action_intent"]["effect_payload_digest"]
    assert admitted["evidence"]["mandate_chain"] == []


def test_gated_evidence_must_agree_and_only_on_an_envelope() -> None:
    half = _gated_request()
    del half["evidence"]["authorization"]
    with pytest.raises(SchemaError, match="supplied together"):
        validate("signer.request", half)
    other = _gated_request()
    other["type"] = "SIGN_DISPATCH"
    other["payload_type"] = "dispatch.envelope"
    other["payload"] = example_for("dispatch.envelope")
    with pytest.raises(SchemaError, match="SIGN_WWAP_ENVELOPE"):
        validate("signer.request", other)
    missing = _gated_request()
    del missing["payload"]
    del missing["payload_type"]
    with pytest.raises(SchemaError, match="payload_type"):
        validate("signer.request", missing)
    mismatched = _gated_request(payload_digest=D(81))
    with pytest.raises(SchemaError, match="effect_payload_digest"):
        validate("signer.request", mismatched)
    named = _gated_request()
    named["evidence"]["authorization"]["action_intent_digest"] = D(82)
    with pytest.raises(SchemaError, match="action intent"):
        validate("signer.request", named)
    without_effect = admit(
        frozenset({SignerOp.SIGN_WWAP_ENVELOPE}),
        KeyRole.DELEGATE,
        _gated_request(effect=False),
    )
    assert "effect_payload_digest" not in without_effect["evidence"]["action_intent"]


def test_dispatch_names_remain_registered_and_are_marked_unused() -> None:
    assert SignPurpose.DISPATCH.value == "DISPATCH"
    assert SignerOp.SIGN_DISPATCH.value == "SIGN_DISPATCH"
    assert NOT_PRODUCED["sign_purposes"] == ("DISPATCH",)
    assert NOT_PRODUCED["signer_ops"] == ("SIGN_DISPATCH",)
    document = json.loads((_REGISTRY / "signing_use.v1.json").read_text(encoding="utf-8"))
    assert document == {
        "note": SIGNING_USE_NOTE,
        "sign_purposes": ["DISPATCH"],
        "signer_ops": ["SIGN_DISPATCH"],
    }
    assert SIGNING_USE_NOTE == "registered, not produced, accepted nowhere"
    purposes = json.loads((_REGISTRY / "sign_purposes.v1.json").read_text(encoding="utf-8"))
    operations = json.loads((_REGISTRY / "signer_ops.v1.json").read_text(encoding="utf-8"))
    assert "DISPATCH" in purposes
    assert "SIGN_DISPATCH" in operations


def test_reason_codes_for_the_trust_path_refusals() -> None:
    assert ReasonCode.PAYLOAD_DIGEST_MISMATCH in BORDER_REASONS
    assert ReasonCode.OPERATION_ID_MISMATCH in BORDER_REASONS
    assert ReasonCode.APPROVAL_CONSUMED in POC_REASONS
    assert ReasonCode.APPROVAL_CONSUMED not in DENY_REASONS
    assert ApiErrorCode.REVISION_CONFLICT.value == "REVISION_CONFLICT"
    assert API_ERROR_STATUS[ApiErrorCode.REVISION_CONFLICT] == 409
    assert not any(code.value == "HEAD_CONFLICT" for code in ReasonCode)
    assert not any(code.value == "REVISION_CONFLICT" for code in ReasonCode)
    decision = example_for("gate.decision")
    decision["decision"] = "DENY"
    decision["sub_state"] = None
    for code in ("PAYLOAD_DIGEST_MISMATCH", "OPERATION_ID_MISMATCH", "APPROVAL_CONSUMED"):
        decision["reason_codes"] = [code]
        assert validate("gate.decision", decision)["reason_codes"] == [code]

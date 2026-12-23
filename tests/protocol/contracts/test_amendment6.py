"""Amendment 6: delegate key on a mandate, acceptance binding, owner approval."""

from __future__ import annotations

import pytest
from wwaa_core.broker._pending_contract import (
    action_intent_digest_with_effect,
    validate_action_intent_with_effect,
    validate_signed_context_with_mandate,
)
from wwaa_core.canonical import dumps
from wwaa_core.dst import digest_text
from wwaa_core.types import REGISTRY, SchemaError, digest_body, example_for, record_digest, validate
from wwaa_core.types.commerce import acceptance_without_authorisation_example
from wwaa_core.types.examples import D
from wwaa_core.types.signing import KeyRole, SignerOp, admit

pytestmark = pytest.mark.unit

_CHECKPOINT_DIGEST = (
    "s512:71cebbd3dedad18bc83d195ab0cf1454c260e737dc5d92f7841e29d7b15f11dc"
    "ae3cc54e85015a54c835bef49f352897c0efa3fd51fc4f715d5b42783a0ab5a7"
)
_CONTEXT_DIGEST = (
    "s512:a0ceaabdc595d3dfc91232ef0f7586995efb42683a181b3bc6a5fe9356b5540e"
    "5dadb2d01861fafe9165d482ef9f8cdab1832caa57848f5454b164fdcabb18ec"
)
_MANDATE_DIGEST = (
    "s512:21eb86d2e47692481777a0c3d4d395d77054533f38ba8f5178392c4b8b72e5e9"
    "ce57723cd1d884dc70d12bdbedca3edd8bc93dfff04d97b722d42571d7871291"
)
_CHILD_DIGEST = (
    "s512:1a6895c8434f43b6911604c9bb5b472128f664d2dfbba9d666dac972d68b83c6"
    "539d4eddfd96d170ada3e9cea7ac53279988bc7636847f611624f16ec4e48b9a"
)
_ACCEPTANCE_DIGEST = (
    "s512:adcc0064737e057984eb625c5ef0a79b05d50ea96d74ab41a599012808f42b59"
    "7becec6d3591d53585ece68cdca3bfce0f60f0af3ab375e548d57ed792d6ed25"
)
_REQUEST_DIGEST = (
    "s512:0035d2e158a8b64c445c356485d2e36d83d6fe81dbc954ff38802f828437b94d"
    "876833926edea47a93150797752586a71eaea1fdf3d2fcab8f99f2e49ee14cdc"
)


def _digest(type_id: str) -> str:
    return digest_text(record_digest(type_id, example_for(type_id)))


def _field(type_id: str, name: str):
    for field in REGISTRY[type_id].fields:
        if field.name == name:
            return field
    raise AssertionError(name)


def test_published_examples_keep_their_bytes() -> None:
    """New keys are omitted, or the acceptance example still carries its digests."""
    for type_id in REGISTRY:
        validate(type_id, example_for(type_id))
    assert _digest("ledger.checkpoint") == _CHECKPOINT_DIGEST
    assert _digest("signed.context") == _CONTEXT_DIGEST
    assert _digest("auth.mandate") == _MANDATE_DIGEST
    assert _digest("auth.child_mandate") == _CHILD_DIGEST
    assert _digest("commerce.acceptance") == _ACCEPTANCE_DIGEST
    assert _digest("signer.request") == _REQUEST_DIGEST
    assert "delegate_key_id" not in example_for("auth.mandate")
    assert "delegate_key_id" not in example_for("auth.child_mandate")
    assert "owner_approval" not in example_for("signer.request")
    acceptance = example_for("commerce.acceptance")
    assert acceptance["action_intent_digest"] == D(35)
    assert acceptance["authorization_digest"] == D(37)
    assert acceptance["dispatch_envelope_digest"] == D(62)


def test_delegate_key_id_is_an_optional_digest() -> None:
    field = _field("auth.mandate", "delegate_key_id")
    assert field.kind == "digest"
    assert field.optional is True
    assert field.null is False
    assert _field("auth.child_mandate", "delegate_key_id").kind == "digest"
    for type_id in ("auth.mandate", "auth.child_mandate"):
        body = example_for(type_id)
        body["delegate_key_id"] = D(4)
        assert validate(type_id, body)["delegate_key_id"] == D(4)
        labelled = example_for(type_id)
        labelled["delegate_key_id"] = "delegate-a"
        with pytest.raises(SchemaError, match="expected s512:"):
            validate(type_id, labelled)


def test_acceptance_authority_digests_are_optional() -> None:
    for name in ("action_intent_digest", "authorization_digest", "dispatch_envelope_digest"):
        assert _field("commerce.acceptance", name).optional is True
    published = validate("commerce.acceptance", example_for("commerce.acceptance"))
    assert published["action_intent_digest"] == D(35)
    bare = validate("commerce.acceptance", acceptance_without_authorisation_example())
    assert "action_intent_digest" not in bare
    assert "authorization_digest" not in bare
    assert "dispatch_envelope_digest" not in bare
    assert bare["quote_digest"] == D(63)
    assert bare["max_total"] == "500000000"
    one = example_for("commerce.acceptance")
    del one["authorization_digest"]
    partial = validate("commerce.acceptance", one)
    assert "authorization_digest" not in partial
    assert partial["action_intent_digest"] == D(35)
    missing = acceptance_without_authorisation_example()
    del missing["quote_digest"]
    with pytest.raises(SchemaError, match="quote_digest"):
        validate("commerce.acceptance", missing)


def _decision_request(owner_approval):
    context = example_for("signed.context")
    context["purpose"] = "SPINE_DECISION"
    request = example_for("signer.request")
    request["type"] = "SIGN_SPINE_DECISION"
    request["m"] = context
    request["payload_type"] = "spine.promotion_decision"
    request["payload"] = example_for("spine.promotion_decision")
    request["owner_approval"] = owner_approval
    return request


def test_owner_approval_is_validated_on_a_memory_decision() -> None:
    approval = example_for("spine.owner_approval")
    admitted = admit(
        frozenset({SignerOp.SIGN_SPINE_DECISION}),
        KeyRole.ADJUDICATOR,
        _decision_request(approval),
    )
    assert admitted["owner_approval"]["kind"] == "PROMOTION_APPROVAL"
    assert admitted["payload_type"] == "spine.promotion_decision"
    nulled = validate("signer.request", _decision_request(None))
    assert nulled["owner_approval"] is None
    without_payload = example_for("signer.request")
    without_payload["type"] = "SIGN_SPINE_DECISION"
    without_payload["m"] = example_for("signed.context")
    without_payload["m"]["purpose"] = "SPINE_DECISION"
    without_payload["owner_approval"] = approval
    admitted_bare = admit(
        frozenset({SignerOp.SIGN_SPINE_DECISION}),
        KeyRole.ADJUDICATOR,
        without_payload,
    )
    assert "payload" not in admitted_bare
    assert admitted_bare["owner_approval"]["subject_digest"] == approval["subject_digest"]
    broken = example_for("spine.owner_approval")
    broken["kind"] = "NOT_A_KIND"
    with pytest.raises(SchemaError, match="closed set"):
        validate("signer.request", _decision_request(broken))
    public = example_for("signer.request")
    public["owner_approval"] = approval
    with pytest.raises(SchemaError, match="unknown fields: owner_approval"):
        validate("signer.request", public)
    envelope = example_for("signer.request")
    envelope["type"] = "SIGN_WWAP_ENVELOPE"
    # Since 2026-12-23 an envelope can carry the owner's approval of one action, but only all of it.
    envelope["owner_approval"] = approval
    with pytest.raises(SchemaError, match="supplied together"):
        validate("signer.request", envelope)
    envelope["owner_approval_signature"] = example_for("signature.block")
    with pytest.raises(SchemaError, match="must name this approval"):
        validate("signer.request", envelope)
    del envelope["owner_approval"]
    with pytest.raises(SchemaError, match="supplied together"):
        validate("signer.request", envelope)


def test_gate_shim_live_path_matches_the_frozen_validators() -> None:
    """Live helpers call validate and record_digest. Required flags are the call site."""
    mandate = _field("signed.context", "mandate_digest")
    effect_type = _field("action_intent", "effect_payload_type")
    effect_digest = _field("action_intent", "effect_payload_digest")
    assert mandate.kind == "digest" and mandate.optional is True and mandate.null is False
    assert effect_type.kind == "enum" and effect_type.optional is True and effect_type.null is False
    assert "commerce.acceptance" in effect_type.args["values"]
    assert effect_digest.kind == "digest" and effect_digest.optional is True and effect_digest.null is False

    named = example_for("signed.context")
    named["mandate_digest"] = D(21)
    frozen_named = validate("signed.context", named)
    assert validate_signed_context_with_mandate(named) == frozen_named
    assert validate_signed_context_with_mandate(named, require_mandate_digest=False) == frozen_named
    assert dumps(digest_body("signed.context", frozen_named)) == dumps(frozen_named)
    assert frozen_named["mandate_digest"] == D(21)

    plain = example_for("signed.context")
    assert "mandate_digest" not in plain
    frozen_plain = validate("signed.context", plain)
    assert validate_signed_context_with_mandate(plain, require_mandate_digest=False) == frozen_plain
    with pytest.raises(SchemaError, match="mandate_digest is required"):
        validate_signed_context_with_mandate(plain)
    nulled = example_for("signed.context")
    nulled["mandate_digest"] = None
    with pytest.raises(SchemaError, match="null is not allowed"):
        validate_signed_context_with_mandate(nulled, require_mandate_digest=False)

    payload = example_for("route.interest")
    bound = digest_text(record_digest("route.interest", payload))
    intent = example_for("action_intent")
    intent["effect_payload_type"] = "route.interest"
    intent["effect_payload_digest"] = bound
    frozen_intent = validate("action_intent", intent)
    assert validate_action_intent_with_effect(intent) == frozen_intent
    assert validate_action_intent_with_effect(intent, require_effect_binding=False) == frozen_intent
    assert action_intent_digest_with_effect(intent) == digest_text(record_digest("action_intent", frozen_intent))
    assert dumps(digest_body("action_intent", frozen_intent)) == dumps(frozen_intent)

    bare_intent = example_for("action_intent")
    frozen_bare = validate("action_intent", bare_intent)
    assert validate_action_intent_with_effect(bare_intent, require_effect_binding=False) == frozen_bare
    with pytest.raises(SchemaError, match="are required"):
        validate_action_intent_with_effect(bare_intent)
    assert action_intent_digest_with_effect(bare_intent) == digest_text(
        record_digest("action_intent", frozen_bare)
    )

    half = example_for("action_intent")
    half["effect_payload_type"] = "route.interest"
    with pytest.raises(SchemaError, match="supplied together"):
        validate("action_intent", half)
    with pytest.raises(SchemaError, match="supplied together"):
        validate_action_intent_with_effect(half, require_effect_binding=False)
    unknown = example_for("action_intent")
    unknown["effect_payload_type"] = "not-a-record"
    unknown["effect_payload_digest"] = D(80)
    with pytest.raises(SchemaError, match="closed set"):
        validate_action_intent_with_effect(unknown, require_effect_binding=False)

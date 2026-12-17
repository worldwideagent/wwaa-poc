"""Amendment 1: caps, reason codes, slots, chain records, grants, signer and memory."""

from __future__ import annotations

import pytest
from wwaa_core.canonical import dumps
from wwaa_core.dst import DOMAIN_TAGS, FIXTURE_ASSET_ID, TAGS, digest_text
from wwaa_core.errors import BORDER_REASONS, INDETERMINATE_REASONS, ReasonCode
from wwaa_core.types import SchemaError, example_for, record_digest, validate
from wwaa_core.types.examples import D

pytestmark = pytest.mark.unit

_CHECKPOINT_DIGEST = (
    "s512:71cebbd3dedad18bc83d195ab0cf1454c260e737dc5d92f7841e29d7b15f11dc"
    "ae3cc54e85015a54c835bef49f352897c0efa3fd51fc4f715d5b42783a0ab5a7"
)
_UNCHANGED = (
    "ledger.checkpoint",
    "auth.mandate",
    "auth.child_mandate",
    "signer.request",
    "signer.response",
    "spine.bom",
    "wwap.envelope",
    "equivocation.evidence",
    "validator.signature",
    "access.release",
)
_NEW_REASONS = (
    "PAYLOAD_DIGEST_MISMATCH",
    "NOT_YET_VALID",
    "VALIDITY_EXPIRED",
    "NONCE_REPLAY",
    "COSIGN_MISSING",
    "COSIGN_SAME_KEY",
    "SLOT_MISMATCH",
)


def _pad(size: int) -> dict[str, str]:
    prefix = len(b'{"pad":""}')
    return {"pad": "a" * (size - prefix)}


def _block(purpose: str, suite: str, payload: str, sig_byte: int) -> dict:
    ctx = example_for("signed.context")
    ctx["purpose"] = purpose
    ctx["suite_id"] = suite
    ctx["payload_digest"] = payload
    return {
        "schema": "wwaa-poc/signature.block/1",
        "alg": suite,
        "key_id": D(4),
        "sig": f"{sig_byte:02x}" * 32,
        "ctx": ctx,
    }


@pytest.mark.parametrize("type_id", _UNCHANGED)
def test_unchanged_examples_keep_their_canonical_bytes(type_id: str) -> None:
    example = example_for(type_id)
    assert dumps(validate(type_id, example)) == dumps(example)


def test_checkpoint_example_digest_is_unchanged() -> None:
    example = example_for("ledger.checkpoint")
    assert digest_text(record_digest("ledger.checkpoint", example)) == _CHECKPOINT_DIGEST
    assert example["status"] == "PROPOSED"


def test_access_release_validates_inside_an_envelope() -> None:
    release = example_for("access.release")
    assert len(release["kem_ciphertext"]) // 2 == 9752
    envelope = example_for("wwap.envelope")
    envelope["type"] = "access.release"
    envelope["payload"] = release
    validated = validate("wwap.envelope", envelope)
    assert validated["payload"]["kem_ciphertext"] == release["kem_ciphertext"]


def test_envelope_payload_of_65536_bytes_is_not_capped() -> None:
    envelope = example_for("wwap.envelope")
    envelope["payload"] = _pad(65536)
    assert len(dumps(envelope["payload"])) == 65536
    with pytest.raises(SchemaError, match="unknown fields"):
        validate("wwap.envelope", envelope)


def test_envelope_payload_of_65537_bytes_is_inside_the_amended_cap() -> None:
    """Amendment 2 raised the cap. 65,537 bytes fail as the wrong record, not the cap."""
    envelope = example_for("wwap.envelope")
    envelope["payload"] = _pad(65537)
    assert len(dumps(envelope["payload"])) == 65537
    with pytest.raises(SchemaError, match="unknown fields"):
        validate("wwap.envelope", envelope)


def test_new_reason_codes_are_border_deny_class() -> None:
    for name in _NEW_REASONS:
        code = ReasonCode[name]
        assert code in BORDER_REASONS
        assert code not in INDETERMINATE_REASONS
    decision = example_for("gate.decision")
    decision["decision"] = "DENY"
    decision["sub_state"] = None
    decision["reason_codes"] = ["NOT_YET_VALID"]
    assert validate("gate.decision", decision)["reason_codes"] == ["NOT_YET_VALID"]
    decision["decision"] = "INDETERMINATE"
    decision["sub_state"] = "STALE"
    with pytest.raises(SchemaError):
        validate("gate.decision", decision)


def test_observation_slot_is_required_and_labelled() -> None:
    statement = example_for("obs.statement")
    assert statement["observation_slot"] == "poc:alpha"
    validate("obs.statement", statement)
    del statement["observation_slot"]
    with pytest.raises(SchemaError, match="observation_slot"):
        validate("obs.statement", statement)
    statement = example_for("obs.statement")
    statement["observation_slot"] = "not-a-label"
    with pytest.raises(SchemaError, match="label"):
        validate("obs.statement", statement)


def test_validator_signature_allows_128f_only_with_the_test_profile() -> None:
    vote = example_for("validator.signature")
    vote["signature"]["ctx"]["suite_id"] = "slh-dsa-shake-128f"
    validate("validator.signature", vote)
    vote["signature"] = _block("CHECKPOINT", "slh-dsa-shake-128f", vote["body_digest"], 0x41)
    with pytest.raises(SchemaError, match="128s"):
        validate("validator.signature", vote)
    vote["signing_profile"] = "test-128f"
    validate("validator.signature", vote)
    vote["signing_profile"] = "production-128s"
    with pytest.raises(SchemaError, match="128s"):
        validate("validator.signature", vote)


def test_equivocation_checkpoint_form_accepts_128f_only_with_the_marker() -> None:
    evidence = example_for("equivocation.evidence")
    evidence["slot_type"] = "checkpoint"
    validate("equivocation.evidence", evidence)
    evidence["first_signature"] = _block(
        "CHECKPOINT", "slh-dsa-shake-128f", evidence["first_body_digest"], 0x42
    )
    evidence["second_signature"] = _block(
        "CHECKPOINT", "slh-dsa-shake-128f", evidence["second_body_digest"], 0x43
    )
    with pytest.raises(SchemaError, match="128s"):
        validate("equivocation.evidence", evidence)
    evidence["signing_profile"] = "test-128f"
    validate("equivocation.evidence", evidence)


def test_equivocation_observation_slot() -> None:
    evidence = example_for("equivocation.evidence")
    evidence["slot_type"] = "observation"
    for name in ("issuer", "log_namespace", "branch_id", "sequence"):
        evidence[name] = None
    evidence["subject_ref"] = D(70)
    evidence["role"] = "poc:observer"
    evidence["kind"] = "poc:mark"
    evidence["observation_slot"] = "poc:alpha"
    evidence["first_signature"] = _block(
        "WWAP_ENVELOPE", "slh-dsa-shake-128f", evidence["first_body_digest"], 0x42
    )
    evidence["second_signature"] = _block(
        "WWAP_ENVELOPE", "slh-dsa-shake-128f", evidence["second_body_digest"], 0x43
    )
    validate("equivocation.evidence", evidence)
    del evidence["observation_slot"]
    with pytest.raises(SchemaError, match="observation_slot"):
        validate("equivocation.evidence", evidence)
    evidence["observation_slot"] = "poc:alpha"
    evidence["second_signature"] = _block(
        "CHECKPOINT", "slh-dsa-shake-128f", evidence["second_body_digest"], 0x44
    )
    with pytest.raises(SchemaError, match="WWAP_ENVELOPE"):
        validate("equivocation.evidence", evidence)


def test_chain_records_match_the_package_shapes() -> None:
    manifest = validate("compartment.manifest", example_for("compartment.manifest"))
    assert manifest["compartments"][0]["label"] == "holds-disputes"
    assert manifest["compartments"][0]["schema"] == "wwaa-poc/compartment.leaf/1"
    assert len(manifest["compartments"][0]["blinding"]) == 64
    finalized = validate("finalized.checkpoint", example_for("finalized.checkpoint"))
    assert finalized["status"] == "ISSUED_FINAL"
    assert finalized["signing_profile"] == "production-128s"
    assert finalized["body"]["status"] == "PROPOSED"
    assert finalized["body_digest"] == finalized["signatures"][0]["body_digest"]
    assert TAGS["compartment.manifest"] == "wwaa-poc/v1/compartment.manifest"


def test_per_action_limits_are_optional_integer_strings() -> None:
    for type_id in ("auth.mandate", "auth.child_mandate"):
        body = example_for(type_id)
        assert "per_action_limits" not in validate(type_id, body)
        body["per_action_limits"] = [
            {"action_kind": "PAY_HOLD", "asset_id": FIXTURE_ASSET_ID, "max_amount": "600000000"}
        ]
        assert validate(type_id, body)["per_action_limits"][0]["max_amount"] == "600000000"
        body["per_action_limits"][0]["max_amount"] = "01"
        with pytest.raises(SchemaError):
            validate(type_id, body)


def test_rights_grant_carries_allowed_and_denied_actions() -> None:
    grant = validate("rights.grant", example_for("rights.grant"))
    assert grant["denied_actions"] == ["AI_TRAINING", "REDISTRIBUTE"]
    assert grant["consult_only"] is False
    assert grant["consented_quote_digest"] is None


def test_signer_request_accepts_the_daemon_fields_and_still_signs_context() -> None:
    request = example_for("signer.request")
    request["type"] = "SIGN_DISPATCH"
    request["payload_type"] = "dispatch.envelope"
    request["payload"] = example_for("dispatch.envelope")
    request["m"] = example_for("signed.context")
    request["m"]["purpose"] = "DISPATCH"
    request["recheck_context"] = {
        "mandate_chain": [
            {"body": example_for("auth.mandate"), "signature": example_for("signature.block")}
        ],
        "public_keys": {"acct-a": example_for("key")},
        "current_epoch": 4,
        "amount": "10",
        "fee_amount": 2,
        "asset_id": FIXTURE_ASSET_ID,
        "action_kind": "PAY_HOLD",
        "per_action_limits": {
            D(8): [{"action_kind": "PAY_HOLD", "asset_id": FIXTURE_ASSET_ID, "max_amount": "5"}]
        },
    }
    validated = validate("signer.request", request)
    assert validated["m"]["schema"] == "wwaa-poc/signed.context/1"
    assert validated["recheck_context"]["amount"] == 10
    assert validated["payload"]["schema"] == "wwaa-poc/dispatch.envelope/1"
    request["payload_type"] = "auth.mandate"
    with pytest.raises(SchemaError, match="does not accept"):
        validate("signer.request", request)


def test_signer_decapsulation_envelope_and_cold_fields() -> None:
    request = example_for("signer.request")
    request["type"] = "KEM_DECAPSULATE"
    request["kem_ciphertext"] = "ab"
    envelope = example_for("wwap.envelope")
    envelope["type"] = "access.release"
    envelope["payload"] = example_for("access.release")
    request["envelope"] = envelope
    request["sender_key"] = example_for("key")
    validated = validate("signer.request", request)
    assert validated["envelope"]["payload"]["kem_ciphertext"] == envelope["payload"]["kem_ciphertext"]

    policy = example_for("signer.request")
    policy["type"] = "APPLY_POLICY_UPDATE"
    policy["policy_update"] = example_for("client.rebind")
    policy["cold_root_signature"] = example_for("signature.block")
    policy["activate_pending_key"] = False
    assert validate("signer.request", policy)["policy_update"]["schema"] == "wwaa-poc/client.rebind/1"

    cold = example_for("signer.request")
    cold["type"] = "SIGN_ROOT_MANDATE"
    cold["payload_type"] = "auth.mandate"
    cold["payload"] = example_for("auth.mandate")
    cold["approval_code"] = "approve-1"
    assert validate("signer.request", cold)["approval_code"] == "approve-1"
    cold["approval_code"] = "short"
    with pytest.raises(SchemaError):
        validate("signer.request", cold)


def test_response_stats_accepts_both_socket_shapes() -> None:
    response = example_for("signer.response")
    response["stats"] = {
        "accepted_connections": 1,
        "op_connections": 1,
        "signed_count": 1,
        "decapsulated_count": 0,
        "refused_count": 0,
        "indeterminate_count": 0,
        "audit_lines": 0,
        "policy_epoch": "1",
        "ops": {"SIGN_DISPATCH": 1},
        "sockets": {"delegate": 1},
    }
    assert validate("signer.response", response)["stats"]["sockets"]["delegate"] == 1
    response["stats"] = {
        "accepted_connections": 1,
        "op_connections": 1,
        "signed_count": 1,
        "refused_count": 0,
        "audit_lines": 0,
        "ops": {},
        "signatures_by_owner": {"acct-a": 1},
    }
    assert validate("signer.response", response)["stats"]["signatures_by_owner"]["acct-a"] == 1


def test_spine_bom_full_revision_and_promotion_event() -> None:
    full = "s512:" + "ab" * 64
    bom = example_for("spine.bom")
    bom["artifact"]["revision_id"] = full
    bom["dependencies"][0]["ref"]["revision_id"] = full
    bom["dependencies"][0]["status"] = "PROMOTION_REQUESTED"
    bom["term_cid"] = D(93)
    bom["mandate_id"] = "mandate-1"
    bom["artifact"]["kind"] = "PROCEDURE"
    bom["contributors"] = [{"contributor_id": "source-a", "weight": 60}, {"contributor_id": "source-b", "weight": 40}]
    validated = validate("spine.bom", bom)
    assert validated["artifact"]["revision_id"] == full
    assert validated["dependencies"][0]["status"] == "PROMOTION_REQUESTED"
    answer = example_for("spine.bom")
    answer["contributors"] = [{"contributor_id": "source-a", "weight": 1}]
    with pytest.raises(SchemaError, match="contributor"):
        validate("spine.bom", answer)
    procedure = example_for("spine.bom")
    procedure["artifact"]["kind"] = "PROCEDURE"
    validate("spine.bom", procedure)
    event = example_for("spine.memory_event")
    event["event_type"] = "PROMOTION_REQUESTED"
    assert validate("spine.memory_event", event)["event_type"] == "PROMOTION_REQUESTED"
    assert DOMAIN_TAGS["spine.payload"] == "wwaa-poc/v1/spine.payload"
    assert DOMAIN_TAGS["signer.audit"] == "wwaa-poc/v1/signer.audit"
    assert DOMAIN_TAGS["cold.approval_code"] == "wwaa-poc/v1/cold.approval_code"

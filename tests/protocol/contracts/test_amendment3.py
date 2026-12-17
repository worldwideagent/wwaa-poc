"""Amendment 3: acts 2-4 records that were still open, without rewriting examples."""

from __future__ import annotations

import pytest
from wwaa_core.canonical import dumps
from wwaa_core.dst import FIXTURE_ASSET_ID, digest_text
from wwaa_core.errors import DENY_REASONS, INDETERMINATE_REASONS, SUBSTATE_REASONS, ReasonCode, SubState
from wwaa_core.types import REGISTRY, SchemaError, example_for, record_digest, validate
from wwaa_core.types.examples import D
from wwaa_core.types.ledger import ZERO_POSTING

pytestmark = pytest.mark.unit

_CHECKPOINT_DIGEST = (
    "s512:71cebbd3dedad18bc83d195ab0cf1454c260e737dc5d92f7841e29d7b15f11dc"
    "ae3cc54e85015a54c835bef49f352897c0efa3fd51fc4f715d5b42783a0ab5a7"
)
_UNCHANGED = {
    "ledger.checkpoint": _CHECKPOINT_DIGEST,
    "ledger.payload.hold_freeze_slice": (
        "s512:bff0c347a0535f57ae8b1af0221ade4395769d3f28524608b1f7cc4d5a2e48a2"
        "81a0ba1b1196e10d8d74c24ef00d709cc7cda77dfffa18cb3d92e058fe16ab83"
    ),
    "ledger.payload.policy_update": (
        "s512:cbca398a4ae9c92eed45fabe5f62a5a186aca65374e68f39fea0998a7a377ee5"
        "8688d6ec1c42ad050d574fa017929d912ca102ae7dcd894f86f54e1ef23ef34a"
    ),
    "ledger.supplement.policy_update": (
        "s512:36393e07a17a65248d5fdc95b2e1ac46725408954b05cc7a00812664b1dfc308"
        "c6cf020b84cf01de9e584c17941ba75c1b21daf4a251dab2c42db5cea8c37353"
    ),
    "ledger.transaction": (
        "s512:968cfa6f8172e0dd731db9e260ef98dcf42834d2f9de1eb113d324665b5f9beb"
        "bed92b6af7639022586211997561fac15829007add3f742d464507bcb64cc54e"
    ),
    "decision.record": (
        "s512:466711d033a8397f1dda1dcea23cc2b0cca9bcb1aab5c2d813aa5f955891e4b7"
        "4c474d42f1140f70b54f55951d60af74ea402a89af806532557f269d60c56844"
    ),
    "equivocation.evidence": (
        "s512:225a6c724fc5112f3cdfa61329a6a9cf2f659a08698cb8d84e93ae3873bd1e57"
        "98e25a1c7dd6149bc085217c7b7739030d730c90761365e7e165d990984f2d91"
    ),
    "obs.statement": (
        "s512:929388dce1a2e46880d5dda2f53cdc8d5e794166fd9106eeaa860f3017a4397c"
        "0077a644a5166918ca46df06be4ac2218bcaaef7ddf90293dc11688470faafa8"
    ),
    "client.rebind": (
        "s512:d1c241cb9847a9e30363ea3f2b7b5088d7dc2067a9395e278698cc39560f2245"
        "bb7f06a72ffa5afc6b3fbf9164e9438b9bf2903dc7616211d498a9b1b6d6a93a"
    ),
    "auth.policy_update": (
        "s512:910411d30b396e021dd4295e9c162275f7c68790261e7d8e9d5ddd97925f58f7"
        "ea28db2eb7855077ce949ce9e03f1cf241591d140504941fd47c7cbb668de873"
    ),
    "draft_intent": (
        "s512:f540d2ee21d43b2bf61021671cbb55a5cde27850ee1483db5bff87d4092b7b37"
        "d8fcc4469aee5b72381487ec0d25fa2ead86971ca3468cd696ff997575afc64b"
    ),
    "active_state.summary": (
        "s512:706a90373ec52f188f6ade09fa71183c58ca3faaecea5bb636c26e4af1e39b71"
        "b699413db08dc2e4a9712263d0205797bf54d1631cdb4a6d255a8d4b2deb5222"
    ),
    "bundle.manifest": (
        "s512:5d6da1602b86ce8fd27979d34150a500751f03dc90699c60bc39fd2ca4c16fbd"
        "6953c7c1a497977431baff1569ca635b6259d7b4ca40ac5f1742a750bb7108ae"
    ),
    "royalty_policy": (
        "s512:8c194ba1ac6089d7f295d5d443f47399b31710dd093897277fd39a62cb45d925"
        "f7971623e1c4043197500ba88513b1093c150b0b852dda4b997d5f1e85662241"
    ),
    "spine.bom": (
        "s512:26d40563eea0e2522bac8897adb841692e2fdcb3deabf90891373a22b4a618f8"
        "7f7787991814cb0da61f56dae4ff55ac053c0c0c48dc3cdaeb11ff2a735abaf6"
    ),
    "ledger.payload.bond_freeze": (
        "s512:8b7b56f56896d665f8c9876111ae8c910236913f8d428beab2903a4b80e863bc"
        "6e2356dc4fd95b0639e39f587599626206700305de1c7668dc3838e59a30f49b"
    ),
    "ledger.payload.bond_slash": (
        "s512:100e97ae789ec4950f00c728005262ccdf0681238d42afa8d912873f814fc1da"
        "3c28a998cff5a0059e108df632ab67a76fd072c5b36ffb0c864e7af11c1a543a"
    ),
    "ledger.payload.decision_record": (
        "s512:cbdb73ea8ee892d138c9d8b6d85feae4c635004c231e464c2548c3b4c0d187c7"
        "3feb5795f360a0140318abc987dc33b778131e22dd85db47b1da101bc9791efe"
    ),
}
_FREEZE_FIELDS = {
    "schema",
    "asset_id",
    "exponent",
    "hold_id",
    "slice_id",
    "hold_account",
    "frozen_account",
    "amount",
}


def _digest(type_id: str) -> str:
    return digest_text(record_digest(type_id, example_for(type_id)))


@pytest.mark.parametrize("type_id", sorted(_UNCHANGED))
def test_existing_examples_keep_their_digests(type_id: str) -> None:
    assert _digest(type_id) == _UNCHANGED[type_id]


def test_checkpoint_example_digest_is_unchanged() -> None:
    assert _digest("ledger.checkpoint") == _CHECKPOINT_DIGEST


def test_freeze_slice_may_post_nothing_and_may_still_balance() -> None:
    assert "HOLD_FREEZE_SLICE" not in ZERO_POSTING
    assert set(example_for("ledger.payload.hold_freeze_slice")) == _FREEZE_FIELDS
    empty = example_for("ledger.transaction")
    empty["op"] = "HOLD_FREEZE_SLICE"
    empty["postings"] = []
    assert validate("ledger.transaction", empty)["postings"] == []
    balanced = example_for("ledger.transaction")
    balanced["op"] = "HOLD_FREEZE_SLICE"
    assert validate("ledger.transaction", balanced)["postings"]
    unbalanced = example_for("ledger.transaction")
    unbalanced["op"] = "HOLD_FREEZE_SLICE"
    unbalanced["postings"][1]["amount"] = "1"
    with pytest.raises(SchemaError, match="unbalanced"):
        validate("ledger.transaction", unbalanced)
    one_side = example_for("ledger.transaction")
    one_side["op"] = "HOLD_FREEZE_SLICE"
    one_side["postings"] = one_side["postings"][:1]
    with pytest.raises(SchemaError, match="at least two"):
        validate("ledger.transaction", one_side)


def test_policy_update_payload_names_exactly_one_attested_digest() -> None:
    payload = example_for("ledger.payload.policy_update")
    assert set(payload) == {"schema", "policy_update_digest"}
    payload["client_rebind_digest"] = D(42)
    with pytest.raises(SchemaError, match="exactly one"):
        validate("ledger.payload.policy_update", payload)
    payload.pop("policy_update_digest")
    payload["unresolved_effects_digest"] = D(223)
    assert validate("ledger.payload.policy_update", payload)["client_rebind_digest"] == D(42)
    payload.pop("client_rebind_digest")
    with pytest.raises(SchemaError, match="exactly one"):
        validate("ledger.payload.policy_update", payload)
    supplement = example_for("ledger.supplement.policy_update")
    assert "client_rebind" not in supplement
    supplement.pop("policy_update")
    supplement["client_rebind"] = example_for("client.rebind")
    assert "client_rebind" in validate("ledger.supplement.policy_update", supplement)
    supplement["policy_update"] = example_for("auth.policy_update")
    with pytest.raises(SchemaError, match="exactly one"):
        validate("ledger.supplement.policy_update", supplement)


def test_rebind_names_the_kem_key_and_the_mandate_without_a_budget_field() -> None:
    rebind = example_for("client.rebind")
    assert "target_kem_key_id" not in rebind
    assert "budget_authority_id" not in rebind
    rebind["target_kem_key_id"] = D(22)
    rebind["mandate_reissue_digest"] = D(36)
    rebind["unresolved_effects_digest"] = D(223)
    validated = validate("client.rebind", rebind)
    assert validated["target_kem_key_id"] == D(22)
    update = example_for("auth.policy_update")
    assert "unresolved_effects_digest" not in update
    update["unresolved_effects_digest"] = D(223)
    assert validate("auth.policy_update", update)["unresolved_effects_digest"] == D(223)


def test_rights_wire_records_the_quote_the_licence_and_the_use() -> None:
    terms = validate("rights.terms", example_for("rights.terms"))
    assert terms["quote_digest"] == D(61)
    licence = validate("rights.license", example_for("rights.license"))
    assert licence["consult_only"] is True
    event = example_for("rights.utilization_event")
    event_digest = digest_text(record_digest("rights.utilization_event", event))
    receipt = example_for("rights.use_receipt")
    receipt["utilization_event_digest"] = event_digest
    assert validate("rights.use_receipt", receipt)["utilization_event_digest"] == event_digest
    del event["event_id"]
    with pytest.raises(SchemaError, match="event_id"):
        validate("rights.utilization_event", event)


def test_procedure_revision_counts_from_one() -> None:
    procedure = example_for("module.procedure")
    procedure["revision"] = "0"
    with pytest.raises(SchemaError, match="revision"):
        validate("module.procedure", procedure)


def test_dispute_reply_binds_evidence_and_disposition_digests() -> None:
    evidence_digest = digest_text(record_digest("dispute.evidence", example_for("dispute.evidence")))
    disposition_digest = digest_text(record_digest("dispute.disposition", example_for("dispute.disposition")))
    case = example_for("dispute.case_intent")
    case["evidence_digest"] = evidence_digest
    assert validate("dispute.case_intent", case)["evidence_digest"] == evidence_digest
    draft = example_for("draft_intent")
    assert set(draft["proposed_params"]) == {"term_cid", "in_reply_to", "app_terms"}
    draft["action_kind"] = "DISPUTE_SUBMIT"
    draft["proposed_params"]["evidence_digest"] = evidence_digest
    draft["proposed_params"]["disposition_digest"] = disposition_digest
    draft["proposed_params"]["hold_id"] = "hold-2"
    draft["proposed_params"]["amount"] = "50000000"
    params = validate("draft_intent", draft)["proposed_params"]
    assert params["evidence_digest"] == evidence_digest
    assert params["disposition_digest"] == disposition_digest
    assert params["amount"] == "50000000"


def test_export_lists_are_optional_and_capped() -> None:
    summary = example_for("active_state.summary")
    assert "term_cids" not in summary
    summary["term_cids"] = [D(30)]
    summary["mandate_digests"] = [D(36)]
    summary["approval_digests"] = [D(37)]
    summary["receipt_digests"] = [D(38)]
    summary["operations"] = [{"operation_id": "op-1", "idem_key": "idem-1", "stage": "CONFIRMED"}]
    summary["carry_anchors"] = [{"hold_id": "hold-1", "amount": "313278", "anchor_digest": D(1)}]
    summary["budget_state"] = {
        "budget_authority_id": "budget-1",
        "asset_id": FIXTURE_ASSET_ID,
        "exponent": 6,
        "spent_amount": "1",
        "remaining_amount": "2",
    }
    summary["unresolved_effects_digest"] = D(223)
    assert validate("active_state.summary", summary)["operations"][0]["idem_key"] == "idem-1"
    summary["term_cids"] = [D(30)] * 65
    with pytest.raises(SchemaError, match="array length"):
        validate("active_state.summary", summary)
    manifest = example_for("bundle.manifest")
    manifest["unresolved_effects_digest"] = D(223)
    manifest["term_cids"] = [D(30)]
    assert validate("bundle.manifest", manifest)["term_cids"] == [D(30)]


def test_import_reports_match_by_canonical_bytes() -> None:
    left = example_for("verify.import_report")
    right = example_for("verify.import_report")
    assert dumps(left) == dumps(right)
    right["items_verified"] = "2"
    assert dumps(right) != dumps(left)
    request = example_for("verify.request")
    manifest_digest = digest_text(record_digest("bundle.manifest", request["manifest"]))
    report = example_for("verify.import_report")
    report["manifest_digest"] = manifest_digest
    response = example_for("verify.response")
    response["report"] = report
    assert validate("verify.response", response)["report"]["manifest_digest"] == manifest_digest
    refused = example_for("verify.response")
    refused["result"] = "REFUSED"
    refused["code"] = "VERIFICATION_UNAVAILABLE"
    refused["report"] = None
    assert validate("verify.response", refused)["report"] is None
    refused["report"] = example_for("verify.import_report")
    with pytest.raises(SchemaError, match="REFUSED"):
        validate("verify.response", refused)


def test_reseal_and_revocation_bind_the_old_delivery_and_the_new_key() -> None:
    reseal = validate("access.reseal_request", example_for("access.reseal_request"))
    revocation = example_for("access.revocation")
    assert revocation["old_sealed_id"] == reseal["old_sealed_id"]
    assert revocation["new_kem_key_id"] == reseal["new_kem_key_id"]
    revocation["reseal_digest"] = digest_text(record_digest("access.reseal_request", reseal))
    assert validate("access.revocation", revocation)["order_ref"] == reseal["order_ref"]


def test_unresolvable_grant_uses_the_existing_stale_code() -> None:
    assert ReasonCode.VERIFICATION_UNAVAILABLE in INDETERMINATE_REASONS
    assert ReasonCode.VERIFICATION_UNAVAILABLE in SUBSTATE_REASONS[SubState.STALE]
    assert ReasonCode.UNTYPED_PROPOSAL in DENY_REASONS
    assert ReasonCode.GRANT_RESTRICTED in DENY_REASONS
    stale = example_for("gate.decision")
    stale["decision"] = "INDETERMINATE"
    stale["sub_state"] = "STALE"
    stale["reason_codes"] = ["VERIFICATION_UNAVAILABLE"]
    stale["signer_invoked"] = False
    assert validate("gate.decision", stale)["reason_codes"] == ["VERIFICATION_UNAVAILABLE"]
    denied = example_for("gate.decision")
    denied["decision"] = "DENY"
    denied["reason_codes"] = ["UNTYPED_PROPOSAL"]
    denied["signer_invoked"] = False
    assert validate("gate.decision", denied)["reason_codes"] == ["UNTYPED_PROPOSAL"]
    grant = example_for("rights.grant")
    assert grant["denied_actions"] == ["AI_TRAINING", "REDISTRIBUTE"]


def test_zero_per_action_limit_is_an_amount_string() -> None:
    mandate = example_for("auth.mandate")
    mandate["per_action_limits"] = [
        {"action_kind": "OBSERVE", "asset_id": FIXTURE_ASSET_ID, "max_amount": "0"}
    ]
    row = validate("auth.mandate", mandate)["per_action_limits"][0]
    assert row["max_amount"] == "0"


def test_child_mandate_already_has_the_attenuation_fields() -> None:
    names = {field.name for field in REGISTRY["auth.child_mandate"].fields}
    assert {
        "principal_id",
        "allowed_actions",
        "recipient_rules",
        "purpose_rules",
        "data_scope",
        "tool_bindings",
        "audience",
        "per_asset_limits",
        "fee_limits",
        "per_action_limits",
        "expires_at",
        "policy_digest",
        "budget_authority_id",
        "procedure_digest",
        "runtime_profile_digest",
        "challenge_policy",
        "attenuation",
    } <= names
    child = example_for("auth.child_mandate")
    assert set(child["attenuation"]) == {"parent_mandate_digest", "depth_remaining", "issuer_key_id"}


def test_observation_term_cid_is_optional_and_refused_on_a_checkpoint_slot() -> None:
    statement = example_for("obs.statement")
    assert "term_cid" not in statement
    statement["term_cid"] = statement["subject_ref"]
    assert validate("obs.statement", statement)["term_cid"] == statement["subject_ref"]
    evidence = example_for("equivocation.evidence")
    assert "term_cid" not in evidence
    evidence["term_cid"] = D(30)
    with pytest.raises(SchemaError, match="observation slot"):
        validate("equivocation.evidence", evidence)
    decision = example_for("decision.record")
    assert "shortfall" not in decision
    decision["shortfall"] = "1"
    assert validate("decision.record", decision)["shortfall"] == "1"


def test_recheck_accepts_observation_history() -> None:
    request = example_for("signer.request")
    request["type"] = "SIGN_DISPATCH"
    request["payload_type"] = "dispatch.envelope"
    request["payload"] = example_for("dispatch.envelope")
    request["m"] = example_for("signed.context")
    request["m"]["purpose"] = "DISPATCH"
    request["recheck_context"] = {
        "observation_history": [
            {
                "key_id": D(4),
                "observation_slot": "poc:alpha",
                "body_digest": D(70),
                "term_cid": D(30),
            }
        ]
    }
    history = validate("signer.request", request)["recheck_context"]["observation_history"]
    assert history[0]["term_cid"] == D(30)
    request["recheck_context"] = {
        "observation_history": [
            {"key_id": D(4), "observation_slot": "poc:alpha", "body_digest": D(70)}
        ]
        * 65
    }
    with pytest.raises(SchemaError, match="at most 64"):
        validate("signer.request", request)
    request["recheck_context"] = {
        "observation_history": [{"key_id": D(4), "observation_slot": "nope", "body_digest": D(70)}]
    }
    with pytest.raises(SchemaError, match="label"):
        validate("signer.request", request)


def test_royalty_read_counterparts() -> None:
    policy = example_for("royalty_policy")
    assert "asset_id" not in policy
    assert "role_label" not in policy["fee_split"][0]
    policy["asset_id"] = FIXTURE_ASSET_ID
    with pytest.raises(SchemaError, match="together"):
        validate("royalty_policy", policy)
    policy["exponent"] = 6
    policy["fee_split"][0]["role_label"] = "poc:pub"
    assert validate("royalty_policy", policy)["exponent"] == 6
    allocation = example_for("royalty.allocation")
    allocation["legs"][0]["amount"] = "1"
    with pytest.raises(SchemaError, match="balance"):
        validate("royalty.allocation", allocation)


def test_bom_may_name_a_mandate_digest() -> None:
    bom = example_for("spine.bom")
    assert "mandate_digest" not in bom
    bom["mandate_digest"] = D(36)
    assert validate("spine.bom", bom)["mandate_digest"] == D(36)

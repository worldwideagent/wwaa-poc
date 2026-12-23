"""Tests for ``recheck_stateless`` and its minimal import surface."""

from __future__ import annotations

import ast
import copy
from pathlib import Path
from typing import Any

import pytest
from wwaa_core.actions import ActionKind
from wwaa_core.broker import (
    PinnedTermsEntry,
    ProposedEffect,
    SignerKeyRecord,
    StatelessSignRequest,
    evaluate,
    recheck_stateless,
)
from wwaa_core.canonical import dumps
from wwaa_core.dst import FIXTURE_ASSET_ID
from wwaa_core.errors import Decision, ReasonCode
from wwaa_core.mandates import (
    SignedMandate,
    build_child_mandate,
    build_mandate_signed_context,
    mandate_digest,
)
from wwaa_core.types.signing import KeyRole, SignerOp

from tests.protocol.gate.helpers import (
    EXECUTION_DOMAIN,
    NONCE_2,
    GateKeyRing,
    make_draft,
    make_snapshot,
    make_terms,
)

pytestmark = [pytest.mark.broker]


def _allow_sign_request(keyring: GateKeyRing) -> tuple[dict[str, Any], dict[str, Any], str]:
    terms, term_cid = make_terms()
    draft = make_draft(action_kind=ActionKind.PAY_HOLD.value, term_cid=term_cid)
    snap = make_snapshot(
        keyring,
        pinned_terms={
            term_cid: PinnedTermsEntry(
                terms=terms,
                expires_at=200,
                carry_amount=402_792,
                payee_account_id="acct-provider",
            )
        },
        proposed_effect=ProposedEffect(payload_type="terms", payload=terms, audience="ledger"),
    )
    ev = evaluate(draft, snap)
    assert ev.decision is Decision.ALLOW
    assert ev.signed_context is not None
    assert ev.dispatch_envelope is None
    assert ev.effect_payload is not None
    req = {
        "schema": "wwaa-poc/signer.request/1",
        "v": 1,
        "req_id": "req-wwap-1",
        "type": SignerOp.SIGN_WWAP_ENVELOPE.value,
        "account_id": "acct-owner",
        "m": ev.signed_context,
        "kem_ciphertext": None,
        "evidence": {
            "mandate_chain": [mandate_digest(keyring.root_mandate_standard.body)],
            "approval_digest": None,
            "policy_head_digest": keyring.policy_state_e1["checkpoint_digest"],
        },
    }
    return req, ev.effect_payload, term_cid


@pytest.mark.crypto
@pytest.mark.slow
def test_recheck_stateless_accepts_valid_gate_output(keyring: GateKeyRing) -> None:
    req, terms_payload, _ = _allow_sign_request(keyring)
    key_info = SignerKeyRecord(
        key_record=keyring.delegate_record,
        role=KeyRole.DELEGATE,
        allowed_ops=frozenset({SignerOp.SIGN_WWAP_ENVELOPE}),
    )
    wrapped = StatelessSignRequest(
        request=dumps(req),
        current_epoch=10,
        payload_type="terms",
        payload_body=terms_payload,
        mandate_chain=(keyring.root_mandate_standard,),
        public_keys=keyring.account_state_e1.keys,
        cold_root_key_id=keyring.cold_key_id,
        amount=500_402_792,
        fee_amount=0,
        asset_id=FIXTURE_ASSET_ID,
    )
    assert recheck_stateless(wrapped, key_info) == []


@pytest.mark.crypto
@pytest.mark.slow
def test_recheck_stateless_catches_bad_structure_and_disallowed_purpose(keyring: GateKeyRing) -> None:
    # Bad structure
    assert ReasonCode.UNTYPED_PROPOSAL in recheck_stateless({"bad": 1}, keyring.delegate_record)

    # Purpose not allow-listed for delegate key (trying ROOT_MANDATE on 128f delegate)
    req, _, _ = _allow_sign_request(keyring)
    bad_purpose = copy.deepcopy(req)
    bad_purpose["type"] = SignerOp.SIGN_ROOT_MANDATE.value
    bad_purpose["m"]["purpose"] = "ROOT_MANDATE"
    reasons = recheck_stateless(
        bad_purpose,
        SignerKeyRecord(keyring.delegate_record, KeyRole.DELEGATE),
    )
    assert ReasonCode.GRANT_RESTRICTED in reasons


@pytest.mark.crypto
@pytest.mark.slow
def test_recheck_stateless_catches_payload_digest_mismatch(keyring: GateKeyRing) -> None:
    req, terms_payload, _ = _allow_sign_request(keyring)
    tampered_terms = copy.deepcopy(terms_payload)
    tampered_terms["price"] = "999000000"

    reasons = recheck_stateless(
        req,
        keyring.delegate_record,
        key_role=KeyRole.DELEGATE,
        current_epoch=10,
        payload_type="terms",
        payload_body=tampered_terms,
        mandate_chain=(keyring.root_mandate_standard,),
        public_keys=keyring.account_state_e1.keys,
        cold_root_key_id=keyring.cold_key_id,
        amount=500_402_792,
    )
    assert ReasonCode.EVIDENCE_SIGNATURE_INVALID in reasons


@pytest.mark.crypto
@pytest.mark.slow
def test_recheck_stateless_catches_tampered_mandate_signature(keyring: GateKeyRing) -> None:
    req, terms_payload, _ = _allow_sign_request(keyring)
    bad_sig = copy.deepcopy(dict(keyring.root_mandate_standard.signature))
    bad_sig["sig"] = ("12" if bad_sig["sig"][:2] != "12" else "34") + bad_sig["sig"][2:]
    bad_mandate = SignedMandate(body=keyring.root_mandate_standard.body, signature=bad_sig)

    reasons = recheck_stateless(
        req,
        keyring.delegate_record,
        key_role=KeyRole.DELEGATE,
        current_epoch=10,
        payload_type="terms",
        payload_body=terms_payload,
        mandate_chain=(bad_mandate,),
        public_keys=keyring.account_state_e1.keys,
        cold_root_key_id=keyring.cold_key_id,
        amount=500_402_792,
    )
    assert ReasonCode.EVIDENCE_SIGNATURE_INVALID in reasons


@pytest.mark.crypto
@pytest.mark.slow
def test_recheck_stateless_catches_amount_and_expiry(keyring: GateKeyRing) -> None:
    req, terms_payload, _ = _allow_sign_request(keyring)

    # Amount exceeds mandate's 600 KNC limit
    reasons_amt = recheck_stateless(
        req,
        keyring.delegate_record,
        key_role=KeyRole.DELEGATE,
        current_epoch=10,
        payload_type="terms",
        payload_body=terms_payload,
        mandate_chain=(keyring.root_mandate_standard,),
        public_keys=keyring.account_state_e1.keys,
        cold_root_key_id=keyring.cold_key_id,
        amount=600_000_001,
    )
    assert ReasonCode.BUDGET_EXCEEDED in reasons_amt

    # Fee exceeds mandate's 10 KNC fee limit
    reasons_fee = recheck_stateless(
        req,
        keyring.delegate_record,
        key_role=KeyRole.DELEGATE,
        current_epoch=10,
        payload_type="terms",
        payload_body=terms_payload,
        mandate_chain=(keyring.root_mandate_standard,),
        public_keys=keyring.account_state_e1.keys,
        cold_root_key_id=keyring.cold_key_id,
        amount=100_000_000,
        fee_amount=10_000_001,
    )
    assert ReasonCode.FEE_LIMIT_EXCEEDED in reasons_fee

    # Expired against supplied epoch
    reasons_exp = recheck_stateless(
        req,
        keyring.delegate_record,
        key_role=KeyRole.DELEGATE,
        current_epoch=500,
        payload_type="terms",
        payload_body=terms_payload,
        mandate_chain=(keyring.root_mandate_standard,),
        public_keys=keyring.account_state_e1.keys,
        cold_root_key_id=keyring.cold_key_id,
        amount=100_000_000,
    )
    assert ReasonCode.MANDATE_EXPIRED in reasons_exp


def _build_child_sign_request(
    keyring: GateKeyRing,
    *,
    parent_mandate: SignedMandate,
    child_body: dict[str, Any],
    signer_key_id: str | None = None,
    authority_id: str | None = None,
) -> dict[str, Any]:
    ctx = build_mandate_signed_context(
        child_body,
        execution_domain_digest=EXECUTION_DOMAIN,
        policy_epoch="1",
        authority_id=authority_id or parent_mandate.body["delegate_id"],
        operation_id="op-sign-child-stateless",
        nonce=NONCE_2,
        not_before="0",
        expires_at=child_body["expires_at"],
        keyset_commitment_digest=keyring.keyset_e1_commitment,
    )
    return {
        "schema": "wwaa-poc/signer.request/1",
        "v": 1,
        "req_id": "req-sign-child-1",
        "type": SignerOp.SIGN_CHILD_MANDATE.value,
        "account_id": "acct-owner",
        "m": ctx,
        "kem_ciphertext": None,
        "evidence": {
            "mandate_chain": [mandate_digest(parent_mandate.body)],
            "approval_digest": None,
            "policy_head_digest": keyring.policy_state_e1["checkpoint_digest"],
        },
    }


CHILD_RECHECK_MATRIX: list[tuple[str, dict[str, Any], dict[str, Any] | None, bool, ReasonCode | None]] = [
    (
        "valid_narrower_child",
        {
            "audience": "aud:market:sub",
            "allowed_actions": [ActionKind.DISCOVER, ActionKind.PAY_HOLD],
            "recipient_rules": ["acct-provider"],
            "purpose_rules": ["poc:commerce"],
            "data_scope": ["poc:summary"],
            "per_asset_limits": {FIXTURE_ASSET_ID: 200_000_000},
            "fee_limits": {FIXTURE_ASSET_ID: 5_000_000},
            "expires_at": 250,
            "depth_remaining": 1,
            "window_epochs": 72,
            "tool_bindings": ["tool:quote"],
        },
        {"parent_pay_hold": 250_000_000, "child_pay_hold": 150_000_000},
        False,
        None,
    ),
    (
        "wide_actions",
        {"allowed_actions": [ActionKind.DISCOVER, ActionKind.TRANSFER]},
        None,
        False,
        ReasonCode.DELEGATION_WIDENING,
    ),
    (
        "wide_total_limit_higher",
        {"per_asset_limits": {FIXTURE_ASSET_ID: 600_000_001}},
        None,
        False,
        ReasonCode.DELEGATION_WIDENING,
    ),
    (
        "wide_total_limit_new_asset",
        {"per_asset_limits": {FIXTURE_ASSET_ID: 100_000_000, "other:asset": 1}},
        None,
        False,
        ReasonCode.DELEGATION_WIDENING,
    ),
    (
        "wide_per_action_limit_higher",
        {"per_asset_limits": {FIXTURE_ASSET_ID: 500_000_000}},
        {"parent_pay_hold": 200_000_000, "child_pay_hold": 250_000_000},
        False,
        ReasonCode.DELEGATION_WIDENING,
    ),
    (
        "wide_per_action_limit_dropped",
        {"per_asset_limits": {FIXTURE_ASSET_ID: 500_000_000}},
        {"parent_pay_hold": 200_000_000, "child_pay_hold": None},
        False,
        ReasonCode.DELEGATION_WIDENING,
    ),
    (
        "wide_fee_limit",
        {"fee_limits": {FIXTURE_ASSET_ID: 10_000_001}},
        None,
        False,
        ReasonCode.DELEGATION_WIDENING,
    ),
    (
        "wide_expiry",
        {"expires_at": 501},
        None,
        False,
        ReasonCode.DELEGATION_WIDENING,
    ),
    (
        "wide_purpose_rules",
        {"purpose_rules": ["poc:commerce", "poc:escalated"]},
        None,
        False,
        ReasonCode.DELEGATION_WIDENING,
    ),
    (
        "wide_data_scope",
        {"data_scope": ["poc:summary", "poc:secret"]},
        None,
        False,
        ReasonCode.DELEGATION_WIDENING,
    ),
    (
        "wide_recipient_rules",
        {"recipient_rules": ["acct-provider", "acct-unknown"]},
        None,
        False,
        ReasonCode.DELEGATION_WIDENING,
    ),
    (
        "wide_audience_different",
        {"audience": "aud:other"},
        None,
        False,
        ReasonCode.DELEGATION_WIDENING,
    ),
    (
        "wide_audience_prefix_spoof",
        {"audience": "aud:market2"},
        None,
        False,
        ReasonCode.DELEGATION_WIDENING,
    ),
    (
        "wide_depth_equal",
        {"depth_remaining": 2},
        None,
        False,
        ReasonCode.DELEGATION_WIDENING,
    ),
    (
        "wide_depth_greater",
        {"depth_remaining": 3},
        None,
        False,
        ReasonCode.DELEGATION_WIDENING,
    ),
    (
        "wide_depth_exhausted_parent_zero",
        {"depth_remaining": 0},
        None,
        True,
        ReasonCode.DELEGATION_WIDENING,
    ),
    (
        "wide_rights_ai_training",
        {
            "allowed_actions": [ActionKind.DISCOVER, ActionKind.AI_TRAINING],
            "allow_ai_training": True,
        },
        None,
        False,
        ReasonCode.DELEGATION_WIDENING,
    ),
    (
        "wide_rights_redistribute",
        {
            "allowed_actions": [ActionKind.DISCOVER, ActionKind.REDISTRIBUTE],
            "allow_redistribution": True,
        },
        None,
        False,
        ReasonCode.DELEGATION_WIDENING,
    ),
    (
        "wide_tool_bindings",
        {"tool_bindings": ["tool:quote", "tool:admin"]},
        None,
        False,
        ReasonCode.DELEGATION_WIDENING,
    ),
    (
        "wide_window_epochs",
        {"window_epochs": 169},
        None,
        False,
        ReasonCode.DELEGATION_WIDENING,
    ),
    (
        "wide_policy_digest",
        {"policy_digest": "s512:" + f"{999:0128x}"},
        None,
        False,
        ReasonCode.DELEGATION_WIDENING,
    ),
    (
        "wide_budget_authority",
        {"budget_authority_id": "budget-other"},
        None,
        False,
        ReasonCode.DELEGATION_WIDENING,
    ),
]


@pytest.mark.crypto
@pytest.mark.slow
@pytest.mark.parametrize(
    ("label", "overrides", "per_action_spec", "use_depth0_parent", "expected_reason"),
    CHILD_RECHECK_MATRIX,
    ids=[row[0] for row in CHILD_RECHECK_MATRIX],
)
def test_recheck_stateless_sign_child_mandate_attenuation_matrix(
    keyring: GateKeyRing,
    label: str,
    overrides: dict[str, Any],
    per_action_spec: dict[str, Any] | None,
    use_depth0_parent: bool,
    expected_reason: ReasonCode | None,
) -> None:
    """Direct table-driven recheck_stateless test for SIGN_CHILD_MANDATE attenuation."""
    if use_depth0_parent:
        parent = keyring.root_mandate_cleaner
        issuer_key_id = keyring.cleaner_key_id
        signer_key_rec = keyring.cleaner_record
    else:
        parent = keyring.root_mandate_standard
        issuer_key_id = keyring.delegate_key_id
        signer_key_rec = keyring.delegate_record

    child_body = build_child_mandate(
        parent.body,
        mandate_id=f"child-rc-{label.replace('_', '-')}",
        delegate_id="delegate-sub",
        issuer_key_id=issuer_key_id,
        validate_attenuation=False,
        **overrides,
    )
    req = _build_child_sign_request(
        keyring,
        parent_mandate=parent,
        child_body=child_body,
    )
    per_action_limits: dict[str, dict[tuple[str, str], int]] | None = None
    if per_action_spec is not None:
        parent_dig = mandate_digest(parent.body)
        child_dig = mandate_digest(child_body)
        per_action_limits = {
            parent_dig: {(ActionKind.PAY_HOLD.value, FIXTURE_ASSET_ID): per_action_spec["parent_pay_hold"]}
        }
        if per_action_spec["child_pay_hold"] is not None:
            per_action_limits[child_dig] = {
                (ActionKind.PAY_HOLD.value, FIXTURE_ASSET_ID): per_action_spec["child_pay_hold"]
            }

    reasons = recheck_stateless(
        req,
        SignerKeyRecord(
            signer_key_rec,
            KeyRole.DELEGATE,
            frozenset({SignerOp.SIGN_DISPATCH, SignerOp.SIGN_CHILD_MANDATE}),
        ),
        ledger_epoch=10,
        policy_epoch=1,
        payload_type="auth.child_mandate",
        payload_body=child_body,
        mandate_chain=(parent,),
        public_keys=keyring.account_state_e1.keys,
        cold_root_key_id=keyring.cold_key_id,
        per_action_limits=per_action_limits,
    )
    if expected_reason is None:
        assert reasons == [], f"{label}: unexpected refusals {reasons}"
    else:
        assert expected_reason in reasons, f"{label}: expected {expected_reason}, got {reasons}"


@pytest.mark.crypto
@pytest.mark.slow
def test_recheck_stateless_sign_child_mandate_fails_closed_when_missing_or_malformed(
    keyring: GateKeyRing,
) -> None:
    """SIGN_CHILD_MANDATE fails closed if parent leaf or child payload is missing or malformed."""
    valid_child = build_child_mandate(
        keyring.root_mandate_standard.body,
        mandate_id="child-fc-ok",
        delegate_id="delegate-sub",
        issuer_key_id=keyring.delegate_key_id,
        depth_remaining=1,
    )
    req = _build_child_sign_request(
        keyring,
        parent_mandate=keyring.root_mandate_standard,
        child_body=valid_child,
    )
    key_info = SignerKeyRecord(
        keyring.delegate_record,
        KeyRole.DELEGATE,
        frozenset({SignerOp.SIGN_CHILD_MANDATE}),
    )

    # 1. Missing mandate_chain (None and empty tuple) -> VERIFICATION_UNAVAILABLE
    req_no_chain = copy.deepcopy(req)
    req_no_chain["evidence"]["mandate_chain"] = []
    for empty_chain in (None, ()):
        reasons = recheck_stateless(
            req_no_chain,
            key_info,
            ledger_epoch=10,
            payload_type="auth.child_mandate",
            payload_body=valid_child,
            mandate_chain=empty_chain,
            public_keys=keyring.account_state_e1.keys,
            cold_root_key_id=keyring.cold_key_id,
        )
        assert ReasonCode.VERIFICATION_UNAVAILABLE in reasons

    # 2. Missing payload_body -> VERIFICATION_UNAVAILABLE
    reasons_no_payload = recheck_stateless(
        req,
        key_info,
        ledger_epoch=10,
        payload_type="auth.child_mandate",
        payload_body=None,
        mandate_chain=(keyring.root_mandate_standard,),
        public_keys=keyring.account_state_e1.keys,
        cold_root_key_id=keyring.cold_key_id,
    )
    assert ReasonCode.VERIFICATION_UNAVAILABLE in reasons_no_payload

    # 3. Malformed payload_body (extra field, wrong schema, wrong payload_type, non-canonical bytes)
    bad_extra = dict(valid_child)
    bad_extra["extra_field"] = True
    for bad_type, bad_body in (
        ("auth.child_mandate", bad_extra),
        ("auth.child_mandate", keyring.root_mandate_standard.body),
        ("auth.mandate", valid_child),
        ("auth.child_mandate", b" " + dumps(valid_child)),
    ):
        reasons_bad = recheck_stateless(
            req,
            key_info,
            ledger_epoch=10,
            payload_type=bad_type,
            payload_body=bad_body,
            mandate_chain=(keyring.root_mandate_standard,),
            public_keys=keyring.account_state_e1.keys,
            cold_root_key_id=keyring.cold_key_id,
        )
        assert ReasonCode.UNTYPED_PROPOSAL in reasons_bad


@pytest.mark.unit
def test_stateless_module_has_tiny_import_surface() -> None:
    """Verify stateless.py does not import secret crypto, vouch, ledger, services, or web libs."""
    path = Path(__file__).resolve().parents[3] / "protocol" / "wwaa_core" / "broker" / "stateless.py"
    tree = ast.parse(path.read_text(encoding="utf-8"))
    imported_modules: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imported_modules.add(alias.name)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported_modules.add(node.module)

    forbidden_prefixes = (
        "wwaa_core.crypto_pq.secret",
        "wwaa_core.vouch",
        "wwaa_core.demurrage_q64",
        "wwaa_ledger",
        "wwaa_services",
        "fastapi",
        "pydantic",
        "httpx",
        "sqlite3",
        "socket",
        "oqs",
        "random",
    )
    for mod in imported_modules:
        for bad in forbidden_prefixes:
            assert not (mod == bad or mod.startswith(bad + ".")), f"unexpected import {mod} in stateless.py"

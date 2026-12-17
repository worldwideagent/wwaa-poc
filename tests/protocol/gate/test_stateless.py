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
    SignerKeyRecord,
    StatelessSignRequest,
    evaluate,
    recheck_stateless,
)
from wwaa_core.canonical import dumps
from wwaa_core.dst import FIXTURE_ASSET_ID
from wwaa_core.errors import Decision, ReasonCode
from wwaa_core.mandates import SignedMandate, mandate_digest
from wwaa_core.types.signing import KeyRole, SignerOp

from tests.protocol.gate.helpers import GateKeyRing, make_draft, make_snapshot, make_terms

pytestmark = [pytest.mark.broker]


def _allow_sign_request(keyring: GateKeyRing) -> tuple[dict[str, Any], dict[str, Any], str]:
    terms, term_cid = make_terms()
    draft = make_draft(action_kind=ActionKind.PAY_HOLD.value, term_cid=term_cid)
    snap = make_snapshot(
        keyring,
        pinned_terms={term_cid: PinnedTermsEntry(terms=terms, expires_at=200, carry_amount=391_598)},
    )
    ev = evaluate(draft, snap)
    assert ev.decision is Decision.ALLOW
    assert ev.signed_context is not None
    assert ev.dispatch_envelope is not None
    req = {
        "schema": "wwaa-poc/signer.request/1",
        "v": 1,
        "req_id": "req-dispatch-1",
        "type": SignerOp.SIGN_DISPATCH.value,
        "account_id": "acct-owner",
        "m": ev.signed_context,
        "kem_ciphertext": None,
        "evidence": {
            "mandate_chain": [mandate_digest(keyring.root_mandate_standard.body)],
            "approval_digest": None,
            "policy_head_digest": keyring.policy_state_e1["checkpoint_digest"],
        },
    }
    return req, ev.dispatch_envelope, term_cid


@pytest.mark.crypto
@pytest.mark.slow
def test_recheck_stateless_accepts_valid_gate_output(keyring: GateKeyRing) -> None:
    req, dispatch_env, _ = _allow_sign_request(keyring)
    key_info = SignerKeyRecord(
        key_record=keyring.delegate_record,
        role=KeyRole.DELEGATE,
        allowed_ops=frozenset({SignerOp.SIGN_DISPATCH, SignerOp.SIGN_WWAP_ENVELOPE}),
    )
    wrapped = StatelessSignRequest(
        request=dumps(req),
        current_epoch=10,
        payload_type="dispatch.envelope",
        payload_body=dispatch_env,
        mandate_chain=(keyring.root_mandate_standard,),
        public_keys=keyring.account_state_e1.keys,
        cold_root_key_id=keyring.cold_key_id,
        amount=500_391_598,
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
    req, dispatch_env, _ = _allow_sign_request(keyring)
    tampered_env = copy.deepcopy(dispatch_env)
    tampered_env["dispatch_expiry"] = "999"

    reasons = recheck_stateless(
        req,
        keyring.delegate_record,
        key_role=KeyRole.DELEGATE,
        current_epoch=10,
        payload_type="dispatch.envelope",
        payload_body=tampered_env,
        mandate_chain=(keyring.root_mandate_standard,),
        public_keys=keyring.account_state_e1.keys,
        cold_root_key_id=keyring.cold_key_id,
        amount=500_391_598,
    )
    assert ReasonCode.EVIDENCE_SIGNATURE_INVALID in reasons


@pytest.mark.crypto
@pytest.mark.slow
def test_recheck_stateless_catches_tampered_mandate_signature(keyring: GateKeyRing) -> None:
    req, dispatch_env, _ = _allow_sign_request(keyring)
    bad_sig = copy.deepcopy(dict(keyring.root_mandate_standard.signature))
    bad_sig["sig"] = ("12" if bad_sig["sig"][:2] != "12" else "34") + bad_sig["sig"][2:]
    bad_mandate = SignedMandate(body=keyring.root_mandate_standard.body, signature=bad_sig)

    reasons = recheck_stateless(
        req,
        keyring.delegate_record,
        key_role=KeyRole.DELEGATE,
        current_epoch=10,
        payload_type="dispatch.envelope",
        payload_body=dispatch_env,
        mandate_chain=(bad_mandate,),
        public_keys=keyring.account_state_e1.keys,
        cold_root_key_id=keyring.cold_key_id,
        amount=500_391_598,
    )
    assert ReasonCode.EVIDENCE_SIGNATURE_INVALID in reasons


@pytest.mark.crypto
@pytest.mark.slow
def test_recheck_stateless_catches_amount_and_expiry(keyring: GateKeyRing) -> None:
    req, dispatch_env, _ = _allow_sign_request(keyring)

    # Amount exceeds mandate's 600 KNC limit
    reasons_amt = recheck_stateless(
        req,
        keyring.delegate_record,
        key_role=KeyRole.DELEGATE,
        current_epoch=10,
        payload_type="dispatch.envelope",
        payload_body=dispatch_env,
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
        payload_type="dispatch.envelope",
        payload_body=dispatch_env,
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
        payload_type="dispatch.envelope",
        payload_body=dispatch_env,
        mandate_chain=(keyring.root_mandate_standard,),
        public_keys=keyring.account_state_e1.keys,
        cold_root_key_id=keyring.cold_key_id,
        amount=100_000_000,
    )
    assert ReasonCode.MANDATE_EXPIRED in reasons_exp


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

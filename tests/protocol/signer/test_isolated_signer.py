"""Tests for the isolated signer daemon, client, and real ``wwaa_core.broker`` seam."""

from __future__ import annotations

import copy
import json
import os
import secrets
import stat
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
from wwaa_core.actions import ActionKind
from wwaa_core.broker import (
    BudgetLedger,
    GateSnapshot,
    PinnedTermsEntry,
    ProposedEffect,
    evaluate,
    recheck_stateless,
)
from wwaa_core.canonical import dumps, encode_frame
from wwaa_core.crypto_pq import (
    KEM_SUITES,
    SIG_SUITES,
    SUITE_FRODOKEM_640_SHAKE,
    SUITE_SLH_DSA_128F,
)
from wwaa_core.crypto_pq.public import verify as pq_verify
from wwaa_core.crypto_pq.sealed import SEALED_NONCE, open_with_shared_secret, seal
from wwaa_core.crypto_pq.secret import generate_sig_keypair
from wwaa_core.crypto_pq.secret import sign as pq_sign
from wwaa_core.dst import FIXTURE_ASSET_ID, digest_text
from wwaa_core.errors import Decision, ReasonCode
from wwaa_core.mandates import (
    PolicyWatermark,
    SignedMandate,
    build_child_mandate,
    build_mandate_signed_context,
    mandate_digest,
    verify_mandate_chain,
)
from wwaa_core.types import example_for, record_digest, validate
from wwaa_core.types.signing import KeyRole, SignerOp, SignerResult, SignPurpose
from wwaa_services.isolated_signer.client import IsolatedSignerClient
from wwaa_services.isolated_signer.daemon.audit import verify_audit_log
from wwaa_services.isolated_signer.daemon.keystore import compute_key_id
from wwaa_services.isolated_signer.daemon.recheck import run_recheck_hook
from wwaa_services.isolated_signer.protocol import DELEGATE_OPS

from .conftest import (
    CHECKPOINT_DIGEST,
    DELEGATE_A_ID,
    EXECUTION_DOMAIN_DIGEST,
    LEDGER_ISSUER,
    OWNER_A,
    ColdDeviceHandle,
    IsolatedSignerHandle,
    assert_no_secret_leak,
    collect_secret_material,
    copy_keys_dir,
    launch_isolated_signer,
    make_signed_context,
    sign_policy_update,
    stop_process,
    wait_for_file,
)

pytestmark = pytest.mark.crypto


def _raw_frame(body: bytes) -> bytes:
    return len(body).to_bytes(4, "big") + body


def _make_gate_allow(
    isolated_signer: IsolatedSignerHandle,
    cold_device: ColdDeviceHandle,
    *,
    operation_id: str = "op-gate-e2e-1",
) -> tuple[Any, dict[str, Any], dict[str, Any]]:
    """Run real ``wwaa_core.broker.evaluate`` over a real cold-root mandate and return ALLOW output."""
    terms = example_for("terms")
    terms["price"] = "400000000"
    terms["fees"] = []
    terms["rights_dependencies"] = []
    terms["holds"] = [
        {
            "hold_id": "hold-1",
            "amount": "400000000",
            "release_rule_digest": "s512:" + ("44" * 64),
            "max_hold_epochs": "168",
        },
        {
            "hold_id": "hold-2",
            "amount": "100000000",
            "release_rule_digest": "s512:" + ("45" * 64),
            "max_hold_epochs": "168",
            "claim_window_epochs": "24",
        },
    ]
    validated_terms = validate("terms", terms)
    term_cid = digest_text(record_digest("terms", validated_terms))

    draft = validate(
        "draft_intent",
        {
            "schema": "wwaa-poc/draft_intent/1",
            "proposal_id": f"prop-{operation_id}",
            "action_kind": ActionKind.PAY_HOLD.value,
            "purpose": "poc:spend",
            "data_scope": ["poc:summary"],
            "recipient_authority_id": "acct-counterparty",
            "proposed_params": {
                "term_cid": term_cid,
                "in_reply_to": None,
                "app_terms": validated_terms["app_terms"],
            },
            "expires_at": "180",
            "source_manifest_digest": "s512:" + ("55" * 64),
        },
    )
    snap = GateSnapshot(
        account_state=cold_device.owner_a_account_state,
        ledger_epoch=1,
        watermark=PolicyWatermark(
            observed_epoch=1,
            max_status_age=5,
            checkpoint_digest=isolated_signer.genesis.ledger.genesis_checkpoint_digest,
        ),
        mandate_chain=(cold_device.owner_a_root_mandate,),
        budget_ledger=BudgetLedger(),
        execution_domain_digest=isolated_signer.genesis.ledger.execution_domain_digest,
        pinned_terms={
            term_cid: PinnedTermsEntry(
                terms=validated_terms,
                expires_at=180,
                carry_amount=402_792,
                payee_account_id="acct-counterparty",
            )
        },
        operation_id=operation_id,
        audience="acct-counterparty",
        ledger_issuer=LEDGER_ISSUER,
    )
    ev = evaluate(
        draft,
        snap,
        proposed_effect=ProposedEffect(
            payload_type="terms",
            payload=validated_terms,
            audience=LEDGER_ISSUER,
        ),
    )
    assert ev.decision is Decision.ALLOW, ev.reason_codes
    assert ev.signed_context_bytes is not None
    assert ev.effect_payload is not None
    assert ev.budget_reservation is not None
    return ev, draft, validated_terms


def test_real_gate_to_signer_chain_and_real_hook_refusals(
    isolated_signer: IsolatedSignerHandle,
    cold_device: ColdDeviceHandle,
) -> None:
    """Real gate ALLOW -> sign_gated_send -> SIGN_WWAP_ENVELOPE + real-hook refusals + child mandates."""
    client = isolated_signer.client
    del_pub = client.get_public("delegate", account_id=OWNER_A)
    assert del_pub.ok and del_pub.public_key is not None and del_pub.key_id is not None

    ev, draft, _terms = _make_gate_allow(isolated_signer, cold_device)
    root_mandate = cold_device.owner_a_root_mandate
    root_digest = mandate_digest(root_mandate.body)
    evidence = {
        "mandate_chain": [root_digest],
        "approval_digest": None,
        "policy_head_digest": isolated_signer.genesis.ledger.genesis_checkpoint_digest,
    }
    pub_keys = cold_device.owner_a_account_state.keys

    def _stats() -> dict[str, object]:
        res = client.get_stats("delegate", account_id=OWNER_A)
        assert res.ok and res.stats is not None
        return res.stats

    # 1. Valid gated send via sign_gated_send(ev) with EXACT signed_context_bytes from gate.evaluate()
    st_before = _stats()
    res_allow = client.sign_gated_send(
        ev,
        account_id=OWNER_A,
        policy_head_digest=isolated_signer.genesis.ledger.genesis_checkpoint_digest,
    )
    assert res_allow.ok and res_allow.signature is not None
    assert res_allow.key_id == del_pub.key_id
    # Signature MUST verify over the exact canonical bytes produced by gate.evaluate()
    assert pq_verify(
        SUITE_SLH_DSA_128F,
        del_pub.public_key,
        ev.signed_context_bytes,
        res_allow.signature,
    )
    st_after_allow = _stats()
    assert st_after_allow["op_connections"] == int(st_before["op_connections"]) + 1
    assert st_after_allow["signed_count"] == int(st_before["signed_count"]) + 1
    entries = verify_audit_log(isolated_signer.audit_log)
    # Last entry is the GET_STATS poll; entry before it is SIGN_WWAP_ENVELOPE.
    assert entries[-2]["op"] == "SIGN_WWAP_ENVELOPE"
    assert entries[-2]["result"] == "SIGNED"
    assert entries[-2]["code"] is None
    assert entries[-2]["mandate_digest"] == root_digest
    assert entries[-2]["action_intent_digest"] == digest_text(
        record_digest("action_intent", ev.action_intent)
    )

    # 2. Direct real-hook check: amount above mandate's 600 KNC own limit is refused.
    over_reasons = recheck_stateless(
        {
            "schema": "wwaa-poc/signer.request/1",
            "v": 1,
            "req_id": "req-over-direct",
            "type": SignerOp.SIGN_WWAP_ENVELOPE.value,
            "account_id": OWNER_A,
            "m": ev.signed_context,
            "kem_ciphertext": None,
            "evidence": evidence,
        },
        pub_keys[del_pub.key_id],
        key_role=KeyRole.DELEGATE,
        allowed_ops=DELEGATE_OPS,
        current_epoch=1,
        policy_epoch=1,
        payload_type=ev.effect_payload_type,
        payload_body=ev.effect_payload,
        mandate_chain=(root_mandate,),
        public_keys=pub_keys,
        cold_root_key_id=cold_device.cold_root_a_key_id,
        amount=600_000_001,
        fee_amount=0,
        asset_id=FIXTURE_ASSET_ID,
        action_kind=draft["action_kind"],
    )
    assert ReasonCode.BUDGET_EXCEEDED in over_reasons

    # 3. Retired SIGN_DISPATCH is refused unconditionally with GRANT_RESTRICTED (Ruling 14).
    dispatch = example_for("dispatch.envelope")
    disp_ctx = make_signed_context(
        account_id=OWNER_A,
        purpose=SignPurpose.DISPATCH,
        payload_digest=digest_text(record_digest("dispatch.envelope", dispatch)),
        authority_id=DELEGATE_A_ID,
        policy_epoch="1",
        not_before="1",
        expires_at="200",
        operation_id="op-retired-dispatch",
    )
    retired_req = {
        "schema": "wwaa-poc/signer.request/1",
        "v": 1,
        "req_id": "req-retired-dispatch",
        "type": SignerOp.SIGN_DISPATCH.value,
        "account_id": OWNER_A,
        "m": disp_ctx,
        "kem_ciphertext": None,
        "evidence": evidence,
        "payload_type": "dispatch.envelope",
        "payload": dispatch,
    }
    res_retired = client.call_raw_frame("delegate", encode_frame(retired_req))
    assert res_retired.result is SignerResult.REFUSED
    assert res_retired.code is ReasonCode.GRANT_RESTRICTED
    assert res_retired.signature is None
    st_after_exp = _stats()
    assert st_after_exp["op_connections"] == int(st_after_allow["op_connections"]) + 1
    assert st_after_exp["refused_count"] == int(st_after_allow["refused_count"]) + 1
    entries = verify_audit_log(isolated_signer.audit_log)
    assert entries[-2]["op"] == "SIGN_DISPATCH"
    assert entries[-2]["result"] == "REFUSED"
    assert entries[-2]["code"] == ReasonCode.GRANT_RESTRICTED.value

    # 4. Refusal: purpose not allow-listed for the delegate key (ROOT_MANDATE)
    bad_purpose_ctx = copy.deepcopy(ev.signed_context)
    bad_purpose_ctx["purpose"] = SignPurpose.ROOT_MANDATE.value
    bad_purpose_req = {
        "schema": "wwaa-poc/signer.request/1",
        "v": 1,
        "req_id": "req-real-bad-purpose",
        "type": SignerOp.SIGN_WWAP_ENVELOPE.value,
        "account_id": OWNER_A,
        "m": bad_purpose_ctx,
        "kem_ciphertext": None,
        "evidence": {
            **evidence,
            "action_intent": ev.action_intent,
            "authorization": ev.authorization,
        },
        "payload_type": ev.effect_payload_type,
        "payload": ev.effect_payload,
    }
    res_purp = client.call_raw_frame("delegate", encode_frame(bad_purpose_req))
    assert res_purp.result is SignerResult.REFUSED
    assert res_purp.code is ReasonCode.GRANT_RESTRICTED
    assert res_purp.signature is None
    st_after_purp = _stats()
    assert st_after_purp["op_connections"] == int(st_after_exp["op_connections"]) + 1
    assert st_after_purp["refused_count"] == int(st_after_exp["refused_count"]) + 1
    entries = verify_audit_log(isolated_signer.audit_log)
    assert entries[-2]["op"] == "SIGN_WWAP_ENVELOPE"
    assert entries[-2]["result"] == "REFUSED"
    assert entries[-2]["code"] == ReasonCode.GRANT_RESTRICTED.value

    # 5. Refusal: payload whose digest does not match signed context / action_intent
    tampered_terms = copy.deepcopy(ev.effect_payload)
    tampered_terms["price"] = "400000001"
    mismatch_req = {
        "schema": "wwaa-poc/signer.request/1",
        "v": 1,
        "req_id": "req-real-payload-mismatch",
        "type": SignerOp.SIGN_WWAP_ENVELOPE.value,
        "account_id": OWNER_A,
        "m": ev.signed_context,
        "kem_ciphertext": None,
        "evidence": {
            **evidence,
            "action_intent": ev.action_intent,
            "authorization": ev.authorization,
        },
        "payload_type": ev.effect_payload_type,
        "payload": tampered_terms,
        "recheck_context": {
            "mandate_chain": [
                {"body": dict(root_mandate.body), "signature": dict(root_mandate.signature)}
            ],
        },
    }
    res_mismatch = client.call_raw_frame("delegate", encode_frame(mismatch_req))
    assert res_mismatch.result is SignerResult.REFUSED
    assert res_mismatch.code in (ReasonCode.PAYLOAD_DIGEST_MISMATCH, ReasonCode.EVIDENCE_SIGNATURE_INVALID)
    assert res_mismatch.signature is None
    st_after_mis = _stats()
    assert st_after_mis["op_connections"] == int(st_after_purp["op_connections"]) + 1
    assert st_after_mis["refused_count"] == int(st_after_purp["refused_count"]) + 1
    entries = verify_audit_log(isolated_signer.audit_log)
    assert entries[-2]["op"] == "SIGN_WWAP_ENVELOPE"
    assert entries[-2]["result"] == "REFUSED"

    # 6. Refusal on SIGN_CHILD_MANDATE: child mandate wider than its parent (budget + action)
    wider_child = build_child_mandate(
        root_mandate.body,
        mandate_id="mandate-child-wider-1",
        delegate_id="sub-delegate-bad",
        issuer_key_id=del_pub.key_id,
        allowed_actions=(ActionKind.PAY_HOLD, ActionKind.TRANSFER, ActionKind.HOLD_RELEASE),
        per_asset_limits={FIXTURE_ASSET_ID: 800_000_000},
        fee_limits={FIXTURE_ASSET_ID: 10_000_000},
        expires_at=150,
        depth_remaining=1,
        validate_attenuation=False,
    )
    wider_child_ctx = build_mandate_signed_context(
        wider_child,
        execution_domain_digest=isolated_signer.genesis.ledger.execution_domain_digest,
        policy_epoch=1,
        authority_id=DELEGATE_A_ID,
        operation_id="op-child-wider-1",
        nonce=secrets.token_hex(16),
        not_before=1,
        expires_at=150,
        keyset_commitment_digest=cold_device.owner_a_keyset_commitment,
    )
    res_wider = client.sign_child_mandate(
        account_id=OWNER_A,
        m=dumps(wider_child_ctx),
        payload=wider_child,
        evidence=evidence,
        mandate_chain=(root_mandate,),
        public_keys=pub_keys,
    )
    assert res_wider.result is SignerResult.REFUSED
    assert res_wider.code is ReasonCode.DELEGATION_WIDENING
    assert res_wider.signature is None
    st_after_wider = _stats()
    assert st_after_wider["op_connections"] == int(st_after_mis["op_connections"]) + 1
    assert st_after_wider["refused_count"] == int(st_after_mis["refused_count"]) + 1
    entries = verify_audit_log(isolated_signer.audit_log)
    assert entries[-2]["op"] == "SIGN_CHILD_MANDATE"
    assert entries[-2]["result"] == "REFUSED"
    assert entries[-2]["code"] == ReasonCode.DELEGATION_WIDENING.value

    # 7. Valid narrower child mandate IS signed and verifies with crypto_pq.public + verify_mandate_chain
    narrow_child = build_child_mandate(
        root_mandate.body,
        mandate_id="mandate-child-narrow-1",
        delegate_id=del_pub.key_id[5:],
        issuer_key_id=del_pub.key_id,
        allowed_actions=(ActionKind.OBSERVE,),
        recipient_rules=("acct-counterparty",),
        purpose_rules=("poc:observe",),
        data_scope=("poc:schedule",),
        per_asset_limits={FIXTURE_ASSET_ID: 25_000_000},
        fee_limits={FIXTURE_ASSET_ID: 1_000_000},
        expires_at=150,
        depth_remaining=1,
    )
    narrow_child_ctx = build_mandate_signed_context(
        narrow_child,
        execution_domain_digest=isolated_signer.genesis.ledger.execution_domain_digest,
        policy_epoch=1,
        authority_id=DELEGATE_A_ID,
        operation_id="op-child-narrow-1",
        nonce=secrets.token_hex(16),
        not_before=1,
        expires_at=150,
        keyset_commitment_digest=cold_device.owner_a_keyset_commitment,
    )
    narrow_ctx_bytes = dumps(narrow_child_ctx)
    res_narrow = client.sign_child_mandate(
        account_id=OWNER_A,
        m=narrow_ctx_bytes,
        payload=narrow_child,
        evidence=evidence,
        mandate_chain=(root_mandate,),
        public_keys=pub_keys,
    )
    assert res_narrow.ok and res_narrow.signature is not None
    assert res_narrow.key_id == del_pub.key_id
    assert pq_verify(SUITE_SLH_DSA_128F, del_pub.public_key, narrow_ctx_bytes, res_narrow.signature)

    # Full 2-level chain (cold-root mandate -> delegate-signed child mandate) verifies via wwaa_core.mandates!
    child_sig_block = validate(
        "signature.block",
        {
            "schema": "wwaa-poc/signature.block/1",
            "alg": SUITE_SLH_DSA_128F,
            "key_id": del_pub.key_id,
            "sig": res_narrow.signature.hex(),
            "ctx": narrow_child_ctx,
        },
    )
    signed_child = SignedMandate(body=narrow_child, signature=child_sig_block)
    chain_ver = verify_mandate_chain(
        (root_mandate, signed_child),
        cold_device.owner_a_account_state,
        current_epoch=1,
    )
    assert chain_ver.valid, chain_ver.reason_codes

    st_after_narrow = _stats()
    assert st_after_narrow["op_connections"] == int(st_after_wider["op_connections"]) + 1
    assert st_after_narrow["signed_count"] == int(st_after_wider["signed_count"]) + 1
    entries = verify_audit_log(isolated_signer.audit_log)
    assert entries[-2]["op"] == "SIGN_CHILD_MANDATE"
    assert entries[-2]["result"] == "SIGNED"
    assert entries[-2]["code"] is None
    assert len(entries) == int(st_after_narrow["audit_lines"]) == int(st_after_narrow["accepted_connections"])


def test_gate_recheck_stateless_directly_catches_wider_child_mandate(
    isolated_signer: IsolatedSignerHandle,
    cold_device: ColdDeviceHandle,
) -> None:
    """Calling wwaa_core.broker:recheck_stateless directly on a wider child returns DELEGATION_WIDENING."""
    del_pub = isolated_signer.client.get_public("delegate", account_id=OWNER_A)
    assert del_pub.ok and del_pub.key_id is not None and del_pub.public_key is not None
    root_mandate = cold_device.owner_a_root_mandate
    wider_child = build_child_mandate(
        root_mandate.body,
        mandate_id="mandate-child-wider-direct",
        delegate_id="sub-delegate-bad",
        issuer_key_id=del_pub.key_id,
        per_asset_limits={FIXTURE_ASSET_ID: 900_000_000},
        expires_at=150,
        depth_remaining=1,
        validate_attenuation=False,
    )
    ctx = build_mandate_signed_context(
        wider_child,
        execution_domain_digest=EXECUTION_DOMAIN_DIGEST,
        policy_epoch=1,
        authority_id=DELEGATE_A_ID,
        operation_id="op-child-wider-direct",
        nonce=secrets.token_hex(16),
        not_before=10,
        expires_at=150,
        keyset_commitment_digest=cold_device.owner_a_keyset_commitment,
    )
    sign_req = {
        "schema": "wwaa-poc/signer.request/1",
        "v": 1,
        "req_id": "req-child-direct",
        "type": SignerOp.SIGN_CHILD_MANDATE.value,
        "account_id": OWNER_A,
        "m": ctx,
        "kem_ciphertext": None,
        "evidence": {
            "mandate_chain": [mandate_digest(root_mandate.body)],
            "approval_digest": None,
            "policy_head_digest": CHECKPOINT_DIGEST,
        },
    }
    reasons = recheck_stateless(
        sign_req,
        cold_device.owner_a_account_state.keys[del_pub.key_id],
        key_role=KeyRole.DELEGATE,
        allowed_ops=DELEGATE_OPS,
        current_epoch=10,
        payload_type="auth.child_mandate",
        payload_body=wider_child,
        mandate_chain=(root_mandate,),
        public_keys=cold_device.owner_a_account_state.keys,
        cold_root_key_id=cold_device.cold_root_a_key_id,
    )
    assert ReasonCode.DELEGATION_WIDENING in reasons


def test_file_modes_and_public_keys(isolated_signer: IsolatedSignerHandle) -> None:
    """Sockets are 0660, key and state files are 0600, and GET_PUBLIC returns valid keys."""
    for name in ("delegate.sock", "adjudicator.sock", "kem.sock"):
        sock_path = isolated_signer.socket_dir / name
        assert sock_path.exists()
        assert stat.S_IMODE(os.stat(sock_path).st_mode) == 0o660

    for filename in ("delegate.key", "adjudicator.key", "kem.key", "state.json"):
        path = isolated_signer.keys_dir / filename
        assert path.exists()
        assert stat.S_IMODE(os.stat(path).st_mode) == 0o600

    delegate_pub = isolated_signer.client.get_public("delegate", account_id=OWNER_A)
    adj_pub = isolated_signer.client.get_public("adjudicator", account_id=OWNER_A)
    kem_pub = isolated_signer.client.get_public("kem", account_id=OWNER_A)

    assert delegate_pub.ok and delegate_pub.public_key is not None
    assert adj_pub.ok and adj_pub.public_key is not None
    assert kem_pub.ok and kem_pub.public_key is not None

    assert len(delegate_pub.public_key) == SIG_SUITES[SUITE_SLH_DSA_128F].public_key_len
    assert len(adj_pub.public_key) == SIG_SUITES[SUITE_SLH_DSA_128F].public_key_len
    assert len(kem_pub.public_key) == KEM_SUITES[SUITE_FRODOKEM_640_SHAKE].public_key_len

    assert delegate_pub.key_id == compute_key_id(SUITE_SLH_DSA_128F, delegate_pub.public_key)
    assert adj_pub.key_id == compute_key_id(SUITE_SLH_DSA_128F, adj_pub.public_key)
    assert kem_pub.key_id == compute_key_id(SUITE_FRODOKEM_640_SHAKE, kem_pub.public_key)
    assert delegate_pub.key_id != adj_pub.key_id


def test_wwap_and_adjudicator_signatures_verify_with_public(
    isolated_signer: IsolatedSignerHandle,
    cold_device: ColdDeviceHandle,
) -> None:
    """Gated WWAP envelope and adjudicator SPINE promotion signatures verify with crypto_pq.public."""
    delegate_pub = isolated_signer.client.get_public("delegate", account_id=OWNER_A)
    adj_pub = isolated_signer.client.get_public("adjudicator", account_id=OWNER_A)
    assert delegate_pub.public_key is not None and adj_pub.public_key is not None

    ev, _draft, _terms = _make_gate_allow(isolated_signer, cold_device, operation_id="op-wwap-1")
    res_wwap = isolated_signer.client.sign_gated_send(ev, account_id=OWNER_A)
    assert res_wwap.ok and res_wwap.signature is not None
    assert pq_verify(SUITE_SLH_DSA_128F, delegate_pub.public_key, ev.signed_context_bytes, res_wwap.signature)
    tampered = bytearray(res_wwap.signature)
    tampered[0] ^= 0x01
    assert not pq_verify(SUITE_SLH_DSA_128F, delegate_pub.public_key, ev.signed_context_bytes, bytes(tampered))

    approval_digest = digest_text(record_digest("spine.owner_approval", cold_device.approval_payload))
    promo = example_for("spine.promotion_decision")
    promo["spine_class"] = "PROCEDURES"
    promo["outcome"] = "PROMOTE"
    promo["target_revision_digest"] = cold_device.approval_payload["subject_digest"]
    promo["owner_approval_digest"] = approval_digest
    promo_digest = digest_text(record_digest("spine.promotion_decision", promo))
    promo_ctx = make_signed_context(
        account_id=OWNER_A,
        purpose=SignPurpose.SPINE_DECISION,
        payload_digest=promo_digest,
        operation_id="op-promo-1",
    )
    res_promo = isolated_signer.client.sign_spine_decision(
        account_id=OWNER_A,
        m=promo_ctx,
        payload=promo,
        evidence={"mandate_chain": [], "approval_digest": approval_digest, "policy_head_digest": None},
        owner_approval=cold_device.approval_payload,
        owner_approval_signature=cold_device.approval_sig_block,
    )
    assert res_promo.ok and res_promo.signature is not None
    assert res_promo.key_id == adj_pub.key_id
    assert pq_verify(SUITE_SLH_DSA_128F, adj_pub.public_key, dumps(promo_ctx), res_promo.signature)


def test_refuses_raw_bytes_noncanonical_json_and_wrong_sockets(
    isolated_signer: IsolatedSignerHandle,
) -> None:
    """Raw bytes, non-canonical JSON, extra 'raw' field, oversized frames, and wrong sockets are refused."""
    client = isolated_signer.client

    res_raw = client.call_raw_frame("delegate", _raw_frame(b"\xff\x00\xfe\x01not-json"))
    assert res_raw.result is SignerResult.REFUSED
    assert res_raw.code is ReasonCode.UNTYPED_PROPOSAL
    assert res_raw.signature is None

    valid_req = {
        "schema": "wwaa-poc/signer.request/1",
        "v": 1,
        "req_id": "req-noncanon-1",
        "type": "GET_PUBLIC",
        "account_id": OWNER_A,
        "m": None,
        "kem_ciphertext": None,
        "evidence": {"mandate_chain": [], "approval_digest": None, "policy_head_digest": None},
    }
    noncanon_bytes = json.dumps(valid_req, indent=2, sort_keys=False).encode("utf-8")
    assert noncanon_bytes != dumps(valid_req)
    res_noncanon = client.call_raw_frame("delegate", _raw_frame(noncanon_bytes))
    assert res_noncanon.result is SignerResult.REFUSED
    assert res_noncanon.code is ReasonCode.UNTYPED_PROPOSAL

    neg_zero = b'{"account_id":"acct-alpha","v":-0}'
    res_neg0 = client.call_raw_frame("delegate", _raw_frame(neg_zero))
    assert res_neg0.result is SignerResult.REFUSED
    assert res_neg0.code is ReasonCode.UNTYPED_PROPOSAL

    raw_field_req = dict(valid_req)
    raw_field_req["raw"] = "deadbeef"
    res_extra = client.call_raw_frame("delegate", encode_frame(raw_field_req))
    assert res_extra.result is SignerResult.REFUSED
    assert res_extra.code is ReasonCode.UNTYPED_PROPOSAL

    oversized_header = (300 * 1024).to_bytes(4, "big")
    res_big = client.call_raw_frame("delegate", oversized_header)
    assert res_big.result is SignerResult.REFUSED
    assert res_big.code is ReasonCode.UNTYPED_PROPOSAL

    # Wrong socket: SIGN_SPINE_DECISION sent to delegate.sock
    promo = example_for("spine.promotion_decision")
    promo_digest = digest_text(record_digest("spine.promotion_decision", promo))
    promo_ctx = make_signed_context(
        account_id=OWNER_A,
        purpose=SignPurpose.SPINE_DECISION,
        payload_digest=promo_digest,
    )
    promo_req = {
        "schema": "wwaa-poc/signer.request/1",
        "v": 1,
        "req_id": "req-spine-on-delegate",
        "type": SignerOp.SIGN_SPINE_DECISION.value,
        "account_id": OWNER_A,
        "m": promo_ctx,
        "kem_ciphertext": None,
        "evidence": {"mandate_chain": [], "approval_digest": None, "policy_head_digest": None},
        "payload_type": "spine.promotion_decision",
        "payload": promo,
    }
    res_spine_on_del = client.call_raw_frame("delegate", encode_frame(promo_req))
    assert res_spine_on_del.result is SignerResult.REFUSED
    assert res_spine_on_del.code is ReasonCode.GRANT_RESTRICTED
    assert res_spine_on_del.signature is None


@pytest.mark.unit
def test_recheck_hook_strict_return_value_interpretation() -> None:
    """run_recheck_hook allows only empty list/tuple, refuses non-empty, and fails closed on anything else."""
    sign_req = example_for("signer.request")
    key_rec = example_for("key")
    kwargs = {
        "key_role": KeyRole.DELEGATE,
        "allowed_ops": DELEGATE_OPS,
        "current_epoch": 1,
    }

    assert run_recheck_hook("tests.protocol.signer._hooks:allow_hook", sign_req, key_rec, **kwargs) == (
        SignerResult.SIGNED,
        None,
    )
    assert run_recheck_hook("tests.protocol.signer._hooks:allow_tuple_hook", sign_req, key_rec, **kwargs) == (
        SignerResult.SIGNED,
        None,
    )
    assert run_recheck_hook("tests.protocol.signer._hooks:refuse_budget_hook", sign_req, key_rec, **kwargs) == (
        SignerResult.REFUSED,
        ReasonCode.BUDGET_EXCEEDED,
    )
    # Non-sequence returns (None, True, mapping), exceptions, and missing hooks MUST all fail closed.
    for bad_spec in (
        "tests.protocol.signer._hooks:return_none_hook",
        "tests.protocol.signer._hooks:return_true_hook",
        "tests.protocol.signer._hooks:return_mapping_hook",
        "tests.protocol.signer._hooks:crashing_hook",
        "wwaa_services.isolated_signer.nonexistent:missing_hook",
        "malformed-spec-no-colon",
    ):
        assert run_recheck_hook(bad_spec, sign_req, key_rec, **kwargs) == (
            SignerResult.REFUSED,
            ReasonCode.VERIFICATION_UNAVAILABLE,
        )


def test_kem_decapsulate_verifies_envelope_signature_first(
    isolated_signer: IsolatedSignerHandle,
) -> None:
    """KEM_DECAPSULATE verifies the enclosing signed envelope before decapsulating."""
    client = isolated_signer.client
    kem_pub = client.get_public("kem", account_id=OWNER_A)
    assert kem_pub.ok and kem_pub.public_key is not None

    plaintext = b"sealed-delivery-secret-value-42"
    kdf_tag = b"wwaa-poc/v1/sealed.kdf"
    binding = b"op-sealed-1|term-cid-demo"
    box = seal(kem_pub.public_key, plaintext, kdf_tag, binding, suite=SUITE_FRODOKEM_640_SHAKE)

    sender_kp = generate_sig_keypair(SUITE_SLH_DSA_128F)
    sender_key = {
        "schema": "wwaa-poc/key/1",
        "suite_id": SUITE_SLH_DSA_128F,
        "public_key": sender_kp.public_key.hex(),
    }
    sender_key_id = compute_key_id(SUITE_SLH_DSA_128F, sender_kp.public_key)

    access_release = example_for("access.release")
    access_release["sender_authority_id"] = "acct-sender"
    access_release["recipient_authority_id"] = OWNER_A
    access_release["kem_ciphertext"] = box.kem_ciphertext.hex()
    access_release["aead_nonce"] = SEALED_NONCE.hex()
    access_release["aead_ciphertext"] = box.aead_ciphertext.hex()

    env_ctx = make_signed_context(
        account_id="acct-sender",
        purpose=SignPurpose.WWAP_ENVELOPE,
        payload_digest=digest_text(record_digest("access.release", access_release)),
        audience=OWNER_A,
        operation_id="op-sealed-1",
    )
    sender_sig = pq_sign(SUITE_SLH_DSA_128F, sender_kp.secret_key, dumps(env_ctx))
    envelope = {
        "schema": "wwaa-poc/wwap.envelope/1",
        "v": 1,
        "type": "access.release",
        "payload": access_release,
        "att": [
            {
                "schema": "wwaa-poc/signature.block/1",
                "alg": SUITE_SLH_DSA_128F,
                "key_id": sender_key_id,
                "sig": sender_sig.hex(),
                "ctx": env_ctx,
            }
        ],
    }

    res_ok = client.kem_decapsulate(
        account_id=OWNER_A,
        kem_ciphertext=box.kem_ciphertext,
        envelope=envelope,
        sender_key=sender_key,
    )
    assert res_ok.ok and res_ok.shared_secret is not None
    opened = open_with_shared_secret(box, res_ok.shared_secret, kdf_tag, binding)
    assert opened == plaintext

    bad_sig_bytes = bytearray(sender_sig)
    bad_sig_bytes[10] ^= 0xFF
    bad_envelope = copy.deepcopy(envelope)
    bad_envelope["att"][0]["sig"] = bytes(bad_sig_bytes).hex()
    res_bad_sig = client.kem_decapsulate(
        account_id=OWNER_A,
        kem_ciphertext=box.kem_ciphertext,
        envelope=bad_envelope,
        sender_key=sender_key,
    )
    assert res_bad_sig.result is SignerResult.REFUSED
    assert res_bad_sig.code is ReasonCode.EVIDENCE_SIGNATURE_INVALID
    assert res_bad_sig.shared_secret is None

    other_box = seal(kem_pub.public_key, b"other", kdf_tag, binding, suite=SUITE_FRODOKEM_640_SHAKE)
    res_swap = client.kem_decapsulate(
        account_id=OWNER_A,
        kem_ciphertext=other_box.kem_ciphertext,
        envelope=envelope,
        sender_key=sender_key,
    )
    assert res_swap.result is SignerResult.REFUSED
    assert res_swap.code is ReasonCode.UNTYPED_PROPOSAL
    assert res_swap.shared_secret is None


@pytest.mark.slow
def test_policy_update_rotation_restart_custom_refuse_and_missing_hook(
    tmp_path: Path,
    isolated_signer: IsolatedSignerHandle,
    cold_device: ColdDeviceHandle,
) -> None:
    """Keys and epoch fence persist across restart; custom refusing hook, missing hook, and peer-uid fail closed."""
    orig_del = isolated_signer.client.get_public("delegate", account_id=OWNER_A)
    orig_adj = isolated_signer.client.get_public("adjudicator", account_id=OWNER_A)
    orig_kem = isolated_signer.client.get_public("kem", account_id=OWNER_A)

    policy_base = tmp_path / "policy_restart"
    copy_keys_dir(isolated_signer.keys_dir, policy_base / "keys")
    refuse_hook_base = tmp_path / "refuse_hook_signer"

    # Wave 1 (overlapped): policy_restart daemon (real default hook) + custom refusing-hook daemon.
    p_pol, sock_pol, keys_pol, _pub_p, _aud_p, _hk_p, rdy_pol = launch_isolated_signer(
        policy_base,
        recheck_hook=None,  # real wwaa_core.broker:recheck_stateless
        cold_root_key_file=cold_device.cold_root_a_file,
        account_id=OWNER_A,
        wait_ready=False,
    )
    p_ref, sock_ref, _keys_r, _pub_r, _aud_r, hk_ref, rdy_ref = launch_isolated_signer(
        refuse_hook_base,
        recheck_hook="tests.protocol.signer._hooks:refuse_budget_hook",
        cold_root_key_file=cold_device.cold_root_a_file,
        account_id=OWNER_A,
        wait_ready=False,
    )
    root_mandate = cold_device.owner_a_root_mandate
    root_evidence = {
        "mandate_chain": [mandate_digest(root_mandate.body)],
        "approval_digest": None,
        "policy_head_digest": CHECKPOINT_DIGEST,
    }
    try:
        wait_for_file(rdy_pol, p_pol)
        wait_for_file(rdy_ref, p_ref)

        # Custom refusing hook (real signature) runs in subprocess on SIGN_CHILD_MANDATE and stops signing.
        ref_client = IsolatedSignerClient(sock_ref)
        ref_del = ref_client.get_public("delegate", account_id=OWNER_A)
        assert ref_del.ok and ref_del.key_id is not None
        child_body = build_child_mandate(
            root_mandate.body,
            mandate_id="mandate-custom-refuse",
            delegate_id="sub-delegate-refuse",
            issuer_key_id=ref_del.key_id,
            allowed_actions=(ActionKind.OBSERVE,),
            recipient_rules=("acct-counterparty",),
            purpose_rules=("poc:observe",),
            data_scope=("poc:schedule",),
            per_asset_limits={FIXTURE_ASSET_ID: 10_000_000},
            fee_limits={FIXTURE_ASSET_ID: 1_000_000},
            expires_at=150,
            depth_remaining=1,
        )
        ref_ctx = build_mandate_signed_context(
            child_body,
            execution_domain_digest=isolated_signer.genesis.ledger.execution_domain_digest,
            policy_epoch=1,
            authority_id=DELEGATE_A_ID,
            operation_id="op-custom-refuse",
            nonce=secrets.token_hex(16),
            not_before=1,
            expires_at=150,
            keyset_commitment_digest=cold_device.owner_a_keyset_commitment,
        )
        res_ref = ref_client.sign_child_mandate(
            account_id=OWNER_A,
            m=ref_ctx,
            payload=child_body,
            evidence=root_evidence,
            mandate_chain=(root_mandate,),
        )
        assert res_ref.result is SignerResult.REFUSED
        assert res_ref.code is ReasonCode.BUDGET_EXCEEDED
        assert res_ref.signature is None
        hook_entries = [json.loads(line) for line in hk_ref.read_text(encoding="utf-8").splitlines()]
        assert len(hook_entries) == 1
        assert hook_entries[0]["op"] == "SIGN_CHILD_MANDATE"
        assert hook_entries[0]["key_role"] == "DELEGATE"

        # Persisted keys loaded identically on policy_base.
        pol_client = IsolatedSignerClient(sock_pol)
        assert pol_client.get_public("delegate", account_id=OWNER_A).key_id == orig_del.key_id
        assert pol_client.get_public("adjudicator", account_id=OWNER_A).key_id == orig_adj.key_id
        assert pol_client.get_public("kem", account_id=OWNER_A).key_id == orig_kem.key_id

        # Prepare rotation stages a new key without replacing active delegate yet.
        rot_res = pol_client.prepare_rotation(account_id=OWNER_A)
        assert rot_res.ok and rot_res.key_id is not None and rot_res.public_key is not None
        assert rot_res.key_id != orig_del.key_id
        assert pol_client.get_public("delegate", account_id=OWNER_A).key_id == orig_del.key_id
        assert stat.S_IMODE(os.stat(keys_pol / "delegate_pending.key").st_mode) == 0o600

        # The owner signs for this key. Then the node, which may be hostile, has another one prepared.
        keyset, pu, cold_sig = sign_policy_update(cold_device, rot_res.key_id, approval_code="CODE-POLICY-ROT")
        own_key = pol_client.prepare_rotation(account_id=OWNER_A)
        assert own_key.ok and own_key.key_id not in (None, rot_res.key_id, orig_del.key_id)

        # Tampered cold-root signature is refused.
        pu_digest = digest_text(record_digest("auth.policy_update", pu))
        ack_ctx = make_signed_context(
            account_id=OWNER_A,
            purpose=SignPurpose.POLICY_ACK,
            payload_digest=pu_digest,
            policy_epoch="2",
            operation_id="op-apply-pu-1",
        )
        bad_cold_sig = copy.deepcopy(cold_sig)
        raw_sig = bytearray(bytes.fromhex(bad_cold_sig["sig"]))
        raw_sig[0] ^= 0x01
        bad_cold_sig["sig"] = bytes(raw_sig).hex()
        res_bad_pu = pol_client.apply_policy_update(
            account_id=OWNER_A,
            m=ack_ctx,
            policy_update=pu,
            cold_root_signature=bad_cold_sig,
            new_keyset=keyset,
        )
        assert res_bad_pu.result is SignerResult.REFUSED
        assert res_bad_pu.code is ReasonCode.POLICY_UPDATE_NOT_COLD_ROOT
        assert res_bad_pu.signature is None

        # With the owner's real signature the node still cannot choose the key: not by the option, not by a
        # keyset of its own. Nor can it enter the epoch without the new key and so lose the update.
        for keys in (
            {"activate_pending_key": True},
            {"activate_pending_key": False},
            {"activate_pending_key": True, "new_keyset": {**keyset, "delegate_key_ids": [own_key.key_id]}},
            {"new_keyset": {**keyset, "delegate_key_ids": sorted([own_key.key_id, rot_res.key_id])}},
        ):
            chosen = pol_client.apply_policy_update(
                account_id=OWNER_A, m=ack_ctx, policy_update=pu, cold_root_signature=cold_sig, **keys
            )
            assert (chosen.result, chosen.code) == (SignerResult.REFUSED, ReasonCode.KEY_NOT_IN_KEYSET)
            assert pol_client.get_public("delegate", account_id=OWNER_A).key_id == orig_del.key_id

        # Valid cold-root policy update advances epoch 1 -> 2 and promotes the key that the owner signed for.
        res_apply = pol_client.apply_policy_update(
            account_id=OWNER_A,
            m=ack_ctx,
            policy_update=pu,
            cold_root_signature=cold_sig,
            new_keyset=keyset,
        )
        assert res_apply.ok and res_apply.signature is not None
        assert res_apply.key_id == rot_res.key_id
        assert pq_verify(SUITE_SLH_DSA_128F, rot_res.public_key, dumps(ack_ctx), res_apply.signature)
        assert pol_client.get_public("delegate", account_id=OWNER_A).key_id == rot_res.key_id

        # Signing under old epoch 1 is immediately refused.
        old_child = build_child_mandate(
            root_mandate.body,
            mandate_id="mandate-old-epoch",
            delegate_id="sub-delegate-old",
            issuer_key_id=rot_res.key_id,
            allowed_actions=(ActionKind.OBSERVE,),
            recipient_rules=("acct-counterparty",),
            purpose_rules=("poc:observe",),
            data_scope=("poc:schedule",),
            per_asset_limits={FIXTURE_ASSET_ID: 10_000_000},
            fee_limits={FIXTURE_ASSET_ID: 1_000_000},
            expires_at=150,
            depth_remaining=1,
        )
        old_epoch_ctx = build_mandate_signed_context(
            old_child,
            execution_domain_digest=isolated_signer.genesis.ledger.execution_domain_digest,
            policy_epoch=1,
            authority_id=DELEGATE_A_ID,
            operation_id="op-old-epoch-1",
            nonce=secrets.token_hex(16),
            not_before=1,
            expires_at=150,
            keyset_commitment_digest=cold_device.owner_a_keyset_commitment,
        )
        res_old = pol_client.sign_child_mandate(
            account_id=OWNER_A,
            m=old_epoch_ctx,
            payload=old_child,
            evidence=root_evidence,
            mandate_chain=(root_mandate,),
        )
        assert res_old.result is SignerResult.REFUSED
        assert res_old.code is ReasonCode.POLICY_EPOCH_SUPERSEDED
        assert res_old.signature is None
    finally:
        stop_process(p_pol)
        stop_process(p_ref)

    # Wave 2 (overlapped): restart policy_base daemon + missing-hook daemon + peer-uid daemon.
    unlisted_uid = 99999 if os.geteuid() != 99999 else 99998
    p_pol2, sock_pol2, keys_pol2, _pub_p2, aud_pol2, _hk_p2, rdy_pol2 = launch_isolated_signer(
        policy_base,
        recheck_hook=None,  # real wwaa_core.broker:recheck_stateless
        cold_root_key_file=cold_device.cold_root_a_file,
        account_id=OWNER_A,
        wait_ready=False,
    )
    p_miss, sock_miss, _keys_m, _pub_m, _aud_m, _hk_m, rdy_miss = launch_isolated_signer(
        tmp_path / "missing_hook_signer",
        recheck_hook="wwaa_services.isolated_signer.nonexistent:missing_hook",
        cold_root_key_file=cold_device.cold_root_a_file,
        account_id=OWNER_A,
        wait_ready=False,
    )
    p_uid, sock_uid, _keys_u, _pub_u, aud_uid, _hk_u, rdy_uid = launch_isolated_signer(
        tmp_path / "peer_uid_signer",
        allowed_uids=[unlisted_uid],
        cold_root_key_file=cold_device.cold_root_a_file,
        account_id=OWNER_A,
        wait_ready=False,
    )
    try:
        wait_for_file(rdy_pol2, p_pol2)
        wait_for_file(rdy_miss, p_miss)
        wait_for_file(rdy_uid, p_uid)

        # Missing hook fails closed in subprocess on SIGN_CHILD_MANDATE.
        miss_client = IsolatedSignerClient(sock_miss)
        miss_del = miss_client.get_public("delegate", account_id=OWNER_A)
        assert miss_del.ok and miss_del.key_id is not None
        miss_child = build_child_mandate(
            root_mandate.body,
            mandate_id="mandate-missing-hook",
            delegate_id="sub-delegate-miss",
            issuer_key_id=miss_del.key_id,
            allowed_actions=(ActionKind.OBSERVE,),
            recipient_rules=("acct-counterparty",),
            purpose_rules=("poc:observe",),
            data_scope=("poc:schedule",),
            per_asset_limits={FIXTURE_ASSET_ID: 10_000_000},
            fee_limits={FIXTURE_ASSET_ID: 1_000_000},
            expires_at=150,
            depth_remaining=1,
        )
        miss_ctx = build_mandate_signed_context(
            miss_child,
            execution_domain_digest=isolated_signer.genesis.ledger.execution_domain_digest,
            policy_epoch=1,
            authority_id=DELEGATE_A_ID,
            operation_id="op-missing-hook",
            nonce=secrets.token_hex(16),
            not_before=1,
            expires_at=150,
            keyset_commitment_digest=cold_device.owner_a_keyset_commitment,
        )
        res_miss = miss_client.sign_child_mandate(
            account_id=OWNER_A,
            m=miss_ctx,
            payload=miss_child,
            evidence=root_evidence,
            mandate_chain=(root_mandate,),
        )
        assert res_miss.result is SignerResult.REFUSED
        assert res_miss.code is ReasonCode.VERIFICATION_UNAVAILABLE
        assert res_miss.signature is None

        # Peer-uid check refuses unlisted uid.
        uid_client = IsolatedSignerClient(sock_uid)
        res_uid = uid_client.get_public("delegate", account_id=OWNER_A)
        assert res_uid.result is SignerResult.REFUSED
        assert res_uid.code is ReasonCode.GRANT_RESTRICTED
        assert res_uid.public_key is None
        uid_entries = verify_audit_log(aud_uid)
        assert len(uid_entries) == 1
        assert uid_entries[0]["op"] == "PEER_UID_REJECTED"
        assert uid_entries[0]["peer_uid"] == os.geteuid()

        # After restart: rotated delegate key + adjudicator + KEM + epoch 2 fence persist.
        pol_client2 = IsolatedSignerClient(sock_pol2)
        assert pol_client2.get_public("delegate", account_id=OWNER_A).key_id == rot_res.key_id
        adj_after = pol_client2.get_public("adjudicator", account_id=OWNER_A)
        assert adj_after.key_id == orig_adj.key_id and adj_after.public_key is not None
        assert pol_client2.get_public("kem", account_id=OWNER_A).key_id == orig_kem.key_id
        for key_file in keys_pol2.glob("*.key"):
            assert stat.S_IMODE(os.stat(key_file).st_mode) == 0o600

        res_old_after = pol_client2.sign_child_mandate(
            account_id=OWNER_A,
            m=old_epoch_ctx,
            payload=old_child,
            evidence=root_evidence,
            mandate_chain=(root_mandate,),
        )
        assert res_old_after.result is SignerResult.REFUSED
        assert res_old_after.code is ReasonCode.POLICY_EPOCH_SUPERSEDED

        # Epoch-1 mandate on epoch-2 SIGN_CHILD_MANDATE is refused with POLICY_EPOCH_SUPERSEDED.
        stale_mandate_ctx = build_mandate_signed_context(
            old_child,
            execution_domain_digest=isolated_signer.genesis.ledger.execution_domain_digest,
            policy_epoch=2,
            authority_id=DELEGATE_A_ID,
            operation_id="op-stale-mandate-after-restart",
            nonce=secrets.token_hex(16),
            not_before=2,
            expires_at=150,
            keyset_commitment_digest=cold_device.owner_a_keyset_commitment,
        )
        res_stale_mandate = pol_client2.sign_child_mandate(
            account_id=OWNER_A,
            m=stale_mandate_ctx,
            payload=old_child,
            evidence=root_evidence,
            mandate_chain=(root_mandate,),
        )
        assert res_stale_mandate.result is SignerResult.REFUSED
        assert res_stale_mandate.code is ReasonCode.POLICY_EPOCH_SUPERSEDED

        # New epoch 2 signing succeeds after restart (non-Procedures STATE promotion on adjudicator).
        state_promo = example_for("spine.promotion_decision")
        state_promo["spine_class"] = "STATE"
        state_promo["outcome"] = "PROMOTE"
        state_promo["owner_approval_digest"] = None
        new_ctx_after = make_signed_context(
            account_id=OWNER_A,
            purpose=SignPurpose.SPINE_DECISION,
            payload_digest=digest_text(record_digest("spine.promotion_decision", state_promo)),
            policy_epoch="2",
            not_before="2",
            expires_at="200",
            operation_id="op-new-epoch-after-restart",
        )
        res_new_after = pol_client2.sign_spine_decision(
            account_id=OWNER_A,
            m=new_ctx_after,
            payload=state_promo,
        )
        assert res_new_after.ok and res_new_after.signature is not None
        assert res_new_after.key_id == orig_adj.key_id
        assert pq_verify(SUITE_SLH_DSA_128F, adj_after.public_key, dumps(new_ctx_after), res_new_after.signature)

        stats_res = pol_client2.get_stats("delegate", account_id=OWNER_A)
        assert stats_res.ok and stats_res.stats is not None
        assert stats_res.stats["policy_epoch"] == "2"
        entries = verify_audit_log(aud_pol2)
        assert len(entries) == stats_res.stats["audit_lines"] == stats_res.stats["accepted_connections"]
    finally:
        stop_process(p_pol2)
        stop_process(p_miss)
        stop_process(p_uid)


def test_selftest_failure_exits_nonzero_before_listening(tmp_path: Path) -> None:
    """A failing PQ self-test exits non-zero before creating any socket or key."""
    base_dir = tmp_path / "selftest_fail"
    proc, socket_dir, keys_dir, _pub_dir, _audit, _hook, _ready = launch_isolated_signer(
        base_dir,
        genesis_path=base_dir / "genesis.json",
        extra_env={"LIBOQS_VERSION": "0.0.0-invalid"},
        wait_ready=False,
    )
    _stdout, stderr = proc.communicate(timeout=15)
    assert proc.returncode != 0
    assert b"PQ SELF-TEST FAILED" in stderr
    assert not (socket_dir / "delegate.sock").exists()
    assert not (keys_dir / "delegate.key").exists()


def test_no_secret_key_leaks_and_counters_match_audit_log(
    isolated_signer: IsolatedSignerHandle,
    cold_device: ColdDeviceHandle,
) -> None:
    """No response, audit line, or public export leaks secret bytes; counters and audit lines match."""
    client = isolated_signer.client
    secrets_list = collect_secret_material(isolated_signer.keys_dir)

    stats_before = client.get_stats("delegate", account_id=OWNER_A)
    assert stats_before.ok and stats_before.stats is not None

    stats_poll = client.get_stats("adjudicator", account_id=OWNER_A)
    assert stats_poll.ok and stats_poll.stats is not None
    assert stats_poll.stats["op_connections"] == stats_before.stats["op_connections"]
    assert stats_poll.stats["signed_count"] == stats_before.stats["signed_count"]
    assert stats_poll.stats["refused_count"] == stats_before.stats["refused_count"]
    assert stats_poll.stats["accepted_connections"] == stats_before.stats["accepted_connections"] + 1

    responses = [
        stats_before,
        stats_poll,
        client.get_public("delegate", account_id=OWNER_A),
        client.get_public("adjudicator", account_id=OWNER_A),
        client.get_public("kem", account_id=OWNER_A),
    ]
    ev, _draft, _terms = _make_gate_allow(
        isolated_signer, cold_device, operation_id="op-leak-check"
    )
    responses.append(client.sign_gated_send(ev, account_id=OWNER_A))
    stats_after = client.get_stats("kem", account_id=OWNER_A)
    assert stats_after.ok and stats_after.stats is not None
    responses.append(stats_after)

    for resp in responses:
        assert_no_secret_leak(dumps(resp.raw), secrets_list)

    pub_file = isolated_signer.pub_dir / "public_keys.json"
    assert pub_file.exists()
    assert_no_secret_leak(pub_file.read_bytes(), secrets_list)
    assert_no_secret_leak(isolated_signer.audit_log.read_bytes(), secrets_list)

    assert stats_after.stats["signed_count"] == stats_poll.stats["signed_count"] + 1
    assert stats_after.stats["op_connections"] == stats_poll.stats["op_connections"] + 4
    entries = verify_audit_log(isolated_signer.audit_log)
    assert len(entries) == stats_after.stats["audit_lines"] == stats_after.stats["accepted_connections"]
    assert stats_after.audit_seq == len(entries)
    assert sum(stats_after.stats["sockets"].values()) == stats_after.stats["accepted_connections"]
    assert sum(stats_after.stats["ops"].values()) == stats_after.stats["accepted_connections"]
    assert sys.version_info >= (3, 12)


@pytest.mark.unit
def test_clients_never_import_secret_crypto_or_web_stack() -> None:
    """Clients must remain importable by key-free services (agent_node, owner_console)."""
    code = (
        "import sys; "
        "import wwaa_services.isolated_signer.client; "
        "import wwaa_services.cold_device.client; "
        "forbidden = ['wwaa_core.crypto_pq.secret', 'oqs', 'fastapi', 'pydantic', 'httpx']; "
        "loaded = [m for m in forbidden if m in sys.modules]; "
        "assert not loaded, f'forbidden modules loaded by clients: {loaded}'"
    )
    proc = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=False)
    assert proc.returncode == 0, proc.stderr

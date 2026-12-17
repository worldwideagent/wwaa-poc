"""Tests for the isolated signer daemon and client over real Unix sockets."""

from __future__ import annotations

import copy
import json
import os
import stat
import subprocess
import sys
from pathlib import Path

import pytest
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
from wwaa_core.dst import digest_text
from wwaa_core.errors import ReasonCode
from wwaa_core.types import example_for, record_digest
from wwaa_core.types.signing import SignerOp, SignerResult, SignPurpose
from wwaa_services.isolated_signer.client import IsolatedSignerClient
from wwaa_services.isolated_signer.daemon.audit import verify_audit_log
from wwaa_services.isolated_signer.daemon.keystore import compute_key_id

from .conftest import (
    OWNER_A,
    ColdDeviceHandle,
    IsolatedSignerHandle,
    assert_no_secret_leak,
    collect_secret_material,
    copy_keys_dir,
    launch_isolated_signer,
    make_signed_context,
    stop_process,
    wait_for_file,
)

pytestmark = pytest.mark.crypto


def _raw_frame(body: bytes) -> bytes:
    return len(body).to_bytes(4, "big") + body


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


def test_signatures_verify_with_crypto_pq_public(
    isolated_signer: IsolatedSignerHandle,
    cold_device: ColdDeviceHandle,
) -> None:
    """Delegate and adjudicator signatures verify with crypto_pq.public and reject tampering."""
    delegate_pub = isolated_signer.client.get_public("delegate", account_id=OWNER_A)
    adj_pub = isolated_signer.client.get_public("adjudicator", account_id=OWNER_A)
    assert delegate_pub.public_key is not None and adj_pub.public_key is not None

    # 1. SIGN_DISPATCH
    dispatch = example_for("dispatch.envelope")
    dispatch_digest = digest_text(record_digest("dispatch.envelope", dispatch))
    dispatch_ctx = make_signed_context(
        account_id=OWNER_A,
        purpose=SignPurpose.DISPATCH,
        payload_digest=dispatch_digest,
        operation_id="op-dispatch-1",
    )
    res_disp = isolated_signer.client.sign_dispatch(
        account_id=OWNER_A,
        m=dispatch_ctx,
        payload=dispatch,
        recheck_context={"mode": "allow"},
    )
    assert res_disp.ok and res_disp.signature is not None
    assert res_disp.key_id == delegate_pub.key_id
    assert pq_verify(SUITE_SLH_DSA_128F, delegate_pub.public_key, dumps(dispatch_ctx), res_disp.signature)
    tampered = bytearray(res_disp.signature)
    tampered[0] ^= 0x01
    assert not pq_verify(SUITE_SLH_DSA_128F, delegate_pub.public_key, dumps(dispatch_ctx), bytes(tampered))

    # 2. SIGN_WWAP_ENVELOPE
    interest = example_for("route.interest")
    interest_digest = digest_text(record_digest("route.interest", interest))
    wwap_ctx = make_signed_context(
        account_id=OWNER_A,
        purpose=SignPurpose.WWAP_ENVELOPE,
        payload_digest=interest_digest,
        operation_id="op-wwap-1",
    )
    res_wwap = isolated_signer.client.sign_wwap_envelope(
        account_id=OWNER_A,
        m=wwap_ctx,
        payload_type="route.interest",
        payload=interest,
    )
    assert res_wwap.ok and res_wwap.signature is not None
    assert pq_verify(SUITE_SLH_DSA_128F, delegate_pub.public_key, dumps(wwap_ctx), res_wwap.signature)

    # 3. SIGN_CHILD_MANDATE
    child = example_for("auth.child_mandate")
    child["principal_id"] = OWNER_A
    child_digest = digest_text(record_digest("auth.child_mandate", child))
    child_ctx = make_signed_context(
        account_id=OWNER_A,
        purpose=SignPurpose.CHILD_MANDATE,
        payload_digest=child_digest,
        operation_id="op-child-1",
    )
    res_child = isolated_signer.client.sign_child_mandate(
        account_id=OWNER_A,
        m=child_ctx,
        payload=child,
        recheck_context={"mode": "allow_true"},
    )
    assert res_child.ok and res_child.signature is not None
    assert pq_verify(SUITE_SLH_DSA_128F, delegate_pub.public_key, dumps(child_ctx), res_child.signature)

    # 4. SIGN_SPINE_DECISION (PROCEDURES promotion backed by cold-root approval)
    approval_digest = digest_text(record_digest("spine.owner_approval", cold_device.approval_payload))
    promo = example_for("spine.promotion_decision")
    promo["spine_class"] = "PROCEDURES"
    promo["outcome"] = "PROMOTE"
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
        owner_approval_signature=cold_device.approval_sig_block,
    )
    assert res_promo.ok and res_promo.signature is not None
    assert res_promo.key_id == adj_pub.key_id
    assert pq_verify(SUITE_SLH_DSA_128F, adj_pub.public_key, dumps(promo_ctx), res_promo.signature)


def test_refuses_raw_bytes_and_noncanonical_json(isolated_signer: IsolatedSignerHandle) -> None:
    """Raw bytes, non-canonical JSON, unknown 'raw' field, and oversized frames are refused."""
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


def test_refuses_wrong_purpose_wrong_socket_and_digest_mismatch(
    isolated_signer: IsolatedSignerHandle,
) -> None:
    """Wrong purpose, wrong socket, and payload-digest mismatch are all refused."""
    client = isolated_signer.client
    dispatch = example_for("dispatch.envelope")
    dispatch_digest = digest_text(record_digest("dispatch.envelope", dispatch))

    bad_purpose_ctx = make_signed_context(
        account_id=OWNER_A,
        purpose=SignPurpose.ROOT_MANDATE,
        payload_digest=dispatch_digest,
    )
    bad_purpose_req = {
        "schema": "wwaa-poc/signer.request/1",
        "v": 1,
        "req_id": "req-bad-purpose",
        "type": SignerOp.SIGN_DISPATCH.value,
        "account_id": OWNER_A,
        "m": bad_purpose_ctx,
        "kem_ciphertext": None,
        "evidence": {"mandate_chain": [], "approval_digest": None, "policy_head_digest": None},
        "payload_type": "dispatch.envelope",
        "payload": dispatch,
    }
    res_bad_purpose = client.call_raw_frame("delegate", encode_frame(bad_purpose_req))
    assert res_bad_purpose.result is SignerResult.REFUSED
    assert res_bad_purpose.code is ReasonCode.GRANT_RESTRICTED
    assert res_bad_purpose.signature is None

    good_ctx = make_signed_context(
        account_id=OWNER_A,
        purpose=SignPurpose.DISPATCH,
        payload_digest=dispatch_digest,
    )
    wrong_sock_req = dict(bad_purpose_req, req_id="req-wrong-sock", m=good_ctx)
    res_wrong_sock = client.call_raw_frame("adjudicator", encode_frame(wrong_sock_req))
    assert res_wrong_sock.result is SignerResult.REFUSED
    assert res_wrong_sock.code is ReasonCode.GRANT_RESTRICTED
    assert res_wrong_sock.signature is None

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

    tampered_dispatch = copy.deepcopy(dispatch)
    tampered_dispatch["dispatch_expiry"] = "999"
    res_mismatch = client.sign_dispatch(
        account_id=OWNER_A,
        m=good_ctx,
        payload=tampered_dispatch,
        recheck_context={"mode": "allow"},
    )
    assert res_mismatch.result is SignerResult.REFUSED
    assert res_mismatch.code is ReasonCode.UNTYPED_PROPOSAL
    assert res_mismatch.signature is None


def test_recheck_hook_invoked_and_refusals_stop_signing(
    isolated_signer: IsolatedSignerHandle,
) -> None:
    """Stateless re-check hook runs before SIGN_DISPATCH and SIGN_CHILD_MANDATE; denials stop signing."""
    client = isolated_signer.client
    dispatch = example_for("dispatch.envelope")
    dispatch_digest = digest_text(record_digest("dispatch.envelope", dispatch))
    before_lines = (
        len(isolated_signer.hook_log.read_text(encoding="utf-8").splitlines())
        if isolated_signer.hook_log.exists()
        else 0
    )

    cases = [
        ("deny_exc", SignerResult.REFUSED, ReasonCode.BUDGET_EXCEEDED),
        ("deny_false", SignerResult.REFUSED, ReasonCode.GRANT_RESTRICTED),
        ("deny_dict", SignerResult.REFUSED, ReasonCode.ACTION_NOT_IN_MANDATE),
        ("indeterminate", SignerResult.INDETERMINATE, ReasonCode.STATUS_WATERMARK_STALE),
        ("raise", SignerResult.REFUSED, ReasonCode.VERIFICATION_UNAVAILABLE),
        ("garbage", SignerResult.REFUSED, ReasonCode.VERIFICATION_UNAVAILABLE),
    ]
    for mode, expected_result, expected_code in cases:
        ctx = make_signed_context(
            account_id=OWNER_A,
            purpose=SignPurpose.DISPATCH,
            payload_digest=dispatch_digest,
            operation_id=f"op-recheck-{mode}",
        )
        res = client.sign_dispatch(
            account_id=OWNER_A,
            m=ctx,
            payload=dispatch,
            recheck_context={"mode": mode},
        )
        assert res.result is expected_result
        assert res.code is expected_code
        assert res.signature is None

    child = example_for("auth.child_mandate")
    child["principal_id"] = OWNER_A
    child_ctx = make_signed_context(
        account_id=OWNER_A,
        purpose=SignPurpose.CHILD_MANDATE,
        payload_digest=digest_text(record_digest("auth.child_mandate", child)),
        operation_id="op-recheck-child",
    )
    res_child = client.sign_child_mandate(
        account_id=OWNER_A,
        m=child_ctx,
        payload=child,
        recheck_context={"mode": "deny_exc"},
    )
    assert res_child.result is SignerResult.REFUSED
    assert res_child.code is ReasonCode.BUDGET_EXCEEDED
    assert res_child.signature is None

    after_lines = isolated_signer.hook_log.read_text(encoding="utf-8").splitlines()
    assert len(after_lines) >= before_lines + len(cases) + 1
    last_entry = json.loads(after_lines[-1])
    assert last_entry["op"] == "SIGN_CHILD_MANDATE"
    assert last_entry["account_id"] == OWNER_A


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

    other_kp = generate_sig_keypair(SUITE_SLH_DSA_128F)
    wrong_sender_key = {
        "schema": "wwaa-poc/key/1",
        "suite_id": SUITE_SLH_DSA_128F,
        "public_key": other_kp.public_key.hex(),
    }
    res_wrong_key = client.kem_decapsulate(
        account_id=OWNER_A,
        kem_ciphertext=box.kem_ciphertext,
        envelope=envelope,
        sender_key=wrong_sender_key,
    )
    assert res_wrong_key.result is SignerResult.REFUSED
    assert res_wrong_key.code is ReasonCode.EVIDENCE_SIGNATURE_INVALID
    assert res_wrong_key.shared_secret is None


@pytest.mark.slow
def test_policy_update_rotation_restart_and_missing_hook(
    tmp_path: Path,
    isolated_signer: IsolatedSignerHandle,
    cold_device: ColdDeviceHandle,
) -> None:
    """Keys persist across restart; cold-root policy update fences old epochs across restart; missing hook fails closed."""
    orig_del = isolated_signer.client.get_public("delegate", account_id=OWNER_A)
    orig_adj = isolated_signer.client.get_public("adjudicator", account_id=OWNER_A)
    orig_kem = isolated_signer.client.get_public("kem", account_id=OWNER_A)

    # Copy the live signer's keys_dir (preserving 0600 modes) to verify key reload
    # on startup #1, apply policy update + rotation, and then restart as startup #2.
    # Overlap startup #1 with the missing-hook daemon on the container's second CPU.
    policy_base = tmp_path / "policy_restart"
    copy_keys_dir(isolated_signer.keys_dir, policy_base / "keys")
    missing_base = tmp_path / "missing_hook_signer"

    p_pol, sock_pol, keys_pol, _pub_p, _aud_p, _hk_p, rdy_pol = launch_isolated_signer(
        policy_base,
        cold_root_key_file=cold_device.cold_root_a_file,
        account_id=OWNER_A,
        wait_ready=False,
    )
    p_miss, sock_miss, _keys_m, _pub_m, _aud_m, _hk_m, rdy_miss = launch_isolated_signer(
        missing_base,
        recheck_hook=None,  # default wwaa_core.broker:recheck_stateless (absent)
        account_id=OWNER_A,
        wait_ready=False,
    )
    try:
        wait_for_file(rdy_pol, p_pol)
        wait_for_file(rdy_miss, p_miss)

        # Missing recheck hook fails closed.
        miss_client = IsolatedSignerClient(sock_miss)
        dispatch = example_for("dispatch.envelope")
        disp_digest = digest_text(record_digest("dispatch.envelope", dispatch))
        miss_ctx = make_signed_context(
            account_id=OWNER_A,
            purpose=SignPurpose.DISPATCH,
            payload_digest=disp_digest,
            operation_id="op-missing-hook",
        )
        res_miss = miss_client.sign_dispatch(account_id=OWNER_A, m=miss_ctx, payload=dispatch)
        assert res_miss.result is SignerResult.REFUSED
        assert res_miss.code is ReasonCode.VERIFICATION_UNAVAILABLE
        assert res_miss.signature is None

        # Verify persisted keys loaded identically on policy_base.
        pol_client = IsolatedSignerClient(sock_pol)
        assert pol_client.get_public("delegate", account_id=OWNER_A).key_id == orig_del.key_id
        assert pol_client.get_public("adjudicator", account_id=OWNER_A).key_id == orig_adj.key_id
        assert pol_client.get_public("kem", account_id=OWNER_A).key_id == orig_kem.key_id

        # Prepare rotation stages a new key without replacing the active delegate yet.
        rot_res = pol_client.prepare_rotation(account_id=OWNER_A)
        assert rot_res.ok and rot_res.key_id is not None and rot_res.public_key is not None
        assert rot_res.key_id != orig_del.key_id
        assert pol_client.get_public("delegate", account_id=OWNER_A).key_id == orig_del.key_id
        assert stat.S_IMODE(os.stat(keys_pol / "delegate_pending.key").st_mode) == 0o600

        # Tampered cold-root signature is refused and does not advance the epoch.
        pu = cold_device.policy_update_payload
        pu_digest = digest_text(record_digest("auth.policy_update", pu))
        ack_ctx = make_signed_context(
            account_id=OWNER_A,
            purpose=SignPurpose.POLICY_ACK,
            payload_digest=pu_digest,
            policy_epoch="2",
            operation_id="op-apply-pu-1",
        )
        bad_cold_sig = copy.deepcopy(cold_device.policy_update_sig_block)
        raw_sig = bytearray(bytes.fromhex(bad_cold_sig["sig"]))
        raw_sig[0] ^= 0x01
        bad_cold_sig["sig"] = bytes(raw_sig).hex()
        res_bad_pu = pol_client.apply_policy_update(
            account_id=OWNER_A,
            m=ack_ctx,
            policy_update=pu,
            cold_root_signature=bad_cold_sig,
            activate_pending_key=True,
        )
        assert res_bad_pu.result is SignerResult.REFUSED
        assert res_bad_pu.code is ReasonCode.POLICY_UPDATE_NOT_COLD_ROOT
        assert res_bad_pu.signature is None

        # Valid cold-root policy update advances epoch 1 -> 2 and promotes rotated delegate key.
        res_apply = pol_client.apply_policy_update(
            account_id=OWNER_A,
            m=ack_ctx,
            policy_update=pu,
            cold_root_signature=cold_device.policy_update_sig_block,
            activate_pending_key=True,
        )
        assert res_apply.ok and res_apply.signature is not None
        assert res_apply.key_id == rot_res.key_id
        assert pq_verify(SUITE_SLH_DSA_128F, rot_res.public_key, dumps(ack_ctx), res_apply.signature)
        assert pol_client.get_public("delegate", account_id=OWNER_A).key_id == rot_res.key_id

        # Signing under old epoch 1 is immediately refused.
        old_epoch_ctx = make_signed_context(
            account_id=OWNER_A,
            purpose=SignPurpose.DISPATCH,
            payload_digest=disp_digest,
            policy_epoch="1",
            operation_id="op-old-epoch-1",
        )
        res_old = pol_client.sign_dispatch(account_id=OWNER_A, m=old_epoch_ctx, payload=dispatch)
        assert res_old.result is SignerResult.REFUSED
        assert res_old.code is ReasonCode.POLICY_EPOCH_SUPERSEDED
        assert res_old.signature is None
    finally:
        stop_process(p_pol)
        stop_process(p_miss)

    # Restart policy_base daemon AND overlap with peer-uid refusal daemon on CPU 2.
    unlisted_uid = 99999 if os.geteuid() != 99999 else 99998
    p_pol2, sock_pol2, keys_pol2, _pub_p2, aud_pol2, _hk_p2, rdy_pol2 = launch_isolated_signer(
        policy_base,
        cold_root_key_file=cold_device.cold_root_a_file,
        account_id=OWNER_A,
        wait_ready=False,
    )
    p_uid, sock_uid, _keys_u, _pub_u, aud_uid, _hk_u, rdy_uid = launch_isolated_signer(
        tmp_path / "peer_uid_signer",
        allowed_uids=[unlisted_uid],
        account_id=OWNER_A,
        wait_ready=False,
    )
    try:
        wait_for_file(rdy_pol2, p_pol2)
        wait_for_file(rdy_uid, p_uid)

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

        # After restart: rotated delegate key + adjudicator + KEM keys + epoch 2 fence persist.
        pol_client2 = IsolatedSignerClient(sock_pol2)
        assert pol_client2.get_public("delegate", account_id=OWNER_A).key_id == rot_res.key_id
        assert pol_client2.get_public("adjudicator", account_id=OWNER_A).key_id == orig_adj.key_id
        assert pol_client2.get_public("kem", account_id=OWNER_A).key_id == orig_kem.key_id
        for key_file in keys_pol2.glob("*.key"):
            assert stat.S_IMODE(os.stat(key_file).st_mode) == 0o600

        dispatch = example_for("dispatch.envelope")
        disp_digest = digest_text(record_digest("dispatch.envelope", dispatch))
        old_ctx_after = make_signed_context(
            account_id=OWNER_A,
            purpose=SignPurpose.DISPATCH,
            payload_digest=disp_digest,
            policy_epoch="1",
            operation_id="op-old-epoch-after-restart",
        )
        res_old_after = pol_client2.sign_dispatch(account_id=OWNER_A, m=old_ctx_after, payload=dispatch)
        assert res_old_after.result is SignerResult.REFUSED
        assert res_old_after.code is ReasonCode.POLICY_EPOCH_SUPERSEDED

        new_ctx_after = make_signed_context(
            account_id=OWNER_A,
            purpose=SignPurpose.DISPATCH,
            payload_digest=disp_digest,
            policy_epoch="2",
            operation_id="op-new-epoch-after-restart",
        )
        res_new_after = pol_client2.sign_dispatch(account_id=OWNER_A, m=new_ctx_after, payload=dispatch)
        assert res_new_after.ok and res_new_after.signature is not None
        assert res_new_after.key_id == rot_res.key_id
        assert rot_res.public_key is not None
        assert pq_verify(SUITE_SLH_DSA_128F, rot_res.public_key, dumps(new_ctx_after), res_new_after.signature)

        stats_res = pol_client2.get_stats("delegate", account_id=OWNER_A)
        assert stats_res.ok and stats_res.stats is not None
        assert stats_res.stats["policy_epoch"] == "2"
        entries = verify_audit_log(aud_pol2)
        assert len(entries) == stats_res.stats["audit_lines"] == stats_res.stats["accepted_connections"]
    finally:
        stop_process(p_pol2)
        stop_process(p_uid)


def test_selftest_failure_exits_nonzero_before_listening(tmp_path: Path) -> None:
    """A failing PQ self-test exits non-zero before creating any socket or key."""
    base_dir = tmp_path / "selftest_fail"
    proc, socket_dir, keys_dir, _pub_dir, _audit, _hook, _ready = launch_isolated_signer(
        base_dir,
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
    interest = example_for("route.interest")
    ctx = make_signed_context(
        account_id=OWNER_A,
        purpose=SignPurpose.WWAP_ENVELOPE,
        payload_digest=digest_text(record_digest("route.interest", interest)),
        operation_id="op-leak-check",
    )
    responses.append(
        client.sign_wwap_envelope(
            account_id=OWNER_A,
            m=ctx,
            payload_type="route.interest",
            payload=interest,
        )
    )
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


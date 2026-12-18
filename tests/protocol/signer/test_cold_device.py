"""Tests for the simulated cold-device daemon and client over real Unix sockets."""

from __future__ import annotations

import copy
import json
import os
import stat
from pathlib import Path

import pytest
from wwaa_core.canonical import dumps, encode_frame
from wwaa_core.crypto_pq import SIG_SUITES, SUITE_SLH_DSA_128F, SUITE_SLH_DSA_128S
from wwaa_core.crypto_pq.public import verify as pq_verify
from wwaa_core.dst import digest_text
from wwaa_core.errors import ReasonCode
from wwaa_core.types import example_for, record_digest
from wwaa_core.types.signing import (
    PURPOSE_ALLOWLIST,
    SIGNING_PURPOSE,
    KeyRole,
    SignerOp,
    SignerResult,
    SignPurpose,
)
from wwaa_services.cold_device.client import ColdDeviceClient, build_approval_binding
from wwaa_services.isolated_signer.daemon.audit import verify_audit_log
from wwaa_services.isolated_signer.daemon.keystore import compute_key_id

from .conftest import (
    OWNER_A,
    OWNER_B,
    ColdDeviceHandle,
    assert_no_secret_leak,
    collect_secret_material,
    copy_keys_dir,
    launch_cold_device,
    make_signed_context,
    stop_process,
    wait_for_file,
)

pytestmark = pytest.mark.crypto


def _raw_frame(body: bytes) -> bytes:
    return len(body).to_bytes(4, "big") + body


def test_cold_file_modes_and_multi_owner_public_keys(cold_device: ColdDeviceHandle) -> None:
    """cold.sock is 0660, owner 128s key files are 0600, and owners hold distinct keys."""
    assert stat.S_IMODE(os.stat(cold_device.socket_path).st_mode) == 0o660
    for filename in (f"cold_{OWNER_A}.key", f"cold_{OWNER_B}.key", "cold_state.json"):
        path = cold_device.keys_dir / filename
        assert path.exists()
        assert stat.S_IMODE(os.stat(path).st_mode) == 0o600

    pub_a = cold_device.client.get_public(account_id=OWNER_A)
    pub_b = cold_device.client.get_public(account_id=OWNER_B)
    assert pub_a.ok and pub_a.public_key is not None
    assert pub_b.ok and pub_b.public_key is not None
    assert len(pub_a.public_key) == SIG_SUITES[SUITE_SLH_DSA_128S].public_key_len
    assert len(pub_b.public_key) == SIG_SUITES[SUITE_SLH_DSA_128S].public_key_len
    assert pub_a.key_id == compute_key_id(SUITE_SLH_DSA_128S, pub_a.public_key)
    assert pub_b.key_id == compute_key_id(SUITE_SLH_DSA_128S, pub_b.public_key)
    assert pub_a.key_id != pub_b.key_id


def test_cold_128s_signatures_verify_with_crypto_pq_public(
    cold_device: ColdDeviceHandle,
) -> None:
    """SIGN_ROOT_MANDATE, SIGN_POLICY_UPDATE, and SIGN_APPROVAL verify with crypto_pq.public."""
    pk_a = bytes.fromhex(cold_device.cold_root_a_record["public_key"])
    pk_b = bytes.fromhex(cold_device.cold_root_b_record["public_key"])
    expected_len = SIG_SUITES[SUITE_SLH_DSA_128S].signature_len

    for res, ctx, good_pk, wrong_pk, expected_kid in (
        (
            cold_device.policy_update_res,
            cold_device.policy_update_ctx,
            pk_a,
            pk_b,
            cold_device.cold_root_a_key_id,
        ),
        (
            cold_device.approval_res,
            cold_device.approval_ctx,
            pk_a,
            pk_b,
            cold_device.cold_root_a_key_id,
        ),
        (
            cold_device.owner_b_mandate_res,
            cold_device.owner_b_mandate_ctx,
            pk_b,
            pk_a,
            cold_device.cold_root_b_key_id,
        ),
    ):
        assert res.ok and res.signature is not None
        assert len(res.signature) == expected_len
        assert res.key_id == expected_kid
        assert pq_verify(SUITE_SLH_DSA_128S, good_pk, dumps(ctx), res.signature)
        assert not pq_verify(SUITE_SLH_DSA_128S, wrong_pk, dumps(ctx), res.signature)
        tampered = bytearray(res.signature)
        tampered[-1] ^= 0x01
        assert not pq_verify(SUITE_SLH_DSA_128S, good_pk, dumps(ctx), bytes(tampered))


def test_cold_refuses_bad_approval_code_purpose_digest_and_noncanonical(
    cold_device: ColdDeviceHandle,
) -> None:
    """Missing/replayed approval code, wrong purpose, wrong suite, digest mismatch, and non-canonical bytes fail."""
    client = cold_device.client
    mandate = example_for("auth.mandate")
    mandate["principal_id"] = OWNER_A
    mandate_digest = digest_text(record_digest("auth.mandate", mandate))
    ctx = make_signed_context(
        account_id=OWNER_A,
        purpose=SignPurpose.ROOT_MANDATE,
        payload_digest=mandate_digest,
        suite_id=SUITE_SLH_DSA_128S,
    )

    missing_code_req = {
        "schema": "wwaa-poc/signer.request/1",
        "v": 1,
        "req_id": "req-no-code",
        "type": SignerOp.SIGN_ROOT_MANDATE.value,
        "account_id": OWNER_A,
        "m": ctx,
        "kem_ciphertext": None,
        "evidence": {"mandate_chain": [], "approval_digest": None, "policy_head_digest": None},
        "approval_code": None,
        "payload_type": "auth.mandate",
        "payload": mandate,
    }
    res_missing = client.call_raw_frame(encode_frame(missing_code_req))
    assert res_missing.result is SignerResult.REFUSED
    assert res_missing.code is ReasonCode.APPROVAL_REQUIRED
    assert res_missing.signature is None

    # Replayed per-approval code -> APPROVAL_REQUIRED
    res_replay = client.sign_root_mandate(
        account_id=OWNER_A,
        m=ctx,
        payload=mandate,
        approval_code="CODE-POLICY-0001",
        approval_binding=build_approval_binding(
            approval_code="CODE-POLICY-0001",
            account_id=OWNER_A,
            node_id="node-alpha",
            kind="MANDATE_ISSUE",
            payload_digest=mandate_digest,
        ),
    )
    assert res_replay.result is SignerResult.REFUSED
    assert res_replay.code is ReasonCode.APPROVAL_REQUIRED
    assert res_replay.signature is None

    # Wrong purpose (DISPATCH on SIGN_ROOT_MANDATE) -> GRANT_RESTRICTED
    wrong_purpose_ctx = copy.deepcopy(ctx)
    wrong_purpose_ctx["purpose"] = SignPurpose.DISPATCH.value
    wrong_purpose_req = dict(
        missing_code_req,
        req_id="req-bad-purp",
        m=wrong_purpose_ctx,
        approval_code="CODE-NEW-0001",
    )
    res_purp = client.call_raw_frame(encode_frame(wrong_purpose_req))
    assert res_purp.result is SignerResult.REFUSED
    assert res_purp.code is ReasonCode.GRANT_RESTRICTED
    assert res_purp.signature is None

    # Wrong suite (128f requested on 128s cold root) -> GRANT_RESTRICTED
    wrong_suite_ctx = copy.deepcopy(ctx)
    wrong_suite_ctx["suite_id"] = SUITE_SLH_DSA_128F
    res_suite = client.sign_root_mandate(
        account_id=OWNER_A,
        m=wrong_suite_ctx,
        payload=mandate,
        approval_code="CODE-NEW-0002",
        approval_binding=build_approval_binding(
            approval_code="CODE-NEW-0002",
            account_id=OWNER_A,
            node_id="node-alpha",
            kind="MANDATE_ISSUE",
            payload_digest=mandate_digest,
        ),
    )
    assert res_suite.result is SignerResult.REFUSED
    assert res_suite.code is ReasonCode.GRANT_RESTRICTED
    assert res_suite.signature is None

    # Payload digest mismatch -> UNTYPED_PROPOSAL
    altered = copy.deepcopy(mandate)
    altered["expires_at"] = "999999"
    res_mismatch = client.sign_root_mandate(
        account_id=OWNER_A,
        m=ctx,
        payload=altered,
        approval_code="CODE-NEW-0003",
        approval_binding=build_approval_binding(
            approval_code="CODE-NEW-0003",
            account_id=OWNER_A,
            node_id="node-alpha",
            kind="MANDATE_ISSUE",
            payload_digest=mandate_digest,
        ),
    )
    assert res_mismatch.result is SignerResult.REFUSED
    assert res_mismatch.code is ReasonCode.UNTYPED_PROPOSAL
    assert res_mismatch.signature is None

    # Unknown owner -> KEY_NOT_IN_KEYSET
    res_unknown = client.get_public(account_id="acct-unknown")
    assert res_unknown.result is SignerResult.REFUSED
    assert res_unknown.code is ReasonCode.KEY_NOT_IN_KEYSET

    # Non-canonical JSON -> UNTYPED_PROPOSAL
    noncanon = json.dumps({"type": "GET_PUBLIC", "account_id": OWNER_A}, indent=2).encode("utf-8")
    res_nc = client.call_raw_frame(_raw_frame(noncanon))
    assert res_nc.result is SignerResult.REFUSED
    assert res_nc.code is ReasonCode.UNTYPED_PROPOSAL


def test_cold_per_owner_counters_audit_and_no_secret_leak(
    cold_device: ColdDeviceHandle,
) -> None:
    """Cold device counts signatures per owner, keeps hash-chained audit, and never leaks secrets or codes."""
    stats_res = cold_device.client.get_stats(account_id=OWNER_A)
    assert stats_res.ok and stats_res.stats is not None
    assert stats_res.stats["signatures_by_owner"][OWNER_A] == 3
    assert stats_res.stats["signatures_by_owner"][OWNER_B] == 1
    assert stats_res.stats["signed_count"] == 4

    entries = verify_audit_log(cold_device.audit_log)
    assert len(entries) == stats_res.stats["audit_lines"] == stats_res.stats["accepted_connections"]

    audit_bytes = cold_device.audit_log.read_bytes()
    assert b"CODE-POLICY-0001" not in audit_bytes
    assert b"CODE-APPROVAL-0001" not in audit_bytes
    assert b"CODE-MANDATE-B001" not in audit_bytes
    assert b"CODE-MANDATE-A001" not in audit_bytes

    secrets_list = collect_secret_material(cold_device.keys_dir)
    assert_no_secret_leak(audit_bytes, secrets_list)
    assert_no_secret_leak((cold_device.pub_dir / "cold_public_keys.json").read_bytes(), secrets_list)
    for res in (
        stats_res,
        cold_device.client.get_public(account_id=OWNER_A),
        cold_device.policy_update_res,
        cold_device.approval_res,
        cold_device.owner_b_mandate_res,
        cold_device.owner_a_root_mandate_res,
    ):
        assert_no_secret_leak(dumps(res.raw), secrets_list)


@pytest.mark.slow
def test_cold_restart_persistence_peer_uid_and_selftest_failure(
    tmp_path: Path,
    cold_device: ColdDeviceHandle,
) -> None:
    """Cold device persists keys/counts/codes across restart, enforces SO_PEERCRED, and fails closed on bad selftest."""
    restart_base = tmp_path / "cold_restart"
    copy_keys_dir(cold_device.keys_dir, restart_base / "keys")

    uid_base = tmp_path / "cold_uid_deny"
    copy_keys_dir(cold_device.keys_dir, uid_base / "keys")
    unlisted_uid = 99999 if os.geteuid() != 99999 else 99998

    # Overlap both subprocess startups on the container's 2 CPUs (zero extra 128s keygens).
    p_rst, sock_rst, _k_r, _p_r, aud_rst, rdy_rst = launch_cold_device(
        restart_base,
        owners=(OWNER_A, OWNER_B),
        wait_ready=False,
    )
    p_uid, sock_uid, _k_u, _p_u, aud_uid, rdy_uid = launch_cold_device(
        uid_base,
        allowed_uids=[unlisted_uid],
        owners=(OWNER_A, OWNER_B),
        wait_ready=False,
    )
    try:
        wait_for_file(rdy_rst, p_rst)
        wait_for_file(rdy_uid, p_uid)

        # Restarted cold device preserves keys, per-owner counts, and used approval codes.
        rst_client = ColdDeviceClient(sock_rst)
        pub_a = rst_client.get_public(account_id=OWNER_A)
        pub_b = rst_client.get_public(account_id=OWNER_B)
        assert pub_a.ok and pub_a.key_id == cold_device.cold_root_a_key_id
        assert pub_b.ok and pub_b.key_id == cold_device.cold_root_b_key_id

        stats = rst_client.get_stats(account_id=OWNER_A)
        assert stats.ok and stats.stats is not None
        assert stats.stats["signatures_by_owner"][OWNER_A] == 3
        assert stats.stats["signatures_by_owner"][OWNER_B] == 1

        # Replaying pre-restart approval code is still refused.
        approval_digest = digest_text(
            record_digest("spine.owner_approval", cold_device.approval_payload)
        )
        replay = rst_client.sign_approval(
            account_id=OWNER_A,
            m=cold_device.approval_ctx,
            payload=cold_device.approval_payload,
            approval_code="CODE-APPROVAL-0001",
            approval_binding=build_approval_binding(
                approval_code="CODE-APPROVAL-0001",
                account_id=OWNER_A,
                node_id=cold_device.approval_payload["node_id"],
                kind=cold_device.approval_payload["kind"],
                payload_digest=approval_digest,
            ),
        )
        assert replay.result is SignerResult.REFUSED
        assert replay.code is ReasonCode.APPROVAL_REQUIRED
        assert verify_audit_log(aud_rst)

        # Peer-uid check refuses unlisted uid.
        uid_client = ColdDeviceClient(sock_uid)
        res_uid = uid_client.get_public(account_id=OWNER_A)
        assert res_uid.result is SignerResult.REFUSED
        assert res_uid.code is ReasonCode.GRANT_RESTRICTED
        uid_entries = verify_audit_log(aud_uid)
        assert uid_entries[-1]["op"] == "PEER_UID_REJECTED"
        assert uid_entries[-1]["peer_uid"] == os.geteuid()
    finally:
        stop_process(p_rst)
        stop_process(p_uid)

    # Selftest failure exits non-zero before binding cold.sock.
    p_fail, sock_fail, keys_fail, _pub_f, _aud_f, _rdy_f = launch_cold_device(
        tmp_path / "cold_selftest_fail",
        owners=(OWNER_A,),
        extra_env={"LIBOQS_VERSION": "0.0.0-invalid"},
        wait_ready=False,
    )
    _stdout, stderr = p_fail.communicate(timeout=15)
    assert proc_fail_rc(p_fail, stderr, sock_fail, keys_fail)


def proc_fail_rc(
    proc: object,
    stderr: bytes,
    sock_fail: Path,
    keys_fail: Path,
) -> bool:
    assert getattr(proc, "returncode", 0) != 0
    assert b"PQ SELF-TEST FAILED" in stderr
    assert not sock_fail.exists()
    assert not (keys_fail / f"cold_{OWNER_A}.key").exists()
    return True


def test_cold_device_signs_only_allowlisted_cold_purposes(
    cold_device: ColdDeviceHandle,
) -> None:
    """Confirm cold device refuses every SignPurpose not in PURPOSE_ALLOWLIST[COLD_ROOT]."""
    client = cold_device.client
    allowed_purposes = PURPOSE_ALLOWLIST[KeyRole.COLD_ROOT]
    assert allowed_purposes == frozenset(
        {SignPurpose.ROOT_MANDATE, SignPurpose.POLICY_UPDATE, SignPurpose.APPROVAL}
    )

    stats_before = client.get_stats(account_id=OWNER_A)
    assert stats_before.ok and stats_before.stats is not None
    signed_before = stats_before.stats["signed_count"]
    owner_a_before = stats_before.stats["signatures_by_owner"][OWNER_A]

    mandate = example_for("auth.mandate")
    mandate["principal_id"] = OWNER_A
    mandate_digest = digest_text(record_digest("auth.mandate", mandate))
    op_by_purpose = {purpose: op for op, purpose in SIGNING_PURPOSE.items()}

    disallowed = [p for p in SignPurpose if p not in allowed_purposes]
    assert disallowed, "expected non-cold purposes to test"
    for idx, bad_purpose in enumerate(disallowed):
        ctx = make_signed_context(
            account_id=OWNER_A,
            purpose=bad_purpose,
            payload_digest=mandate_digest,
            suite_id=SUITE_SLH_DSA_128S,
            operation_id=f"op-cold-bad-purpose-{idx}",
        )
        # Attempt 1: disallowed purpose smuggled under SIGN_ROOT_MANDATE
        req_smuggled = {
            "schema": "wwaa-poc/signer.request/1",
            "v": 1,
            "req_id": f"req-cold-smuggle-{idx}",
            "type": SignerOp.SIGN_ROOT_MANDATE.value,
            "account_id": OWNER_A,
            "m": ctx,
            "kem_ciphertext": None,
            "evidence": {"mandate_chain": [], "approval_digest": None, "policy_head_digest": None},
            "approval_code": f"CODE-BAD-SMUG-{idx:02d}",
            "payload_type": "auth.mandate",
            "payload": mandate,
        }
        res_smuggled = client.call_raw_frame(encode_frame(req_smuggled))
        assert res_smuggled.result is SignerResult.REFUSED
        assert res_smuggled.code is ReasonCode.GRANT_RESTRICTED
        assert res_smuggled.signature is None

        # Attempt 2: non-cold SignerOp directly on cold.sock (when one exists for this purpose)
        non_cold_op = op_by_purpose.get(bad_purpose)
        if non_cold_op is not None:
            req_op = dict(req_smuggled, req_id=f"req-cold-op-{idx}", type=non_cold_op.value)
            res_op = client.call_raw_frame(encode_frame(req_op))
            assert res_op.result is SignerResult.REFUSED
            assert res_op.code is ReasonCode.GRANT_RESTRICTED
            assert res_op.signature is None

    stats_after = client.get_stats(account_id=OWNER_A)
    assert stats_after.ok and stats_after.stats is not None
    assert stats_after.stats["signed_count"] == signed_before
    assert stats_after.stats["signatures_by_owner"][OWNER_A] == owner_a_before
    assert verify_audit_log(cold_device.audit_log)


"""Round 5 tests: Amendment 6 cleanup, bootstrap Genesis accessors, CR-BOOT-06, Finding 22.

Every cryptographic operation uses real SLH-DSA-SHAKE-128s / 128f keys and real
Unix-socket daemon subprocesses (no mocked cryptography, no wall-clock checks).
"""

from __future__ import annotations

import copy
import inspect
import json
import os
import stat
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
from wwaa_core.canonical import dumps, encode_frame
from wwaa_core.crypto_pq import SUITE_SLH_DSA_128F, SUITE_SLH_DSA_128S
from wwaa_core.crypto_pq.public import verify as pq_verify
from wwaa_core.crypto_pq.secret import generate_sig_keypair
from wwaa_core.dst import FIXTURE_ASSET_ID, digest_text
from wwaa_core.errors import ReasonCode
from wwaa_core.mandates import make_key_record
from wwaa_core.types import example_for, record_digest
from wwaa_core.types.signing import SignerOp, SignerResult, SignPurpose
from wwaa_ledger.quorum import SigningProfile
from wwaa_services.bootstrap import (
    COLD_ACCEPTANCES_FILENAME,
    read_cold_acceptances_record,
    read_cold_device_public_record,
    write_validator_public_record,
)
from wwaa_services.bootstrap import load as load_genesis
from wwaa_services.cold_device.client import ColdDeviceClient
from wwaa_services.isolated_signer.daemon import _pending_contract as signer_pending
from wwaa_services.isolated_signer.daemon import recheck as signer_recheck
from wwaa_services.isolated_signer.daemon.audit import verify_audit_log
from wwaa_services.owner_console.security import SessionSecurityStore

from .conftest import (
    LEDGER_ISSUER,
    NODE_A,
    OWNER_A,
    OWNER_B,
    ColdDeviceHandle,
    IsolatedSignerHandle,
    assert_no_secret_leak,
    collect_secret_material,
    copy_keys_dir,
    launch_cold_device,
    make_signed_context,
    stop_process,
    wait_for_file,
)

pytestmark = pytest.mark.crypto


@pytest.mark.xfail(
    strict=True,
    reason="Round 5 item 1: Amendment 6 shims (delegate_key_id, owner_approval) not yet deleted",
)
def test_item1_amendment6_pending_shim_cleaned_and_direct_recheck() -> None:
    """Amendment 6 shims are removed; only recheck_context on SIGN_WWAP_ENVELOPE remains pending."""
    from wwaa_services.cold_device.daemon import _pending_contract as cold_pending

    # Isolated signer _pending_contract no longer carries delegate_key_id or owner_approval shims.
    assert not hasattr(signer_pending, "mandate_has_frozen_delegate_key_id")
    assert not hasattr(signer_pending, "validate_mandate_body_compat")
    assert not hasattr(signer_pending, "mandate_digest_compat")
    assert not hasattr(signer_pending, "_strip_pending_mandate_delegate_key_ids")

    # Cold device _pending_contract no longer carries delegate_key_id compat shim.
    assert not hasattr(cold_pending, "cold_payload_digest")

    # SIGN_SPINE_DECISION passes owner_approval straight through to frozen validation (not stripped).
    approval = example_for("spine.owner_approval")
    promo = example_for("spine.promotion_decision")
    promo["owner_approval_digest"] = digest_text(record_digest("spine.owner_approval", approval))
    promo_digest = digest_text(record_digest("spine.promotion_decision", promo))
    ctx = make_signed_context(
        account_id=OWNER_A,
        purpose=SignPurpose.SPINE_DECISION,
        payload_digest=promo_digest,
        suite_id=SUITE_SLH_DSA_128F,
    )
    spine_req = {
        "schema": "wwaa-poc/signer.request/1",
        "v": 1,
        "req_id": "req-a6-spine",
        "type": SignerOp.SIGN_SPINE_DECISION.value,
        "account_id": OWNER_A,
        "m": ctx,
        "kem_ciphertext": None,
        "evidence": {
            "mandate_chain": [],
            "approval_digest": promo["owner_approval_digest"],
            "policy_head_digest": None,
        },
        "payload_type": "spine.promotion_decision",
        "payload": promo,
        "owner_approval": approval,
        "owner_approval_signature": None,
    }
    frozen_req, pending = signer_pending.split_pending_request(spine_req)
    assert "owner_approval" in frozen_req
    assert "owner_approval" not in pending

    # Only recheck_context on SIGN_WWAP_ENVELOPE remains in pending shim.
    env_req = {
        "schema": "wwaa-poc/signer.request/1",
        "v": 1,
        "req_id": "req-a6-env",
        "type": SignerOp.SIGN_WWAP_ENVELOPE.value,
        "account_id": OWNER_A,
        "m": ctx,
        "kem_ciphertext": None,
        "evidence": {"mandate_chain": [], "approval_digest": None, "policy_head_digest": None},
        "recheck_context": {"mandate_chain": [], "public_keys": {}},
    }
    frozen_env, pending_env = signer_pending.split_pending_request(env_req)
    assert "recheck_context" not in frozen_env
    assert "recheck_context" in pending_env

    # recheck.py has removed its pending delegate_key_id fallback mirror and always calls recheck_gated_send.
    assert not hasattr(signer_recheck, "_recheck_gated_send_pending_delegate_key_id")
    assert not hasattr(signer_recheck, "_chain_uses_pending_delegate_key_id")
    assert not hasattr(signer_recheck, "_mandate_binds_key_compat")


@pytest.mark.xfail(
    strict=True,
    reason="Round 5 item 2: isolated_signer still reads raw genesis fields instead of bootstrap accessors",
)
def test_item2_isolated_signer_uses_bootstrap_genesis_accessors(
    isolated_signer: IsolatedSignerHandle,
) -> None:
    """isolated_signer reads genesis exclusively through bootstrap's typed accessors."""
    from wwaa_services.isolated_signer.daemon import server as signer_server

    src = inspect.getsource(signer_server)
    for accessor in (
        "delegate_keys_by_label",
        "delegate_key_id",
        "cold_roots_for_account",
        "is_runtime_delegate_key",
        "is_standby",
        "ledger_issuer",
    ):
        assert accessor in src, f"expected bootstrap accessor {accessor!r} in server.py"

    assert "genesis.ledger.issuer" not in src
    assert ".cold_root_key" not in src
    assert "rt.owner_account_id is None" not in src

    # Smoke-check live genesis accessors against the session genesis.
    genesis = isolated_signer.genesis
    assert genesis.ledger_issuer() == LEDGER_ISSUER
    assert genesis.cold_roots_for_account(OWNER_A)
    assert genesis.delegate_keys_by_label(OWNER_A)


@pytest.mark.slow
@pytest.mark.xfail(
    strict=True,
    reason="Round 5 item 3 / CR-BOOT-06: cold_device does not yet accept --seed / WWAA_SEED_FILE or sign cold_acceptances.json",
)
def test_item3_cold_device_signs_genesis_acceptances_and_bootstrap_verifies_e2e(
    tmp_path: Path,
    isolated_signer: IsolatedSignerHandle,
) -> None:
    """Real cold_device signs seed acceptances idempotently and real bootstrap verifies with no --allow-unsigned-acceptances."""
    payee_1 = "acct-payee-1"
    payee_2 = "acct-payee-2"
    owners = (OWNER_A, payee_1, payee_2)

    seed_doc: dict[str, Any] = {
        "schema": "wwaa-poc/seed/1",
        "version": 1,
        "protocol_id": "wwaa-poc",
        "demo_only": True,
        "ledger": {
            "asset_id": FIXTURE_ASSET_ID,
            "exponent": 6,
            "log_namespace": "ledger",
            "branch_id": "main",
            "issuer": LEDGER_ISSUER,
            "initial_epoch": "0",
            "initial_policy_epoch": "1",
        },
        "validators": {
            "threshold": 2,
            "ids": ["validator-1", "validator-2", "validator-3"],
        },
        "runtimes": [
            {
                "runtime_id": "alpha",
                "node_id": NODE_A,
                "signer_id": "alpha-signer",
                "label": "Alpha Runtime",
            }
        ],
        "accounts": [
            {
                "account_id": OWNER_A,
                "label": "Owner Alpha",
                "role": "owner",
                "runtime_id": "alpha",
                "opening_balance": "1000000000",
            },
            {
                "account_id": payee_1,
                "label": "Payee Lab One",
                "role": "payee",
                "runtime_id": None,
                "opening_balance": "0",
            },
            {
                "account_id": payee_2,
                "label": "Payee Lab Two",
                "role": "payee",
                "runtime_id": None,
                "opening_balance": "0",
            },
            {
                "account_id": "issuer",
                "label": "Fixture Issuer",
                "role": "system",
                "runtime_id": None,
                "opening_balance": "0",
            },
            {
                "account_id": "commons:collector",
                "label": "Commons Collector",
                "role": "system",
                "runtime_id": None,
                "opening_balance": "0",
            },
            {
                "account_id": "commons:reserve",
                "label": "Commons Reserve",
                "role": "system",
                "runtime_id": None,
                "opening_balance": "0",
            },
            {
                "account_id": "suspense",
                "label": "Suspense",
                "role": "system",
                "runtime_id": None,
                "opening_balance": "0",
            },
        ],
        "bonds": [],
        "royalty_acceptances": [
            {
                "acceptance_id": "acc-r5-1",
                "policy_id": "pol-r5-1",
                "publisher_account_id": OWNER_A,
                "fee_amount": "1000000",
                "granted_actions": ["DISCOVER", "OBSERVE"],
                "denied_rights": ["REDISTRIBUTE"],
                "fee_split": [
                    {"payee_account_id": OWNER_A, "basis_points": 5000},
                    {"payee_account_id": payee_1, "basis_points": 3000},
                    {"payee_account_id": payee_2, "basis_points": 2000},
                ],
                "pool_account_id": "commons:collector",
                "pool_split": [
                    {"payee_account_id": payee_1, "basis_points": 6000},
                    {"payee_account_id": payee_2, "basis_points": 4000},
                ],
                "cascade": True,
                "accepting_accounts": [payee_1, payee_2],
            }
        ],
        "extra_delegates": [],
    }
    seed_path = tmp_path / "seed.v1.json"
    seed_path.write_bytes(dumps(seed_doc))

    peers_doc = {
        "schema": "wwaa-poc/peers/1",
        "nodes": {NODE_A: {"address": "127.0.0.1", "port": 7000}},
        "sequencer": {"node_id": LEDGER_ISSUER, "address": "127.0.0.1", "port": 7200},
        "validators": {
            "validator-1": {"address": "127.0.0.1", "port": 7301},
            "validator-2": {"address": "127.0.0.1", "port": 7302},
            "validator-3": {"address": "127.0.0.1", "port": 7303},
        },
    }
    peers_path = tmp_path / "peers.v1.json"
    peers_path.write_bytes(dumps(peers_doc))

    # Start real cold_device with --seed (first start generates 128s keys and signs acceptances).
    cold_base = tmp_path / "cold_e2e"
    socket_path = cold_base / "sock" / "cold.sock"
    keys_dir = cold_base / "keys"
    pub_dir = cold_base / "pub" / "cold-device"
    audit_log = keys_dir / "cold_audit.jsonl"
    ready_file = cold_base / "ready"

    cmd = [
        sys.executable,
        "-m",
        "wwaa_services.cold_device",
        "--socket-path",
        str(socket_path),
        "--keys-dir",
        str(keys_dir),
        "--pub-dir",
        str(pub_dir),
        "--audit-log",
        str(audit_log),
        "--allowed-uids",
        str(os.geteuid()),
        "--owners",
        ",".join(owners),
        "--seed",
        str(seed_path),
        "--ready-file",
        str(ready_file),
    ]
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        wait_for_file(ready_file, proc)

        acc_file = pub_dir / COLD_ACCEPTANCES_FILENAME
        assert acc_file.is_file(), "cold_acceptances.json must be written beside cold_public_keys.json"
        assert stat.S_IMODE(os.stat(acc_file).st_mode) == 0o644

        first_bytes = acc_file.read_bytes()
        secrets_list = collect_secret_material(keys_dir)
        assert_no_secret_leak(first_bytes, secrets_list)

        cold_pub_rec = read_cold_device_public_record(pub_dir, holder_id="cold-device")
        parsed_acc = read_cold_acceptances_record(acc_file, known_owners=cold_pub_rec.owners)
        assert set(parsed_acc.keys()) == {f"acc-r5-1:{payee_1}", f"acc-r5-1:{payee_2}"}

        client = ColdDeviceClient(socket_path)
        stats1 = client.get_stats(account_id=OWNER_A)
        assert stats1.ok and stats1.stats is not None
        assert stats1.stats["signatures_by_owner"][payee_1] == 1
        assert stats1.stats["signatures_by_owner"][payee_2] == 1
        assert stats1.stats["signatures_by_owner"][OWNER_A] == 0
    finally:
        stop_process(proc)

    # Restart with WWAA_SEED_FILE env var: must be idempotent (skip re-signing, identical bytes, unchanged counts).
    ready_file.unlink()
    env_restart = dict(os.environ)
    env_restart["WWAA_SEED_FILE"] = str(seed_path)
    cmd_restart = [
        sys.executable,
        "-m",
        "wwaa_services.cold_device",
        "--socket-path",
        str(socket_path),
        "--keys-dir",
        str(keys_dir),
        "--pub-dir",
        str(pub_dir),
        "--audit-log",
        str(audit_log),
        "--allowed-uids",
        str(os.geteuid()),
        "--owners",
        ",".join(owners),
        "--ready-file",
        str(ready_file),
    ]
    proc2 = subprocess.Popen(cmd_restart, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env_restart)
    try:
        wait_for_file(ready_file, proc2)
        assert (pub_dir / COLD_ACCEPTANCES_FILENAME).read_bytes() == first_bytes
        client2 = ColdDeviceClient(socket_path)
        stats2 = client2.get_stats(account_id=OWNER_A)
        assert stats2.ok and stats2.stats is not None
        assert stats2.stats["signatures_by_owner"][payee_1] == 1
        assert stats2.stats["signatures_by_owner"][payee_2] == 1
    finally:
        stop_process(proc2)

    # Assemble holder pub dirs and run REAL `python -m wwaa_services.bootstrap` WITHOUT --allow-unsigned-acceptances.
    pub_root = tmp_path / "pub_root"
    alpha_pub = pub_root / "alpha-signer"
    alpha_pub.mkdir(parents=True)
    for item in isolated_signer.pub_dir.iterdir():
        if item.is_file():
            (alpha_pub / item.name).write_bytes(item.read_bytes())

    for vid in ("validator-1", "validator-2", "validator-3"):
        kp = generate_sig_keypair(SUITE_SLH_DSA_128F)
        write_validator_public_record(pub_root / vid, vid, make_key_record(SUITE_SLH_DSA_128F, kp.public_key))

    all_pub_dirs = [
        alpha_pub,
        pub_dir,
        pub_root / "validator-1",
        pub_root / "validator-2",
        pub_root / "validator-3",
    ]
    genesis_out = tmp_path / "genesis" / "genesis.json"
    boot_run = subprocess.run(
        [
            sys.executable,
            "-m",
            "wwaa_services.bootstrap",
            "--pub-dirs",
            ",".join(str(p) for p in all_pub_dirs),
            "--seed",
            str(seed_path),
            "--peers-file",
            str(peers_path),
            "--output",
            str(genesis_out),
            "--signing-profile",
            SigningProfile.TEST_128F.value,
        ],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert boot_run.returncode == 0, f"bootstrap failed: stdout={boot_run.stdout} stderr={boot_run.stderr}"
    boot_log = json.loads(boot_run.stdout.strip().splitlines()[-1])
    assert boot_log["ok"] is True
    assert boot_log["unsigned_acceptances_allowed"] is False

    loaded = load_genesis(genesis_out)
    assert loaded.demo_flags.unsigned_acceptances_allowed is False
    assert len(loaded.initial_acceptances) == 2

    # Negative check: without cold_acceptances.json, bootstrap refuses (no --allow-unsigned-acceptances).
    (pub_dir / COLD_ACCEPTANCES_FILENAME).unlink()
    genesis_fail_out = tmp_path / "genesis_fail" / "genesis.json"
    boot_fail = subprocess.run(
        [
            sys.executable,
            "-m",
            "wwaa_services.bootstrap",
            "--pub-dirs",
            ",".join(str(p) for p in all_pub_dirs),
            "--seed",
            str(seed_path),
            "--peers-file",
            str(peers_path),
            "--output",
            str(genesis_fail_out),
            "--signing-profile",
            SigningProfile.TEST_128F.value,
        ],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert boot_fail.returncode != 0
    assert not genesis_fail_out.exists()


@pytest.mark.slow
@pytest.mark.xfail(
    strict=True,
    reason="Round 5 item 4 / Finding 22: cold_device does not yet enforce approval_binding",
)
def test_item4_finding22_cold_device_approval_code_binding_and_single_use(
    tmp_path: Path,
    cold_device: ColdDeviceHandle,
) -> None:
    """Finding 22: cold_device binds approval code to (account, node, kind, payload_digest) and enforces single-use."""
    from wwaa_services.cold_device.client import build_approval_binding

    # Reuse session cold-device keys (no extra 128s keygen) in an isolated subprocess.
    f22_base = tmp_path / "cold_f22"
    copy_keys_dir(cold_device.keys_dir, f22_base / "keys")
    proc, sock, keys_dir, _pub, audit_log, _rdy = launch_cold_device(
        f22_base,
        owners=(OWNER_A, OWNER_B),
    )
    try:
        client = ColdDeviceClient(sock)
        stats0 = client.get_stats(account_id=OWNER_A)
        assert stats0.ok and stats0.stats is not None
        signed_before = stats0.stats["signed_count"]

        # Two distinct spine.owner_approval payloads p1 and p2 (Finding 22 swap scenario).
        p1 = example_for("spine.owner_approval")
        p1["account_id"] = OWNER_A
        p1["node_id"] = NODE_A
        p1["kind"] = "PROMOTION_APPROVAL"
        p1["subject_digest"] = "s512:" + ("aa" * 64)
        p1_digest = digest_text(record_digest("spine.owner_approval", p1))
        p1_ctx = make_signed_context(
            account_id=OWNER_A,
            purpose=SignPurpose.APPROVAL,
            payload_digest=p1_digest,
            suite_id=SUITE_SLH_DSA_128S,
            authority_id=OWNER_A,
            audience=NODE_A,
            operation_id=f"approval-{p1_digest[5:21]}",
        )

        p2 = copy.deepcopy(p1)
        p2["subject_digest"] = "s512:" + ("bb" * 64)
        p2_digest = digest_text(record_digest("spine.owner_approval", p2))
        p2_ctx = make_signed_context(
            account_id=OWNER_A,
            purpose=SignPurpose.APPROVAL,
            payload_digest=p2_digest,
            suite_id=SUITE_SLH_DSA_128S,
            authority_id=OWNER_A,
            audience=NODE_A,
            operation_id=f"approval-{p2_digest[5:21]}",
        )

        # Simulate owner console SessionSecurityStore issuing & verifying a code for p1.
        sec_store = SessionSecurityStore()
        session_id, _csrf, _is_new = sec_store.get_or_create_session(None)
        req_digest = "s512:" + ("cc" * 64)
        code = sec_store.issue_challenge(
            session_id=session_id,
            approval_request_digest=req_digest,
            account_id=OWNER_A,
            node_id=NODE_A,
            kind="PROMOTION_APPROVAL",
            canonical_payload_digest=p1_digest,
        )
        ok_verify, _detail = sec_store.verify_and_consume_code(
            session_id=session_id,
            approval_request_digest=req_digest,
            account_id=OWNER_A,
            node_id=NODE_A,
            kind="PROMOTION_APPROVAL",
            canonical_payload_digest=p1_digest,
            supplied_code=code,
        )
        assert ok_verify

        binding_p1 = build_approval_binding(
            approval_code=code,
            account_id=OWNER_A,
            node_id=NODE_A,
            kind="PROMOTION_APPROVAL",
            payload_digest=p1_digest,
        )

        # 1. Request missing approval_binding -> REFUSED (APPROVAL_REQUIRED).
        raw_no_binding = {
            "schema": "wwaa-poc/signer.request/1",
            "v": 1,
            "req_id": "req-f22-no-bind",
            "type": SignerOp.SIGN_APPROVAL.value,
            "account_id": OWNER_A,
            "m": p1_ctx,
            "kem_ciphertext": None,
            "evidence": {"mandate_chain": [], "approval_digest": None, "policy_head_digest": None},
            "approval_code": code,
            "payload_type": "spine.owner_approval",
            "payload": p1,
        }
        res_no_bind = client.call_raw_frame(encode_frame(raw_no_binding))
        assert res_no_bind.result is SignerResult.REFUSED
        assert res_no_bind.code is ReasonCode.APPROVAL_REQUIRED
        assert res_no_bind.signature is None

        # 2. Finding 22 swap: code+binding verified for p1, sent with payload p2 -> REFUSED (APPROVAL_REQUIRED).
        res_swap = client.sign_approval(
            account_id=OWNER_A,
            m=p2_ctx,
            payload=p2,
            approval_code=code,
            approval_binding=binding_p1,
        )
        assert res_swap.result is SignerResult.REFUSED
        assert res_swap.code is ReasonCode.APPROVAL_REQUIRED
        assert res_swap.signature is None

        # 3. Wrong account_id in binding -> REFUSED (APPROVAL_REQUIRED).
        bad_acct_binding = build_approval_binding(
            approval_code=code,
            account_id=OWNER_B,
            node_id=NODE_A,
            kind="PROMOTION_APPROVAL",
            payload_digest=p1_digest,
        )
        res_bad_acct = client.sign_approval(
            account_id=OWNER_A,
            m=p1_ctx,
            payload=p1,
            approval_code=code,
            approval_binding=bad_acct_binding,
        )
        assert res_bad_acct.result is SignerResult.REFUSED
        assert res_bad_acct.code is ReasonCode.APPROVAL_REQUIRED

        # 4. Wrong node_id in binding -> REFUSED (APPROVAL_REQUIRED).
        bad_node_binding = build_approval_binding(
            approval_code=code,
            account_id=OWNER_A,
            node_id="node-other",
            kind="PROMOTION_APPROVAL",
            payload_digest=p1_digest,
        )
        res_bad_node = client.sign_approval(
            account_id=OWNER_A,
            m=p1_ctx,
            payload=p1,
            approval_code=code,
            approval_binding=bad_node_binding,
        )
        assert res_bad_node.result is SignerResult.REFUSED
        assert res_bad_node.code is ReasonCode.APPROVAL_REQUIRED

        # 5. Wrong action kind in binding -> REFUSED (APPROVAL_REQUIRED).
        bad_kind_binding = build_approval_binding(
            approval_code=code,
            account_id=OWNER_A,
            node_id=NODE_A,
            kind="ACTION_APPROVAL",
            payload_digest=p1_digest,
        )
        res_bad_kind = client.sign_approval(
            account_id=OWNER_A,
            m=p1_ctx,
            payload=p1,
            approval_code=code,
            approval_binding=bad_kind_binding,
        )
        assert res_bad_kind.result is SignerResult.REFUSED
        assert res_bad_kind.code is ReasonCode.APPROVAL_REQUIRED

        # 6. Tampered binding_digest (fields match p2, digest kept from p1) -> REFUSED (APPROVAL_REQUIRED).
        tampered_binding = dict(binding_p1, payload_digest=p2_digest)
        res_tampered = client.sign_approval(
            account_id=OWNER_A,
            m=p2_ctx,
            payload=p2,
            approval_code=code,
            approval_binding=tampered_binding,
        )
        assert res_tampered.result is SignerResult.REFUSED
        assert res_tampered.code is ReasonCode.APPROVAL_REQUIRED

        # Nothing signed during all 6 refusals.
        stats_mid = client.get_stats(account_id=OWNER_A)
        assert stats_mid.ok and stats_mid.stats is not None
        assert stats_mid.stats["signed_count"] == signed_before

        # 7. Exact matching (account, node, kind, payload_digest, code) -> SIGNED (real 128s).
        res_ok = client.sign_approval(
            account_id=OWNER_A,
            m=p1_ctx,
            payload=p1,
            approval_code=code,
            approval_binding=binding_p1,
        )
        assert res_ok.ok and res_ok.signature is not None
        pk_a = bytes.fromhex(cold_device.cold_root_a_record["public_key"])
        assert pq_verify(SUITE_SLH_DSA_128S, pk_a, dumps(p1_ctx), res_ok.signature)

        # 8. Reusing the same code even with a newly computed valid binding for p2 -> REFUSED (APPROVAL_REQUIRED).
        binding_p2_reused = build_approval_binding(
            approval_code=code,
            account_id=OWNER_A,
            node_id=NODE_A,
            kind="PROMOTION_APPROVAL",
            payload_digest=p2_digest,
        )
        res_reuse = client.sign_approval(
            account_id=OWNER_A,
            m=p2_ctx,
            payload=p2,
            approval_code=code,
            approval_binding=binding_p2_reused,
        )
        assert res_reuse.result is SignerResult.REFUSED
        assert res_reuse.code is ReasonCode.APPROVAL_REQUIRED
        assert res_reuse.signature is None

        # Audit log never leaks plaintext approval code.
        assert code.encode("ascii") not in audit_log.read_bytes()
        assert verify_audit_log(audit_log)
    finally:
        stop_process(proc)

    # 9. Single-use refusal persists across restart.
    proc_r, sock_r, _kr, _pr, _ar, _rr = launch_cold_device(
        f22_base,
        owners=(OWNER_A, OWNER_B),
    )
    try:
        client_r = ColdDeviceClient(sock_r)
        res_post_restart = client_r.sign_approval(
            account_id=OWNER_A,
            m=p1_ctx,
            payload=p1,
            approval_code=code,
            approval_binding=binding_p1,
        )
        assert res_post_restart.result is SignerResult.REFUSED
        assert res_post_restart.code is ReasonCode.APPROVAL_REQUIRED
    finally:
        stop_process(proc_r)

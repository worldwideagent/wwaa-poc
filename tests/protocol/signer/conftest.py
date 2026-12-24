"""Session-scoped real daemon fixtures and canonical request builders for SIGNER tests.

Every cryptographic primitive is real (SLH-DSA-SHAKE-128f, SLH-DSA-SHAKE-128s,
FrodoKEM-640-SHAKE, ChaCha20-Poly1305) running inside real daemon subprocesses
listening on Unix sockets under ``/tmp``. No crypto is mocked and no wall-clock
assertions are made.

The session isolated signer runs with the REAL default stateless re-check hook
(``wwaa_core.broker:recheck_stateless``) wired end-to-end against real root
mandates signed by the session cold device.
"""

from __future__ import annotations

import os
import secrets
import shutil
import signal
import subprocess
import sys
import time
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest
from wwaa_core.actions import ActionKind
from wwaa_core.canonical import dumps, loads_strict
from wwaa_core.crypto_pq import SUITE_SLH_DSA_128F, SUITE_SLH_DSA_128S
from wwaa_core.crypto_pq.secret import generate_sig_keypair
from wwaa_core.dst import FIXTURE_ASSET_ID, digest_text
from wwaa_core.mandates import (
    AccountStateSnapshot,
    SignedMandate,
    build_mandate_signed_context,
    build_root_mandate,
    keyset_commitment,
    make_key_record,
)
from wwaa_core.types import example_for, record_digest, validate
from wwaa_core.types.signing import SignPurpose
from wwaa_ledger.quorum import SigningProfile
from wwaa_services.bootstrap import (
    Genesis,
    PublicKeyBundle,
    build_genesis,
    read_cold_device_public_record,
    read_signer_public_record,
    read_validator_public_record,
    write_validator_public_record,
)
from wwaa_services.cold_device.client import (
    ColdCallResult,
    ColdDeviceClient,
    build_approval_binding,
)
from wwaa_services.isolated_signer.client import IsolatedSignerClient

OWNER_A = "acct-alpha"
OWNER_B = "acct-beta"
DELEGATE_A_ID = "delegate-alpha"
NODE_A = "node-alpha"
LEDGER_ISSUER = "ledger-sequencer"
EXECUTION_DOMAIN_DIGEST = "s512:" + ("11" * 64)
ACTIVE_POLICY_ROOT = "s512:" + ("22" * 64)
CHECKPOINT_DIGEST = "s512:" + ("33" * 64)


def wait_for_file(path: Path, proc: subprocess.Popen[bytes], *, timeout: float = 60.0) -> None:
    """Wait until a daemon creates its ready file, raising immediately if it exits."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if path.exists():
            return
        rc = proc.poll()
        if rc is not None:
            stdout, stderr = proc.communicate(timeout=5)
            raise RuntimeError(
                f"daemon exited prematurely with rc={rc}\n"
                f"stdout: {stdout.decode('utf-8', 'replace')}\n"
                f"stderr: {stderr.decode('utf-8', 'replace')}"
            )
        time.sleep(0.05)
    proc.terminate()
    stdout, stderr = proc.communicate(timeout=5)
    raise TimeoutError(
        f"timed out waiting for {path}\n"
        f"stdout: {stdout.decode('utf-8', 'replace')}\n"
        f"stderr: {stderr.decode('utf-8', 'replace')}"
    )


def stop_process(proc: subprocess.Popen[bytes]) -> None:
    """Send SIGTERM to a daemon subprocess and wait for clean exit."""
    if proc.poll() is not None:
        return
    proc.send_signal(signal.SIGTERM)
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=5)


def copy_keys_dir(src: Path, dst: Path) -> None:
    """Copy a daemon's ``keys_dir`` preserving strict 0700/0600 permissions."""
    dst.mkdir(parents=True, exist_ok=True)
    os.chmod(dst, 0o700)
    for item in src.iterdir():
        if item.is_file():
            target = dst / item.name
            shutil.copyfile(item, target)
            os.chmod(target, 0o600)


def make_signed_context(
    *,
    account_id: str,
    purpose: SignPurpose,
    payload_digest: str,
    suite_id: str = SUITE_SLH_DSA_128F,
    policy_epoch: str = "1",
    authority_id: str | None = None,
    audience: str = "acct-peer",
    operation_id: str = "op-1",
    not_before: str = "1",
    expires_at: str = "200",
    keyset_commitment_digest: str | None = None,
) -> dict[str, Any]:
    """Build a valid canonical ``signed.context`` record."""
    ctx = example_for("signed.context")
    ctx["suite_id"] = suite_id
    ctx["account_id"] = account_id
    ctx["policy_epoch"] = policy_epoch
    ctx["authority_id"] = authority_id if authority_id is not None else account_id
    ctx["purpose"] = purpose.value
    ctx["audience"] = audience
    ctx["operation_id"] = operation_id
    ctx["nonce"] = secrets.token_hex(16)
    ctx["validity_and_fence"] = {
        "not_before": not_before,
        "expires_at": expires_at,
        "writer_fence": None,
    }
    if keyset_commitment_digest is not None:
        ctx["keyset_commitment"] = keyset_commitment_digest
    ctx["payload_digest"] = payload_digest
    return ctx


def collect_secret_material(keys_dir: Path) -> list[tuple[bytes, str]]:
    """Read every ``*.key`` file in ``keys_dir`` and return ``(raw_bytes, hex_str)`` secrets."""
    secrets_list: list[tuple[bytes, str]] = []
    for key_file in sorted(keys_dir.glob("*.key")):
        doc = loads_strict(key_file.read_bytes(), reject_noncanonical=True)
        sk_hex = doc["secret_key"]
        secrets_list.append((bytes.fromhex(sk_hex), sk_hex))
    assert secrets_list, f"no key files found under {keys_dir}"
    return secrets_list


def assert_no_secret_leak(blob: bytes, secrets_list: list[tuple[bytes, str]]) -> None:
    """Assert that neither raw secret-key bytes nor hex-encoded secret keys appear in ``blob``."""
    text = blob.decode("utf-8", errors="ignore").lower()
    for raw_sk, hex_sk in secrets_list:
        assert raw_sk not in blob, "raw secret-key bytes leaked!"
        assert hex_sk.lower() not in text, "hex-encoded secret key leaked!"
        assert raw_sk[:32] not in blob, "partial raw secret-key bytes leaked!"
        assert hex_sk[:64].lower() not in text, "partial hex secret key leaked!"


@dataclass
class ColdDeviceHandle:
    """Running cold-device subprocess and its paths/client."""

    proc: subprocess.Popen[bytes]
    socket_path: Path
    keys_dir: Path
    pub_dir: Path
    audit_log: Path
    ready_file: Path
    client: ColdDeviceClient
    cold_root_a_file: Path
    cold_root_a_record: dict[str, Any]
    cold_root_a_key_id: str
    cold_root_b_record: dict[str, Any]
    cold_root_b_key_id: str
    # Pre-signed session artifacts (4 total 128s signatures covering all 3 ops + 2 owners + real gate root).
    policy_update_payload: dict[str, Any]
    policy_update_ctx: dict[str, Any]
    policy_update_res: ColdCallResult
    policy_update_sig_block: dict[str, Any]
    approval_payload: dict[str, Any]
    approval_ctx: dict[str, Any]
    approval_res: ColdCallResult
    approval_sig_block: dict[str, Any]
    owner_b_mandate_payload: dict[str, Any]
    owner_b_mandate_ctx: dict[str, Any]
    owner_b_mandate_res: ColdCallResult
    owner_a_root_mandate: SignedMandate
    owner_a_root_mandate_ctx: dict[str, Any]
    owner_a_root_mandate_res: ColdCallResult
    owner_a_account_state: AccountStateSnapshot
    owner_a_keyset_commitment: str


@dataclass
class IsolatedSignerHandle:
    """Running isolated-signer subprocess (using real ``recheck_stateless`` & ``recheck_gated_send``)."""

    proc: subprocess.Popen[bytes]
    socket_dir: Path
    keys_dir: Path
    pub_dir: Path
    audit_log: Path
    hook_log: Path
    ready_file: Path
    genesis_path: Path
    genesis: Genesis
    client: IsolatedSignerClient


@dataclass
class SessionDaemons:
    """Pair of core session daemons started with overlapped selftests/signing."""

    cold: ColdDeviceHandle
    signer: IsolatedSignerHandle


def launch_cold_device(
    base_dir: Path,
    *,
    allowed_uids: list[int] | None = None,
    owners: tuple[str, ...] = (OWNER_A, OWNER_B),
    extra_env: dict[str, str] | None = None,
    wait_ready: bool = True,
) -> tuple[subprocess.Popen[bytes], Path, Path, Path, Path, Path]:
    """Start a real ``python -m wwaa_services.cold_device`` subprocess under ``base_dir``."""
    socket_path = base_dir / "sock" / "cold.sock"
    keys_dir = base_dir / "keys"
    pub_dir = base_dir / "pub"
    audit_log = keys_dir / "cold_audit.jsonl"
    ready_file = base_dir / "ready"
    if ready_file.exists():
        ready_file.unlink()
    uids = allowed_uids if allowed_uids is not None else [os.geteuid()]
    env = dict(os.environ)
    if extra_env:
        env.update(extra_env)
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
        ",".join(str(u) for u in uids),
        "--owners",
        ",".join(owners),
        "--ready-file",
        str(ready_file),
    ]
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
    if wait_ready:
        wait_for_file(ready_file, proc)
    return proc, socket_path, keys_dir, pub_dir, audit_log, ready_file


def launch_isolated_signer(
    base_dir: Path,
    *,
    allowed_uids: list[int] | None = None,
    recheck_hook: str | None = None,
    cold_root_key_file: Path | None = None,
    genesis_path: Path | None = None,
    account_id: str | None = OWNER_A,
    extra_env: dict[str, str] | None = None,
    wait_ready: bool = True,
) -> tuple[subprocess.Popen[bytes], Path, Path, Path, Path, Path, Path]:
    """Start a real ``python -m wwaa_services.isolated_signer`` subprocess under ``base_dir``.

    When ``recheck_hook`` is ``None``, the daemon uses its built-in default
    ``wwaa_core.broker:recheck_stateless``.
    """
    socket_dir = base_dir / "sock"
    keys_dir = base_dir / "keys"
    pub_dir = base_dir / "pub"
    audit_log = keys_dir / "audit.jsonl"
    hook_log = base_dir / "hook_invocations.jsonl"
    ready_file = base_dir / "ready"
    if ready_file.exists():
        ready_file.unlink()
    uids = allowed_uids if allowed_uids is not None else [os.geteuid()]
    env = dict(os.environ)
    env["WWAA_TEST_HOOK_LOG"] = str(hook_log)
    if extra_env:
        env.update(extra_env)
    cmd = [
        sys.executable,
        "-m",
        "wwaa_services.isolated_signer",
        "--socket-dir",
        str(socket_dir),
        "--keys-dir",
        str(keys_dir),
        "--pub-dir",
        str(pub_dir),
        "--audit-log",
        str(audit_log),
        "--allowed-uids",
        ",".join(str(u) for u in uids),
        "--ready-file",
        str(ready_file),
    ]
    if recheck_hook is not None:
        cmd += ["--recheck-hook", recheck_hook]
    if cold_root_key_file is not None:
        cmd += ["--cold-root-key-file", str(cold_root_key_file)]
    if genesis_path is not None:
        cmd += ["--genesis-path", str(genesis_path)]
    if account_id is not None:
        cmd += ["--account-id", account_id]
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
    if wait_ready:
        wait_for_file(ready_file, proc)
    return proc, socket_dir, keys_dir, pub_dir, audit_log, hook_log, ready_file


def build_test_genesis(
    tmp_dir: Path,
    *,
    alpha_pub_dir: Path,
    cold_pub_dir: Path,
    standby_pub_dir: Path | None = None,
) -> Genesis:
    """Build a real canonical genesis via ``wwaa_services.bootstrap.build_genesis``."""
    val_dir = tmp_dir / f"val_pub_{secrets.token_hex(4)}"
    val_recs = {}
    for vid in ("validator-1", "validator-2", "validator-3"):
        kp = generate_sig_keypair(SUITE_SLH_DSA_128F)
        vdir = val_dir / vid
        write_validator_public_record(
            vdir,
            vid,
            make_key_record(SUITE_SLH_DSA_128F, kp.public_key),
        )
        val_recs[vid] = read_validator_public_record(
            vdir,
            expected_validator_id=vid,
            signing_profile=SigningProfile.TEST_128F,
        )

    signers = {
        "alpha-signer": read_signer_public_record(alpha_pub_dir, holder_id="alpha-signer"),
    }
    runtimes: list[dict[str, Any]] = [
        {
            "runtime_id": "alpha",
            "node_id": NODE_A,
            "signer_id": "alpha-signer",
            "label": "Alpha Runtime",
        }
    ]
    nodes_peers: dict[str, dict[str, Any]] = {
        NODE_A: {"address": "127.0.0.1", "port": 7000},
    }
    if standby_pub_dir is not None:
        signers["standby-signer"] = read_signer_public_record(
            standby_pub_dir, holder_id="standby-signer"
        )
        runtimes.append(
            {
                "runtime_id": "standby",
                "node_id": "node-standby",
                "signer_id": "standby-signer",
                "label": "Standby Runtime",
            }
        )
        nodes_peers["node-standby"] = {"address": "127.0.0.1", "port": 7001}

    cold_rec = read_cold_device_public_record(cold_pub_dir, holder_id="cold-device")
    bundle = PublicKeyBundle(
        signers=signers,
        cold_device=cold_rec,
        validators=val_recs,
        actors={},
    )
    seed: dict[str, Any] = {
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
        "runtimes": runtimes,
        "accounts": [
            {
                "account_id": OWNER_A,
                "label": "Owner Alpha",
                "role": "owner",
                "runtime_id": "alpha",
                "opening_balance": "1000000000",
            },
            {
                "account_id": OWNER_B,
                "label": "Owner Beta",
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
        "royalty_acceptances": [],
        "extra_delegates": [],
    }
    peers: dict[str, Any] = {
        "schema": "wwaa-poc/peers/1",
        "nodes": nodes_peers,
        "sequencer": {
            "node_id": LEDGER_ISSUER,
            "address": "127.0.0.1",
            "port": 7200,
        },
        "validators": {
            "validator-1": {"address": "127.0.0.1", "port": 7301},
            "validator-2": {"address": "127.0.0.1", "port": 7302},
            "validator-3": {"address": "127.0.0.1", "port": 7303},
        },
    }
    return build_genesis(seed, bundle, peers, signing_profile=SigningProfile.TEST_128F)


def sign_policy_update(
    cold: ColdDeviceHandle, delegate_key_id: str, *, approval_code: str
) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    """Return a keyset with this working key, the update to epoch 2 that commits to it, and the cold signature."""
    keyset = validate("keyset", {
        **example_for("keyset"), "account_id": OWNER_A, "policy_epoch": "2",
        "delegate_key_ids": [delegate_key_id], "cold_root_key_id": cold.cold_root_a_key_id,
    })
    update = {**cold.policy_update_payload, "keyset_commitment": keyset_commitment(keyset)}
    update_digest = digest_text(record_digest("auth.policy_update", update))
    ctx = make_signed_context(
        account_id=OWNER_A,
        purpose=SignPurpose.POLICY_UPDATE,
        payload_digest=update_digest,
        suite_id=SUITE_SLH_DSA_128S,
        policy_epoch="1",
        operation_id=f"op-{approval_code.lower()}",
    )
    result = cold.client.sign_policy_update(
        account_id=OWNER_A,
        m=ctx,
        payload=update,
        approval_code=approval_code,
        approval_binding=build_approval_binding(
            approval_code=approval_code,
            account_id=OWNER_A,
            node_id=NODE_A,
            kind="EPOCH_BUMP",
            payload_digest=update_digest,
        ),
    )
    assert result.ok and result.signature is not None
    return keyset, update, {
        "schema": "wwaa-poc/signature.block/1",
        "alg": SUITE_SLH_DSA_128S,
        "key_id": cold.cold_root_a_key_id,
        "sig": result.signature.hex(),
        "ctx": ctx,
    }


@pytest.fixture(scope="session")
def session_daemons(tmp_path_factory: pytest.TempPathFactory) -> Iterator[SessionDaemons]:
    """Start cold-device and isolated-signer (real genesis + real recheck) with overlapped startup."""
    cold_base = tmp_path_factory.mktemp("cold_device_session")
    signer_base = tmp_path_factory.mktemp("isolated_signer_session")
    genesis_path = signer_base / "genesis" / "genesis.json"

    cold_proc, cold_sock, cold_keys, cold_pub, cold_audit, cold_ready = launch_cold_device(
        cold_base
    )
    cold_client = ColdDeviceClient(cold_sock)
    signer_proc: subprocess.Popen[bytes] | None = None

    try:
        pub_a = cold_client.get_public(account_id=OWNER_A)
        assert pub_a.ok and pub_a.public_key is not None and pub_a.key_id is not None
        pub_b = cold_client.get_public(account_id=OWNER_B)
        assert pub_b.ok and pub_b.public_key is not None and pub_b.key_id is not None

        cold_root_a_record = make_key_record(SUITE_SLH_DSA_128S, pub_a.public_key)
        cold_root_b_record = make_key_record(SUITE_SLH_DSA_128S, pub_b.public_key)
        cold_root_a_file = cold_base / "cold_root_a.json"
        cold_root_a_file.write_bytes(dumps(cold_root_a_record))

        # Launch isolated_signer with --genesis-path (lazy pinning once genesis is written)
        # in parallel while cold_device signs the first three 128s fixtures.
        (
            signer_proc,
            signer_sock,
            signer_keys,
            signer_pub,
            signer_audit,
            signer_hook,
            signer_ready,
        ) = launch_isolated_signer(
            signer_base,
            recheck_hook=None,
            cold_root_key_file=None,
            genesis_path=genesis_path,
            account_id=OWNER_A,
            wait_ready=False,
        )

        # 1. Policy update (epoch 1 -> 2) for OWNER_A (128s)
        policy_update = example_for("auth.policy_update")
        policy_update["account_id"] = OWNER_A
        policy_update["expected_policy_epoch"] = "1"
        policy_update["policy_epoch"] = "2"
        pu_digest = digest_text(record_digest("auth.policy_update", policy_update))
        pu_ctx = make_signed_context(
            account_id=OWNER_A,
            purpose=SignPurpose.POLICY_UPDATE,
            payload_digest=pu_digest,
            suite_id=SUITE_SLH_DSA_128S,
            policy_epoch="1",
            operation_id="op-policy-upd-1",
        )
        policy_update_res = cold_client.sign_policy_update(
            account_id=OWNER_A,
            m=pu_ctx,
            payload=policy_update,
            approval_code="CODE-POLICY-0001",
            approval_binding=build_approval_binding(
                approval_code="CODE-POLICY-0001",
                account_id=OWNER_A,
                node_id=NODE_A,
                kind="EPOCH_BUMP",
                payload_digest=pu_digest,
            ),
        )
        assert policy_update_res.ok and policy_update_res.signature is not None
        policy_update_sig_block = {
            "schema": "wwaa-poc/signature.block/1",
            "alg": SUITE_SLH_DSA_128S,
            "key_id": pub_a.key_id,
            "sig": policy_update_res.signature.hex(),
            "ctx": pu_ctx,
        }

        # 2. Owner approval for OWNER_A (128s) using owner-console signed-context convention
        # (authority_id = account_id, audience = node_id; Ruling 14 "Memory").
        approval = example_for("spine.owner_approval")
        approval["account_id"] = OWNER_A
        approval_digest = digest_text(record_digest("spine.owner_approval", approval))
        approval_ctx = make_signed_context(
            account_id=OWNER_A,
            purpose=SignPurpose.APPROVAL,
            payload_digest=approval_digest,
            suite_id=SUITE_SLH_DSA_128S,
            authority_id=OWNER_A,
            audience=approval["node_id"],
            operation_id=f"approval-{approval_digest[5:21]}",
        )
        approval_res = cold_client.sign_approval(
            account_id=OWNER_A,
            m=approval_ctx,
            payload=approval,
            approval_code="CODE-APPROVAL-0001",
            approval_binding=build_approval_binding(
                approval_code="CODE-APPROVAL-0001",
                account_id=OWNER_A,
                node_id=approval["node_id"],
                kind=approval["kind"],
                payload_digest=approval_digest,
            ),
        )
        assert approval_res.ok and approval_res.signature is not None
        approval_sig_block = {
            "schema": "wwaa-poc/signature.block/1",
            "alg": SUITE_SLH_DSA_128S,
            "key_id": pub_a.key_id,
            "sig": approval_res.signature.hex(),
            "ctx": approval_ctx,
        }

        # 3. Root mandate for OWNER_B (128s; covers second owner count)
        mandate_b = example_for("auth.mandate")
        mandate_b["principal_id"] = OWNER_B
        mandate_b_digest = digest_text(record_digest("auth.mandate", mandate_b))
        mandate_b_ctx = make_signed_context(
            account_id=OWNER_B,
            purpose=SignPurpose.ROOT_MANDATE,
            payload_digest=mandate_b_digest,
            suite_id=SUITE_SLH_DSA_128S,
            operation_id="op-mandate-b1",
        )
        owner_b_mandate_res = cold_client.sign_root_mandate(
            account_id=OWNER_B,
            m=mandate_b_ctx,
            payload=mandate_b,
            approval_code="CODE-MANDATE-B001",
            approval_binding=build_approval_binding(
                approval_code="CODE-MANDATE-B001",
                account_id=OWNER_B,
                node_id="node-beta",
                kind="MANDATE_ISSUE",
                payload_digest=mandate_b_digest,
            ),
        )
        assert owner_b_mandate_res.ok and owner_b_mandate_res.signature is not None

        # Wait for isolated_signer to finish startup, then write real genesis naming its delegate key.
        wait_for_file(signer_ready, signer_proc)
        signer_client = IsolatedSignerClient(signer_sock)
        genesis = build_test_genesis(
            signer_base,
            alpha_pub_dir=signer_pub,
            cold_pub_dir=cold_pub,
        )
        genesis_path.parent.mkdir(parents=True, exist_ok=True)
        genesis_path.write_bytes(genesis.canonical_bytes)

        acct_entry = genesis.accounts[OWNER_A]
        assert acct_entry.keyset_commitment is not None
        assert acct_entry.active_policy_root is not None
        ks_commit = acct_entry.keyset_commitment
        account_state = genesis.gate_snapshot(OWNER_A)

        # 4. Root mandate for OWNER_A built with wwaa_core.mandates.build_root_mandate and signed by cold_device (128s)
        root_a_body = build_root_mandate(
            mandate_id="mandate-root-alpha-1",
            principal_id=OWNER_A,
            delegate_id=DELEGATE_A_ID,
            audience="acct-counterparty",
            policy_digest=acct_entry.active_policy_root,
            allowed_actions=(
                ActionKind.DISCOVER,
                ActionKind.QUOTE_ACCEPT,
                ActionKind.PAY_HOLD,
                ActionKind.OBSERVE,
                ActionKind.TRANSFER,
                ActionKind.DELEGATE,
            ),
            recipient_rules=("acct-counterparty",),
            purpose_rules=("poc:spend", "poc:observe"),
            data_scope=("poc:summary", "poc:schedule"),
            per_asset_limits={FIXTURE_ASSET_ID: 600_000_000},
            fee_limits={FIXTURE_ASSET_ID: 10_000_000},
            budget_authority_id="budget-alpha-1",
            expires_at=200,
            issuer_key_id=pub_a.key_id,
            depth_remaining=2,
            window_epochs=168,
        )
        root_a_ctx = build_mandate_signed_context(
            root_a_body,
            execution_domain_digest=genesis.ledger.execution_domain_digest,
            policy_epoch=1,
            authority_id=OWNER_A,
            operation_id="op-mandate-alpha-1",
            nonce=secrets.token_hex(16),
            not_before=1,
            expires_at=200,
            keyset_commitment_digest=ks_commit,
        )
        root_a_digest = digest_text(record_digest("auth.mandate", root_a_body))
        root_a_res = cold_client.sign_root_mandate(
            account_id=OWNER_A,
            m=root_a_ctx,
            payload=root_a_body,
            approval_code="CODE-MANDATE-A001",
            approval_binding=build_approval_binding(
                approval_code="CODE-MANDATE-A001",
                account_id=OWNER_A,
                node_id=NODE_A,
                kind="MANDATE_ISSUE",
                payload_digest=root_a_digest,
            ),
        )
        assert root_a_res.ok and root_a_res.signature is not None
        root_a_sig_block = validate(
            "signature.block",
            {
                "schema": "wwaa-poc/signature.block/1",
                "alg": SUITE_SLH_DSA_128S,
                "key_id": pub_a.key_id,
                "sig": root_a_res.signature.hex(),
                "ctx": root_a_ctx,
            },
        )
        signed_root_a = SignedMandate(body=root_a_body, signature=root_a_sig_block)

        cold_handle = ColdDeviceHandle(
            proc=cold_proc,
            socket_path=cold_sock,
            keys_dir=cold_keys,
            pub_dir=cold_pub,
            audit_log=cold_audit,
            ready_file=cold_ready,
            client=cold_client,
            cold_root_a_file=cold_root_a_file,
            cold_root_a_record=cold_root_a_record,
            cold_root_a_key_id=pub_a.key_id,
            cold_root_b_record=cold_root_b_record,
            cold_root_b_key_id=pub_b.key_id,
            policy_update_payload=policy_update,
            policy_update_ctx=pu_ctx,
            policy_update_res=policy_update_res,
            policy_update_sig_block=policy_update_sig_block,
            approval_payload=approval,
            approval_ctx=approval_ctx,
            approval_res=approval_res,
            approval_sig_block=approval_sig_block,
            owner_b_mandate_payload=mandate_b,
            owner_b_mandate_ctx=mandate_b_ctx,
            owner_b_mandate_res=owner_b_mandate_res,
            owner_a_root_mandate=signed_root_a,
            owner_a_root_mandate_ctx=root_a_ctx,
            owner_a_root_mandate_res=root_a_res,
            owner_a_account_state=account_state,
            owner_a_keyset_commitment=ks_commit,
        )
        signer_handle = IsolatedSignerHandle(
            proc=signer_proc,
            socket_dir=signer_sock,
            keys_dir=signer_keys,
            pub_dir=signer_pub,
            audit_log=signer_audit,
            hook_log=signer_hook,
            ready_file=signer_ready,
            genesis_path=genesis_path,
            genesis=genesis,
            client=signer_client,
        )
        yield SessionDaemons(cold=cold_handle, signer=signer_handle)
    finally:
        if signer_proc is not None:
            stop_process(signer_proc)
        stop_process(cold_proc)


@pytest.fixture(scope="session")
def cold_device(session_daemons: SessionDaemons) -> ColdDeviceHandle:
    """Return the session-scoped simulated cold device."""
    return session_daemons.cold


@pytest.fixture(scope="session")
def isolated_signer(session_daemons: SessionDaemons) -> IsolatedSignerHandle:
    """Return the session-scoped isolated signer (wired to real ``recheck_stateless``)."""
    return session_daemons.signer

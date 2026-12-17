"""Session-scoped real signer daemons, cold device, and validator keys for ledger tests.

Every signature in this test suite is produced by real liboqs SLH-DSA keys
inside real ``isolated_signer`` and ``cold_device`` daemon subprocesses over
Unix sockets under ``/tmp`` (and real ``ValidatorKeystore`` 0600 files).
No cryptography is mocked and no wall-clock assertions are made.
"""

from __future__ import annotations

import json
import os
import secrets
import signal
import subprocess
import sys
import time
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest
from wwaa_core.canonical import format_hex, format_index
from wwaa_core.crypto_pq import SUITE_SLH_DSA_128F, SUITE_SLH_DSA_128S
from wwaa_core.dst import FIXTURE_ASSET_EXPONENT, FIXTURE_ASSET_ID, digest, digest_text
from wwaa_core.types import record_digest, validate
from wwaa_core.types.signing import SignPurpose
from wwaa_core.wwap import (
    attach_signature,
    pin,
    prepare_signed_context,
    unsigned_envelope,
)
from wwaa_ledger.quorum import SigningProfile
from wwaa_services.bootstrap import (
    Genesis,
    build_genesis,
    load_peers,
    load_seed,
    read_public_directories,
)
from wwaa_services.cold_device.client import ColdDeviceClient
from wwaa_services.isolated_signer.client import IsolatedSignerClient
from wwaa_services.ledger_node.core import DEFAULT_VALIDATOR_IDS, InProcessLedger
from wwaa_services.ledger_node.validator.keystore import ValidatorKeystore

REPO_ROOT = Path(__file__).resolve().parents[3]
SEED_PATH = REPO_ROOT / "deploy" / "seed" / "seed.v1.json"
PEERS_PATH = REPO_ROOT / "deploy" / "seed" / "peers.v1.json"
GOLDEN_PATH = REPO_ROOT / "tests" / "fixtures" / "contract" / "golden_numbers.json"
OPENAPI_DIR = REPO_ROOT / "protocol" / "schemas" / "openapi"

SIGNER_NAMES: tuple[str, ...] = ("sam-signer", "nomad-signer", "alex-signer", "maya-signer")
COLD_OWNERS: tuple[str, ...] = ("sam", "alex", "maya", "acoustic-lab", "hvac-coop")


def _wait_for_ready(ready_file: Path, proc: subprocess.Popen[bytes], *, timeout: float = 60.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if ready_file.exists():
            return
        rc = proc.poll()
        if rc is not None:
            out, err = proc.communicate(timeout=5)
            raise RuntimeError(
                f"daemon exited prematurely (rc={rc})\n"
                f"stdout: {out.decode('utf-8', 'replace')}\n"
                f"stderr: {err.decode('utf-8', 'replace')}"
            )
        time.sleep(0.05)
    proc.terminate()
    out, err = proc.communicate(timeout=5)
    raise TimeoutError(
        f"timed out waiting for {ready_file}\n"
        f"stdout: {out.decode('utf-8', 'replace')}\n"
        f"stderr: {err.decode('utf-8', 'replace')}"
    )


def _stop_proc(proc: subprocess.Popen[bytes]) -> None:
    if proc.poll() is not None:
        return
    proc.send_signal(signal.SIGTERM)
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=5)


@dataclass
class SignerHandle:
    holder_id: str
    proc: subprocess.Popen[bytes]
    keys_dir: Path
    socket_dir: Path
    pub_dir: Path
    client: IsolatedSignerClient


@dataclass
class ColdHandle:
    proc: subprocess.Popen[bytes]
    keys_dir: Path
    socket_path: Path
    pub_dir: Path
    client: ColdDeviceClient


@dataclass
class SessionCryptoRig:
    """Session-scoped real daemons and pre-generated validator key dirs."""

    base_dir: Path
    signers: dict[str, SignerHandle]
    cold: ColdHandle
    val_keys_128f: dict[str, Path]
    val_pubs_128f: dict[str, Path]
    val_keys_128s: dict[str, Path]
    val_pubs_128s: dict[str, Path]
    genesis_128f: Genesis
    genesis_128s: Genesis

    def signer_for(self, runtime_id: str) -> IsolatedSignerClient:
        return self.signers[f"{runtime_id}-signer"].client

    def new_ledger(
        self,
        *,
        signing_profile: SigningProfile = SigningProfile.TEST_128F,
        demo_hooks: bool = True,
        hooks_token: str = "test-hooks-token",
        linger_ms: int = 0,
        quorum_timeout_ms: int = 25000,
    ) -> InProcessLedger:
        """Create a fresh ``InProcessLedger`` reusing session validator key dirs."""
        if signing_profile is SigningProfile.PRODUCTION_128S:
            gen = self.genesis_128s
            kdirs = self.val_keys_128s
        else:
            gen = self.genesis_128f
            kdirs = self.val_keys_128f
        return InProcessLedger(
            genesis=gen,
            validator_keys_dirs=kdirs,
            signing_profile=signing_profile,
            demo_hooks=demo_hooks,
            hooks_token=hooks_token,
            linger_ms=linger_ms,
            quorum_timeout_ms=quorum_timeout_ms,
        )


@pytest.fixture(scope="session")
def golden() -> dict[str, Any]:
    return json.loads(GOLDEN_PATH.read_text(encoding="utf-8"))


@pytest.fixture(scope="session")
def crypto_rig(tmp_path_factory: pytest.TempPathFactory) -> Iterator[SessionCryptoRig]:
    """Start 4 real isolated signers + 1 real cold device + generate real validator keys once."""
    base = tmp_path_factory.mktemp("ledger_svc_rig")
    uid_str = str(os.geteuid())
    env = dict(os.environ)
    procs: list[subprocess.Popen[bytes]] = []
    ready_pairs: list[tuple[Path, subprocess.Popen[bytes]]] = []
    signers: dict[str, SignerHandle] = {}

    try:
        # 1. Start cold-device first and generate validator keys in parallel with its startup.
        cold_keys = base / "keys" / "cold-device"
        cold_sock = base / "socks" / "cold-device" / "cold.sock"
        cold_pub = base / "pub" / "cold-device"
        cold_ready = base / "ready" / "cold-device.ready"
        cold_keys.mkdir(parents=True, exist_ok=True)
        cold_sock.parent.mkdir(parents=True, exist_ok=True)
        cold_pub.mkdir(parents=True, exist_ok=True)
        cold_cmd = [
            sys.executable,
            "-m",
            "wwaa_services.cold_device",
            "--socket-path",
            str(cold_sock),
            "--keys-dir",
            str(cold_keys),
            "--pub-dir",
            str(cold_pub),
            "--allowed-uids",
            uid_str,
            "--owners",
            ",".join(COLD_OWNERS),
            "--ready-file",
            str(cold_ready),
        ]
        cold_proc = subprocess.Popen(cold_cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
        procs.append(cold_proc)
        cold_handle = ColdHandle(
            proc=cold_proc,
            keys_dir=cold_keys,
            socket_path=cold_sock,
            pub_dir=cold_pub,
            client=ColdDeviceClient(cold_sock),
        )

        # Generate real validator keys (128s + 128f in one keys_dir per validator) in parallel
        # while cold-device initializes.
        val_keys_128f: dict[str, Path] = {}
        val_pubs_128f: dict[str, Path] = {}
        val_keys_128s: dict[str, Path] = {}
        val_pubs_128s: dict[str, Path] = {}

        import concurrent.futures

        def _init_val_keys(vid: str) -> tuple[str, Path, Path, Path]:
            kdir = base / "val_keys" / vid
            pf = base / "val_pub_128f" / vid
            ps = base / "val_pub_128s" / vid
            ValidatorKeystore(
                validator_id=vid,
                keys_dir=kdir,
                pub_dir=pf,
                signing_profile=SigningProfile.TEST_128F,
            )
            ValidatorKeystore(
                validator_id=vid,
                keys_dir=kdir,
                pub_dir=ps,
                signing_profile=SigningProfile.PRODUCTION_128S,
            )
            return vid, kdir, pf, ps

        with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
            for vid, kdir, pf, ps in pool.map(_init_val_keys, DEFAULT_VALIDATOR_IDS):
                val_keys_128f[vid] = kdir
                val_pubs_128f[vid] = pf
                val_keys_128s[vid] = kdir
                val_pubs_128s[vid] = ps

        _wait_for_ready(cold_ready, cold_proc)

        # Write per-owner cold-root public key files so isolated signers pin their real cold root.
        cold_pub_all = json.loads((cold_pub / "cold_public_keys.json").read_text(encoding="utf-8"))
        cold_single_dir = base / "cold_single"
        cold_single_dir.mkdir(parents=True, exist_ok=True)
        cold_key_files: dict[str, Path] = {}
        for owner_id, rec in cold_pub_all.items():
            single_path = cold_single_dir / f"{owner_id}.json"
            single_path.write_text(json.dumps(rec), encoding="utf-8")
            cold_key_files[owner_id] = single_path

        for holder_id in SIGNER_NAMES:
            keys_dir = base / "keys" / holder_id
            sock_dir = base / "socks" / holder_id
            pub_dir = base / "pub" / holder_id
            ready_file = base / "ready" / f"{holder_id}.ready"
            keys_dir.mkdir(parents=True, exist_ok=True)
            sock_dir.mkdir(parents=True, exist_ok=True)
            pub_dir.mkdir(parents=True, exist_ok=True)
            owner_prefix = holder_id.removesuffix("-signer")
            cmd = [
                sys.executable,
                "-m",
                "wwaa_services.isolated_signer",
                "--socket-dir",
                str(sock_dir),
                "--keys-dir",
                str(keys_dir),
                "--pub-dir",
                str(pub_dir),
                "--allowed-uids",
                uid_str,
                "--ready-file",
                str(ready_file),
            ]
            if owner_prefix in cold_key_files:
                cmd.extend(["--cold-root-key-file", str(cold_key_files[owner_prefix])])
            proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
            procs.append(proc)
            ready_pairs.append((ready_file, proc))
            signers[holder_id] = SignerHandle(
                holder_id=holder_id,
                proc=proc,
                keys_dir=keys_dir,
                socket_dir=sock_dir,
                pub_dir=pub_dir,
                client=IsolatedSignerClient(sock_dir),
            )

        for ready_file, proc in ready_pairs:
            _wait_for_ready(ready_file, proc)

        seed = load_seed(SEED_PATH)
        peers = load_peers(PEERS_PATH)

        common_pubs = [h.pub_dir for h in signers.values()] + [cold_handle.pub_dir]
        bundle_128f = read_public_directories(
            common_pubs + list(val_pubs_128f.values()),
            expected_signers=SIGNER_NAMES,
            expected_validators=DEFAULT_VALIDATOR_IDS,
            signing_profile=SigningProfile.TEST_128F,
        )
        genesis_128f = build_genesis(
            seed,
            bundle_128f,
            peers,
            demo_hooks=True,
            signing_profile=SigningProfile.TEST_128F,
        )

        bundle_128s = read_public_directories(
            common_pubs + list(val_pubs_128s.values()),
            expected_signers=SIGNER_NAMES,
            expected_validators=DEFAULT_VALIDATOR_IDS,
            signing_profile=SigningProfile.PRODUCTION_128S,
        )
        genesis_128s = build_genesis(
            seed,
            bundle_128s,
            peers,
            demo_hooks=True,
            signing_profile=SigningProfile.PRODUCTION_128S,
        )

        yield SessionCryptoRig(
            base_dir=base,
            signers=signers,
            cold=cold_handle,
            val_keys_128f=val_keys_128f,
            val_pubs_128f=val_pubs_128f,
            val_keys_128s=val_keys_128s,
            val_pubs_128s=val_pubs_128s,
            genesis_128f=genesis_128f,
            genesis_128s=genesis_128s,
        )
    finally:
        for proc in procs:
            _stop_proc(proc)


def sign_wwap_envelope(
    rig: SessionCryptoRig,
    genesis: Genesis,
    *,
    account_id: str,
    runtime_id: str | None = None,
    payload_type: str,
    payload: Mapping[str, Any],
    operation_id: str,
    policy_epoch: int | str = 1,
    keyset_commitment: str | None = None,
    not_before: int = 0,
    expires_at: int = 10_000,
    writer_fence: str | None = None,
    audience: str | None = None,
) -> dict[str, Any]:
    """Build and sign a real ``wwap.envelope`` via the owner's isolated signer daemon."""
    rt = runtime_id or account_id
    acct = genesis.account(account_id)
    kset_commit = keyset_commitment or acct.keyset_commitment
    assert kset_commit is not None
    env = unsigned_envelope(payload_type, dict(payload))
    mat = prepare_signed_context(
        suite_id=SUITE_SLH_DSA_128F,
        execution_domain_digest=genesis.ledger.execution_domain_digest,
        account_id=account_id,
        policy_epoch=policy_epoch,
        authority_id=account_id,
        audience=audience or genesis.ledger.issuer,
        operation_id=operation_id,
        nonce=secrets.token_bytes(16),
        not_before=not_before,
        expires_at=expires_at,
        keyset_commitment=kset_commit,
        payload_type=payload_type,
        payload=env["payload"],
        writer_fence=writer_fence,
        purpose=SignPurpose.WWAP_ENVELOPE.value,
    )
    res = rig.signer_for(rt).sign_wwap_envelope(
        account_id=account_id,
        m=mat.canonical_bytes,
        payload_type=payload_type,
        payload=env["payload"],
    )
    assert res.ok and res.signature is not None and res.key_id is not None, f"signer refused: {res}"
    return attach_signature(env, mat, key_id=res.key_id, signature=res.signature)


def build_cosigned_observation_envelope(
    rig: SessionCryptoRig,
    genesis: Genesis,
    *,
    carrier_account_id: str,
    signer_a: str,
    signer_b: str,
    subject_ref: str,
    slot: str,
    observed_at: int,
    operation_id: str,
    policy_epochs: Mapping[str, int] | None = None,
) -> tuple[dict[str, Any], str]:
    """Create a real co-signed ``obs.cosigned`` payload wrapped in a signed carrier envelope."""
    epochs = policy_epochs or {}
    statement = validate(
        "obs.statement",
        {
            "schema": "wwaa-poc/obs.statement/1",
            "subject_ref": subject_ref,
            "role": "poc:observer",
            "kind": slot,
            "observed_at": format_index(observed_at),
            "measurements_digest": digest_text(digest("wwaa-poc/v1/obs.statement", b"ok")),
            "previous_digest": None,
            "observation_slot": slot,
        },
    )
    sig_blocks: list[dict[str, Any]] = []
    for party in (signer_a, signer_b):
        acct = genesis.account(party)
        assert acct.keyset_commitment is not None
        mat = prepare_signed_context(
            suite_id=SUITE_SLH_DSA_128F,
            execution_domain_digest=genesis.ledger.execution_domain_digest,
            account_id=party,
            policy_epoch=epochs.get(party, 1),
            authority_id=party,
            audience=genesis.ledger.issuer,
            operation_id=f"{operation_id}-{party}",
            nonce=secrets.token_bytes(16),
            not_before=0,
            expires_at=10_000,
            keyset_commitment=acct.keyset_commitment,
            payload_type="obs.statement",
            payload=statement,
            purpose=SignPurpose.WWAP_ENVELOPE.value,
        )
        res = rig.signer_for(party).sign_wwap_envelope(
            account_id=party,
            m=mat.canonical_bytes,
            payload_type="obs.statement",
            payload=statement,
        )
        assert res.ok and res.signature is not None and res.key_id is not None
        sig_blocks.append(
            validate(
                "signature.block",
                {
                    "schema": "wwaa-poc/signature.block/1",
                    "alg": SUITE_SLH_DSA_128F,
                    "key_id": res.key_id,
                    "sig": format_hex(res.signature),
                    "ctx": mat.context,
                },
            )
        )

    cosigned_payload = validate(
        "obs.cosigned",
        {
            "schema": "wwaa-poc/obs.cosigned/1",
            "statement": statement,
            "att": sig_blocks,
        },
    )
    cosigned_digest = digest_text(record_digest("obs.cosigned", cosigned_payload))
    # Amendment 2 (Ruling 11): wwap.envelope.payload cap is 131,072 bytes, so
    # obs.cosigned with two 128f signatures (~70 KiB) travels directly in payload.
    carrier = sign_wwap_envelope(
        rig,
        genesis,
        account_id=carrier_account_id,
        payload_type="obs.cosigned",
        payload=cosigned_payload,
        operation_id=operation_id,
        policy_epoch=epochs.get(carrier_account_id, 1),
    )
    return carrier, cosigned_digest


def build_act1_terms(genesis: Genesis, golden: dict[str, Any]) -> tuple[dict[str, Any], str]:
    """Build pinned Act 1 protocol terms (400 KNC primary + 100 KNC secondary, 168 h limit)."""
    act1 = golden["act1"]
    primary = act1["primary"]
    secondary = act1["secondary"]
    bond_ref = next(iter(genesis.initial_bond_terms.keys()))
    app_schema_cid = digest_text(digest("wwaa-poc/v1/app_schema", b'{"type":"object"}'))
    rule_settle = digest_text(digest("wwaa-poc/v1/terms", b"default:settle"))
    rule_release = digest_text(digest("wwaa-poc/v1/terms", b"default:release"))
    pinned = pin(
        {
            "hash_suite": "shake256-512",
            "asset_id": FIXTURE_ASSET_ID,
            "exponent": FIXTURE_ASSET_EXPONENT,
            "price": str(primary["principal"]),
            "fees": [],
            "holds": [
                {
                    "hold_id": "act1-primary",
                    "amount": str(primary["principal"]),
                    "release_rule_digest": rule_settle,
                    "max_hold_epochs": str(primary["time_limit"]),
                    "default_action": "settle",
                },
                {
                    "hold_id": "act1-secondary",
                    "amount": str(secondary["principal"]),
                    "release_rule_digest": rule_release,
                    "max_hold_epochs": str(secondary["time_limit"]),
                    "default_action": "release",
                    "claim_window_epochs": "96",
                },
            ],
            "completion_predicate_digest": digest_text(digest("wwaa-poc/v1/terms", b"pred-act1")),
            "dispute_policy_digest": digest_text(digest("wwaa-poc/v1/terms", b"dispute-act1")),
            "rights_dependencies": [],
            "observation_slots": ["poc:completion"],
            "bond_ref": bond_ref,
        },
        {
            "schema": "wwaa-poc/app_terms/1",
            "app_schema_cid": app_schema_cid,
            "body": {"opaque": "act1-fixture"},
        },
    )
    return pinned.terms, pinned.term_cid


def sign_cold_policy_update(
    rig: SessionCryptoRig,
    genesis: Genesis,
    *,
    account_id: str,
    record_type: str,
    body: Mapping[str, Any],
    policy_epoch_for_ctx: int | str,
    keyset_commitment: str,
    approval_code: str,
) -> dict[str, Any]:
    """Sign ``auth.policy_update`` or ``client.rebind`` via the real cold-device daemon."""
    mat = prepare_signed_context(
        suite_id=SUITE_SLH_DSA_128S,
        execution_domain_digest=genesis.ledger.execution_domain_digest,
        account_id=account_id,
        policy_epoch=policy_epoch_for_ctx,
        authority_id=account_id,
        audience=genesis.ledger.issuer,
        operation_id=f"pol-{account_id}-{approval_code.lower()}",
        nonce=secrets.token_bytes(16),
        not_before=0,
        expires_at=10_000,
        keyset_commitment=keyset_commitment,
        payload_type=record_type,
        payload=body,
        purpose=SignPurpose.POLICY_UPDATE.value,
    )
    res = rig.cold.client.sign_policy_update(
        account_id=account_id,
        m=mat.context,
        payload=body,
        approval_code=approval_code,
        payload_type=record_type,
    )
    assert res.ok and res.signature is not None and res.key_id is not None, f"cold refused: {res}"
    return validate(
        "signature.block",
        {
            "schema": "wwaa-poc/signature.block/1",
            "alg": SUITE_SLH_DSA_128S,
            "key_id": res.key_id,
            "sig": format_hex(res.signature),
            "ctx": mat.context,
        },
    )

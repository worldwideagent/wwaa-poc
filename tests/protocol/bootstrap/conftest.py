"""Session-scoped real signer, cold-device, and validator fixtures for BOOT tests.

Every cryptographic key and signature in this suite is real (liboqs SLH-DSA-128s,
SLH-DSA-128f, FrodoKEM-640-SHAKE). Signers and the simulated cold device run as
real daemon subprocesses listening on Unix sockets under ``/tmp`` with ``--pub-dir``.
No cryptography is mocked and no wall-clock assertions are made.
"""

from __future__ import annotations

import os
import signal
import subprocess
import sys
import time
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest
from wwaa_core.canonical import dumps, format_hex, loads_strict
from wwaa_core.crypto_pq import SUITE_SLH_DSA_128F, SUITE_SLH_DSA_128S
from wwaa_core.crypto_pq.secret import KeyPair, generate_sig_keypair
from wwaa_core.crypto_pq.secret import sign as pq_sign
from wwaa_core.mandates import make_key_record
from wwaa_core.types import validate
from wwaa_services.bootstrap import (
    build_acceptance_signing_material,
    load_seed,
    read_cold_device_public_record,
    write_actor_public_records,
    write_cold_acceptances_record,
    write_validator_public_record,
)
from wwaa_services.cold_device.client import ColdDeviceClient
from wwaa_services.isolated_signer.client import IsolatedSignerClient

REPO_ROOT = Path(__file__).resolve().parents[3]
SEED_PATH = REPO_ROOT / "deploy" / "seed" / "seed.v1.json"
PEERS_PATH = REPO_ROOT / "deploy" / "seed" / "peers.v1.json"
MANIFEST_PATH = REPO_ROOT / "deploy" / "services.manifest.json"
CAST_PATH = REPO_ROOT / "scenarios" / "fixtures" / "cast.json"
ACTS_PATH = REPO_ROOT / "scenarios" / "fixtures" / "acts.json"
GOLDEN_PATH = REPO_ROOT / "tests" / "fixtures" / "contract" / "golden_numbers.json"

SIGNER_NAMES: tuple[str, ...] = ("sam-signer", "nomad-signer", "alex-signer", "maya-signer")
COLD_OWNERS: tuple[str, ...] = ("sam", "alex", "maya", "acoustic-lab", "hvac-coop")
VALIDATOR_IDS: tuple[str, ...] = ("validator-1", "validator-2", "validator-3")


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


def collect_secret_material(keys_dirs: list[Path], extra_secret_bytes: list[bytes]) -> list[tuple[bytes, str]]:
    """Collect ``(raw_bytes, lower_hex)`` for every secret key across all holders."""
    secrets_list: list[tuple[bytes, str]] = []
    for kdir in keys_dirs:
        for key_file in sorted(kdir.glob("*.key")):
            doc = loads_strict(key_file.read_bytes(), reject_noncanonical=True)
            sk_hex = doc["secret_key"]
            secrets_list.append((bytes.fromhex(sk_hex), sk_hex.lower()))
    for raw_sk in extra_secret_bytes:
        secrets_list.append((raw_sk, raw_sk.hex().lower()))
    assert secrets_list, "expected at least one secret key to verify non-leakage"
    return secrets_list


def assert_no_secret_bytes(blob: bytes, secrets_list: list[tuple[bytes, str]]) -> None:
    """Assert no secret key (full or 32-byte slice, raw or hex) appears in ``blob``."""
    lowered_text = blob.decode("utf-8", errors="ignore").lower()
    for raw_sk, hex_sk in secrets_list:
        assert raw_sk not in blob, "raw secret key leaked into genesis!"
        assert hex_sk not in lowered_text, "hex secret key leaked into genesis!"
        assert raw_sk[:32] not in blob, "32-byte secret key prefix leaked into genesis!"
        assert hex_sk[:64] not in lowered_text, "64-char hex secret key prefix leaked into genesis!"


@dataclass
class SignerHandle:
    """Running isolated_signer daemon subprocess."""

    holder_id: str
    proc: subprocess.Popen[bytes]
    keys_dir: Path
    socket_dir: Path
    pub_dir: Path
    client: IsolatedSignerClient


@dataclass
class ColdHandle:
    """Running cold_device daemon subprocess."""

    proc: subprocess.Popen[bytes]
    keys_dir: Path
    socket_path: Path
    pub_dir: Path
    client: ColdDeviceClient


@dataclass
class ValidatorKeyBundle:
    """Real validator keypairs and their exported public directories."""

    suite_id: str
    keypairs: dict[str, KeyPair]
    key_records: dict[str, dict[str, Any]]
    pub_dirs: dict[str, Path]


@dataclass
class HolderCluster:
    """All real key holders started once per test session."""

    base_dir: Path
    signers: dict[str, SignerHandle]
    cold: ColdHandle
    validators_128s: ValidatorKeyBundle
    validators_128f: ValidatorKeyBundle
    redteam_keypair: KeyPair
    redteam_pub_dir: Path
    all_secrets: list[tuple[bytes, str]]

    def pub_dirs_128s(self, *, include_redteam: bool = False) -> list[Path]:
        """Return public directories for the production 128s validator set."""
        dirs = [h.pub_dir for h in self.signers.values()]
        dirs.append(self.cold.pub_dir)
        dirs.extend(self.validators_128s.pub_dirs.values())
        if include_redteam:
            dirs.append(self.redteam_pub_dir)
        return sorted(dirs, key=lambda p: p.name)

    def pub_dirs_128f(self, *, include_redteam: bool = False) -> list[Path]:
        """Return public directories for the labelled test-128f validator set."""
        dirs = [h.pub_dir for h in self.signers.values()]
        dirs.append(self.cold.pub_dir)
        dirs.extend(self.validators_128f.pub_dirs.values())
        if include_redteam:
            dirs.append(self.redteam_pub_dir)
        return sorted(dirs, key=lambda p: p.name)


@pytest.fixture(scope="session")
def holder_cluster(tmp_path_factory: pytest.TempPathFactory) -> Iterator[HolderCluster]:
    """Start 4 real signer daemons + 1 real cold-device daemon + generate real validator keys."""
    base = tmp_path_factory.mktemp("boot_cluster")
    uid_str = str(os.geteuid())
    env = dict(os.environ)
    procs: list[subprocess.Popen[bytes]] = []

    signers: dict[str, SignerHandle] = {}
    ready_pairs: list[tuple[Path, subprocess.Popen[bytes]]] = []

    try:
        # Genesis path does not exist yet at start-up, matching the real stack sequence.
        genesis_path_128s = base / "genesis_128s" / "genesis.json"

        # Launch all 4 real isolated signers in parallel with --genesis-path.
        for holder_id in SIGNER_NAMES:
            keys_dir = base / "keys" / holder_id
            sock_dir = base / "socks" / holder_id
            pub_dir = base / "pub" / holder_id
            ready_file = base / "ready" / f"{holder_id}.ready"
            keys_dir.mkdir(parents=True, exist_ok=True)
            sock_dir.mkdir(parents=True, exist_ok=True)
            pub_dir.mkdir(parents=True, exist_ok=True)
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
                "--genesis-path",
                str(genesis_path_128s),
                "--ready-file",
                str(ready_file),
            ]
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

        # Launch real simulated cold-device daemon in parallel.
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
        ready_pairs.append((cold_ready, cold_proc))
        cold_handle = ColdHandle(
            proc=cold_proc,
            keys_dir=cold_keys,
            socket_path=cold_sock,
            pub_dir=cold_pub,
            client=ColdDeviceClient(cold_sock),
        )

        # While daemons start, generate real 128s and 128f validator keys + redteam k-old.
        val_128s_kps: dict[str, KeyPair] = {}
        val_128s_recs: dict[str, dict[str, Any]] = {}
        val_128s_pubs: dict[str, Path] = {}
        for vid in VALIDATOR_IDS:
            kp = generate_sig_keypair(SUITE_SLH_DSA_128S)
            rec = make_key_record(SUITE_SLH_DSA_128S, kp.public_key)
            pdir = base / "pub_128s" / vid
            write_validator_public_record(pdir, vid, rec)
            val_128s_kps[vid] = kp
            val_128s_recs[vid] = rec
            val_128s_pubs[vid] = pdir

        val_128f_kps: dict[str, KeyPair] = {}
        val_128f_recs: dict[str, dict[str, Any]] = {}
        val_128f_pubs: dict[str, Path] = {}
        for vid in VALIDATOR_IDS:
            kp = generate_sig_keypair(SUITE_SLH_DSA_128F)
            rec = make_key_record(SUITE_SLH_DSA_128F, kp.public_key)
            pdir = base / "pub_128f" / vid
            write_validator_public_record(pdir, vid, rec)
            val_128f_kps[vid] = kp
            val_128f_recs[vid] = rec
            val_128f_pubs[vid] = pdir

        rt_kp = generate_sig_keypair(SUITE_SLH_DSA_128F)
        rt_pub = base / "pub_redteam" / "redteam-actor"
        write_actor_public_records(rt_pub, {"k-old": make_key_record(SUITE_SLH_DSA_128F, rt_kp.public_key)})

        for ready_file, proc in ready_pairs:
            _wait_for_ready(ready_file, proc)

        # Sign height-zero payee acceptances with the cold device's real 128s keys (Ruling 14)
        # so session fixtures exercise the live strict verification path by default.
        seed_cfg = load_seed(SEED_PATH)
        cold_pub_rec = read_cold_device_public_record(cold_pub)
        acc_materials = build_acceptance_signing_material(seed_cfg, cold_pub_rec)

        def _sign_acc(item: Any) -> tuple[str, dict[str, Any]]:
            key_doc = loads_strict(
                (cold_keys / f"cold_{item.account_id}.key").read_bytes(),
                reject_noncanonical=True,
            )
            sk = bytes.fromhex(key_doc["secret_key"])
            sig_bytes = pq_sign(SUITE_SLH_DSA_128S, sk, dumps(item.signed_context))
            sig_block = validate(
                "signature.block",
                {
                    "schema": "wwaa-poc/signature.block/1",
                    "alg": SUITE_SLH_DSA_128S,
                    "key_id": item.cold_root_key_id,
                    "sig": format_hex(sig_bytes),
                    "ctx": dict(item.signed_context),
                },
            )
            return (
                item.acceptance_id,
                {
                    "acceptance_id": item.acceptance_id,
                    "account_id": item.account_id,
                    "acceptance_digest": item.acceptance_digest,
                    "signature": sig_block,
                },
            )

        with ThreadPoolExecutor(max_workers=max(1, len(acc_materials))) as pool:
            signed_entries = dict(pool.map(_sign_acc, acc_materials))
        write_cold_acceptances_record(cold_pub, signed_entries)

        keys_dirs = [h.keys_dir for h in signers.values()] + [cold_handle.keys_dir]
        extra_sks = (
            [kp.secret_key for kp in val_128s_kps.values()]
            + [kp.secret_key for kp in val_128f_kps.values()]
            + [rt_kp.secret_key]
        )
        all_secrets = collect_secret_material(keys_dirs, extra_sks)

        yield HolderCluster(
            base_dir=base,
            signers=signers,
            cold=cold_handle,
            validators_128s=ValidatorKeyBundle(
                suite_id=SUITE_SLH_DSA_128S,
                keypairs=val_128s_kps,
                key_records=val_128s_recs,
                pub_dirs=val_128s_pubs,
            ),
            validators_128f=ValidatorKeyBundle(
                suite_id=SUITE_SLH_DSA_128F,
                keypairs=val_128f_kps,
                key_records=val_128f_recs,
                pub_dirs=val_128f_pubs,
            ),
            redteam_keypair=rt_kp,
            redteam_pub_dir=rt_pub,
            all_secrets=all_secrets,
        )
    finally:
        for proc in procs:
            _stop_proc(proc)


@pytest.fixture(scope="session")
def bootstrapped_genesis_128s(holder_cluster: HolderCluster) -> Path:
    """Run ``python -m wwaa_services.bootstrap`` once per session with production 128s validators."""
    out_dir = holder_cluster.base_dir / "genesis_128s"
    out_dir.mkdir(parents=True, exist_ok=True)
    pub_csv = ",".join(str(p) for p in holder_cluster.pub_dirs_128s())
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "wwaa_services.bootstrap",
            "--pub-dirs",
            pub_csv,
            "--seed",
            str(SEED_PATH),
            "--peers-file",
            str(PEERS_PATH),
            "--genesis-dir",
            str(out_dir),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"bootstrap failed: stdout={proc.stdout}\nstderr={proc.stderr}"
    return out_dir / "genesis.json"


@pytest.fixture(scope="session")
def bootstrapped_genesis_128f(holder_cluster: HolderCluster) -> Path:
    """Run ``python -m wwaa_services.bootstrap`` once per session with labelled test-128f validators."""
    out_dir = holder_cluster.base_dir / "genesis_128f"
    out_dir.mkdir(parents=True, exist_ok=True)
    pub_csv = ",".join(str(p) for p in holder_cluster.pub_dirs_128f(include_redteam=True))
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "wwaa_services.bootstrap",
            "--pub-dirs",
            pub_csv,
            "--seed",
            str(SEED_PATH),
            "--peers-file",
            str(PEERS_PATH),
            "--genesis-dir",
            str(out_dir),
            "--signing-profile",
            "test-128f",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"bootstrap failed: stdout={proc.stdout}\nstderr={proc.stderr}"
    return out_dir / "genesis.json"

"""Session-scoped real signer/cold-device fixtures and per-test two-node cluster for NODE tests.

Every cryptographic key, signature, and KEM operation in this test suite is real
(liboqs SLH-DSA-SHAKE-128f, SLH-DSA-SHAKE-128s, FrodoKEM-640-SHAKE, ChaCha20-Poly1305)
executing inside real ``isolated_signer`` and ``cold_device`` daemon subprocesses
listening on Unix sockets under ``/tmp``. No cryptography is mocked and no wall-clock
assertions are made.
"""

from __future__ import annotations

import copy
import os
import secrets
import shutil
import signal
import subprocess
import sys
import time
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx
import pytest
from wwaa_core.actions import ActionKind
from wwaa_core.canonical import dumps, format_hex, format_index, loads_strict
from wwaa_core.crypto_pq import SUITE_SLH_DSA_128F, SUITE_SLH_DSA_128S
from wwaa_core.crypto_pq.secret import KeyPair, generate_sig_keypair
from wwaa_core.crypto_pq.secret import sign as pq_sign
from wwaa_core.dst import FIXTURE_ASSET_ID, digest_text
from wwaa_core.mandates import make_key_record
from wwaa_core.types import record_digest, validate
from wwaa_ledger.quorum import SigningProfile
from wwaa_services.agent_node import (
    AgentNodeConfig,
    AgentNodeEngine,
    BindEndpoint,
    build_node_apps,
)
from wwaa_services.agent_node.api_contract import (
    ApprovalHandoff,
    AppSchemaRegisterRequest,
    AppSchemaRegisterResponse,
    AssetLimitView,
    BalancesResponse,
    BomDraftRequest,
    BomResponse,
    DraftDecisionResponse,
    DraftIntentRequest,
    EventFeedResponse,
    HoldsResponse,
    MandateRequestInput,
    MandateRequestResponse,
    OperationResponse,
    OperationsListResponse,
    PeersResponse,
    PinnedTermsResponse,
    PrincipalResponse,
    PromotionProposalRequest,
    PromotionProposalResponse,
    SealedCreateRequest,
    SealedCreateResponse,
    SealedOpenRequest,
    SealedOpenResponse,
    SpineQueryResponse,
    TermsDraftRequest,
)
from wwaa_services.agent_node.border_contract import BorderClient
from wwaa_services.agent_node.hooks_contract import NodeHooksClient
from wwaa_services.agent_node.mesh_contract import (
    InspectClient,
    OwnerClient,
)
from wwaa_services.bootstrap import (
    build_acceptance_signing_material,
    load_seed,
    read_cold_device_public_record,
    write_actor_public_records,
    write_cold_acceptances_record,
    write_validator_public_record,
)
from wwaa_services.bootstrap.genesis import load as load_genesis
from wwaa_services.cold_device.client import ColdDeviceClient
from wwaa_services.isolated_signer.client import IsolatedSignerClient
from wwaa_services.ledger_node.contract import (
    SequencerClient,
    SyncASGITransport,
    create_sequencer_app,
)
from wwaa_services.ledger_node.core import InProcessLedger
from wwaa_services.ledger_node.validator.keystore import ValidatorKeystore
from wwaa_services.owner_console.audit import OutcomeAuditLog
from wwaa_services.owner_console.config import OwnerConsoleConfig
from wwaa_services.owner_console.directory import GenesisDirectory
from wwaa_services.owner_console.service import OwnerConsoleService

from tests.protocol.node.fake_ledger import FakeLedgerSequencer, LocalApiError
from tests.stubnode.act1 import ACT1_DEFAULT_PROTOCOL_TERMS

REPO_ROOT = Path(__file__).resolve().parents[3]
SEED_PATH = REPO_ROOT / "deploy" / "seed" / "seed.v1.json"
PEERS_PATH = REPO_ROOT / "deploy" / "seed" / "peers.v1.json"

SIGNER_SPECS: tuple[tuple[str, str], ...] = (
    ("sam-signer", "sam"),
    ("nomad-signer", "sam"),
    ("alex-signer", "alex"),
    ("maya-signer", "maya"),
)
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


@dataclass
class SignerHandle:
    """Running real ``isolated_signer`` daemon subprocess."""

    holder_id: str
    owner_account_id: str
    proc: subprocess.Popen[bytes]
    keys_dir: Path
    socket_dir: Path
    pub_dir: Path
    cold_root_key_file: Path
    genesis_path: Path
    client: IsolatedSignerClient


@dataclass
class ColdHandle:
    """Running real ``cold_device`` daemon subprocess."""

    proc: subprocess.Popen[bytes]
    keys_dir: Path
    socket_path: Path
    pub_dir: Path
    client: ColdDeviceClient


@dataclass
class ValidatorBundle:
    """Real validator keypairs and exported public directories."""

    profile: SigningProfile
    keypairs: dict[str, KeyPair]
    pub_dirs: dict[str, Path]


@dataclass
class SessionCryptoCluster:
    """Session-scoped real key holders and bootstrapped genesis files."""

    base_dir: Path
    signers: dict[str, SignerHandle]
    cold: ColdHandle
    validators_128f: ValidatorBundle
    validators_128s: ValidatorBundle
    redteam_keypair: KeyPair
    redteam_pub_dir: Path
    genesis_128f_path: Path
    genesis_128s_path: Path
    inproc_validator_keys_dirs: dict[str, Path]
    genesis_inproc_128f_path: Path
    cached_alex_mandate: tuple[dict[str, Any], dict[str, Any]] | None = None
    cached_alex_inproc_mandate: tuple[dict[str, Any], dict[str, Any]] | None = None
    cached_sam_mandate: tuple[dict[str, Any], dict[str, Any]] | None = None
    cached_sam_inproc_mandate: tuple[dict[str, Any], dict[str, Any]] | None = None

    def spawn_signer_clone(self, holder_id: str, dest_dir: Path, *, new_log: bool = False) -> SignerHandle:
        """Clone an existing signer's 0600 keys into ``dest_dir`` and launch a fresh daemon.

        Used by tests that mutate durable signer state (such as policy-epoch bumps)
        without affecting the shared session-scoped signer daemons. With ``new_log`` the
        clone does not inherit the audit log, which names the signatures of other tests.
        """
        src = self.signers[holder_id]
        keys_dir = dest_dir / "keys"
        sock_dir = dest_dir / "socks"
        pub_dir = dest_dir / "pub"
        ready_file = dest_dir / "signer.ready"
        keys_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(keys_dir, 0o700)
        for item in src.keys_dir.iterdir():
            if item.is_file() and not (new_log and item.name == "audit.jsonl"):
                target = keys_dir / item.name
                shutil.copyfile(item, target)
                os.chmod(target, 0o600)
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
            str(os.geteuid()),
            "--account-id",
            src.owner_account_id,
            "--cold-root-key-file",
            str(src.cold_root_key_file),
            "--genesis-path",
            str(src.genesis_path),
            "--ready-file",
            str(ready_file),
        ]
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=dict(os.environ))
        _wait_for_ready(ready_file, proc)
        return SignerHandle(
            holder_id=f"{holder_id}-clone",
            owner_account_id=src.owner_account_id,
            proc=proc,
            keys_dir=keys_dir,
            socket_dir=sock_dir,
            pub_dir=pub_dir,
            cold_root_key_file=src.cold_root_key_file,
            genesis_path=src.genesis_path,
            client=IsolatedSignerClient(sock_dir),
        )


def _run_bootstrap(
    pub_dirs: list[Path],
    out_dir: Path,
    *,
    signing_profile: str,
) -> Path:
    out_dir.mkdir(parents=True, exist_ok=True)
    cmd = [
        sys.executable,
        "-m",
        "wwaa_services.bootstrap",
        "--pub-dirs",
        ",".join(str(p) for p in sorted(pub_dirs, key=lambda p: p.name)),
        "--seed",
        str(SEED_PATH),
        "--peers-file",
        str(PEERS_PATH),
        "--genesis-dir",
        str(out_dir),
    ]
    if signing_profile != "production-128s":
        cmd.extend(["--signing-profile", signing_profile])
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    assert proc.returncode == 0, f"bootstrap failed: stdout={proc.stdout}\nstderr={proc.stderr}"
    return out_dir / "genesis.json"


@pytest.fixture(scope="session")
def crypto_cluster(tmp_path_factory: pytest.TempPathFactory) -> Iterator[SessionCryptoCluster]:
    """Start real cold-device and isolated-signer daemons once per test session."""
    base = tmp_path_factory.mktemp("node_crypto")
    uid_str = str(os.geteuid())
    env = dict(os.environ)
    procs: list[subprocess.Popen[bytes]] = []

    try:
        # 1. Start the real cold-device daemon first so we can export pinned cold-root public keys.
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
        _wait_for_ready(cold_ready, cold_proc)
        cold_client = ColdDeviceClient(cold_sock)
        cold_handle = ColdHandle(
            proc=cold_proc,
            keys_dir=cold_keys,
            socket_path=cold_sock,
            pub_dir=cold_pub,
            client=cold_client,
        )

        # Write one pinned cold-root public key JSON file per owner for isolated signers.
        cold_key_files: dict[str, Path] = {}
        cold_pins_dir = base / "cold_pins"
        cold_pins_dir.mkdir(parents=True, exist_ok=True)
        for owner in ("sam", "alex", "maya"):
            pub_res = cold_client.get_public(account_id=owner)
            assert pub_res.public_key is not None
            key_rec = make_key_record(SUITE_SLH_DSA_128S, pub_res.public_key)
            kfile = cold_pins_dir / f"{owner}.json"
            kfile.write_bytes(dumps(key_rec))
            cold_key_files[owner] = kfile

        # 2. Launch all 4 isolated signers in parallel with their pinned cold-root key and genesis path
        # (isolated_signer lazily loads ledger_issuer & delegate_bindings from genesis_128f once written).
        signer_genesis_path = base / "genesis_128f" / "genesis.json"
        signers: dict[str, SignerHandle] = {}
        ready_pairs: list[tuple[Path, subprocess.Popen[bytes]]] = []
        for holder_id, owner_id in SIGNER_SPECS:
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
                "--account-id",
                owner_id,
                "--cold-root-key-file",
                str(cold_key_files[owner_id]),
                "--genesis-path",
                str(signer_genesis_path),
                "--ready-file",
                str(ready_file),
            ]
            proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
            procs.append(proc)
            ready_pairs.append((ready_file, proc))
            signers[holder_id] = SignerHandle(
                holder_id=holder_id,
                owner_account_id=owner_id,
                proc=proc,
                keys_dir=keys_dir,
                socket_dir=sock_dir,
                pub_dir=pub_dir,
                cold_root_key_file=cold_key_files[owner_id],
                genesis_path=signer_genesis_path,
                client=IsolatedSignerClient(sock_dir),
            )

        # 3. Generate real validator keys (both 128f and 128s) + redteam actor key while signers boot.
        val_128f_kps: dict[str, KeyPair] = {}
        val_128f_pubs: dict[str, Path] = {}
        for vid in VALIDATOR_IDS:
            kp = generate_sig_keypair(SUITE_SLH_DSA_128F)
            rec = make_key_record(SUITE_SLH_DSA_128F, kp.public_key)
            pdir = base / "pub_128f" / vid
            write_validator_public_record(pdir, vid, rec)
            val_128f_kps[vid] = kp
            val_128f_pubs[vid] = pdir

        val_128s_kps: dict[str, KeyPair] = {}
        val_128s_pubs: dict[str, Path] = {}
        for vid in VALIDATOR_IDS:
            kp = generate_sig_keypair(SUITE_SLH_DSA_128S)
            rec = make_key_record(SUITE_SLH_DSA_128S, kp.public_key)
            pdir = base / "pub_128s" / vid
            write_validator_public_record(pdir, vid, rec)
            val_128s_kps[vid] = kp
            val_128s_pubs[vid] = pdir

        # 3b. Pre-create ValidatorKeystore dirs for real InProcessLedger (fast reuse across tests).
        inproc_val_keys: dict[str, Path] = {}
        inproc_val_pubs: dict[str, Path] = {}
        for vid in VALIDATOR_IDS:
            kdir = base / "inproc_val_keys" / vid
            pdir = base / "inproc_val_pubs" / vid
            ValidatorKeystore(
                validator_id=vid,
                keys_dir=kdir,
                pub_dir=pdir,
                signing_profile=SigningProfile.TEST_128F,
            )
            inproc_val_keys[vid] = kdir
            inproc_val_pubs[vid] = pdir

        rt_kp = generate_sig_keypair(SUITE_SLH_DSA_128F)
        rt_pub = base / "pub_redteam" / "redteam-actor"
        write_actor_public_records(rt_pub, {"k_old": make_key_record(SUITE_SLH_DSA_128F, rt_kp.public_key)})

        for ready_file, proc in ready_pairs:
            _wait_for_ready(ready_file, proc)

        # 3c. Sign height-zero payee acceptances with real 128s cold-device keys (Ruling 14 / BOOT r2).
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

        # 4. Run real bootstrap to generate immutable genesis records.
        common_pubs = [h.pub_dir for h in signers.values()] + [cold_handle.pub_dir, rt_pub]
        genesis_128f = _run_bootstrap(
            common_pubs + list(val_128f_pubs.values()),
            base / "genesis_128f",
            signing_profile="test-128f",
        )
        genesis_128s = _run_bootstrap(
            common_pubs + list(val_128s_pubs.values()),
            base / "genesis_128s",
            signing_profile="production-128s",
        )
        genesis_inproc_128f = _run_bootstrap(
            common_pubs + list(inproc_val_pubs.values()),
            base / "genesis_inproc_128f",
            signing_profile="test-128f",
        )

        yield SessionCryptoCluster(
            base_dir=base,
            signers=signers,
            cold=cold_handle,
            validators_128f=ValidatorBundle(SigningProfile.TEST_128F, val_128f_kps, val_128f_pubs),
            validators_128s=ValidatorBundle(SigningProfile.PRODUCTION_128S, val_128s_kps, val_128s_pubs),
            redteam_keypair=rt_kp,
            redteam_pub_dir=rt_pub,
            genesis_128f_path=genesis_128f,
            genesis_128s_path=genesis_128s,
            inproc_validator_keys_dirs=inproc_val_keys,
            genesis_inproc_128f_path=genesis_inproc_128f,
        )
    finally:
        for proc in procs:
            _stop_proc(proc)


class LocalApiClient:
    """Typed HTTP client for the Local Agent API (``api_contract``) inside ``protocol-test``."""

    def __init__(self, *, base_url: str, token: str, transport: httpx.BaseTransport) -> None:
        self._http = httpx.Client(
            base_url=base_url,
            transport=transport,
            headers={"Authorization": f"Bearer {token}"},
        )
        self.last_headers: httpx.Headers | None = None

    def _req(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        json_body: Any = None,
        idempotency_key: str | None = None,
    ) -> Any:
        headers: dict[str, str] = {}
        if idempotency_key is not None:
            headers["Idempotency-Key"] = idempotency_key
        resp = self._http.request(method, path, params=params, json=json_body, headers=headers)
        self.last_headers = resp.headers
        if resp.status_code >= 400:
            try:
                body: dict[str, Any] | str = resp.json()
            except ValueError:
                body = resp.text
            raise LocalApiError(resp.status_code, body)
        return resp.json()

    def get_principal(self) -> PrincipalResponse:
        return PrincipalResponse.model_validate(self._req("GET", "/agent/v1/principal"))

    def list_peers(self) -> PeersResponse:
        return PeersResponse.model_validate(self._req("GET", "/agent/v1/peers"))

    def request_mandate(
        self, body: MandateRequestInput, *, idempotency_key: str
    ) -> MandateRequestResponse:
        return MandateRequestResponse.model_validate(
            self._req(
                "POST",
                "/agent/v1/mandate-requests",
                json_body=body.model_dump(mode="json"),
                idempotency_key=idempotency_key,
            )
        )

    def get_approval(self, approval_request_digest: str) -> ApprovalHandoff:
        return ApprovalHandoff.model_validate(
            self._req("GET", f"/agent/v1/approvals/{approval_request_digest}")
        )

    def register_app_schema(
        self, body: AppSchemaRegisterRequest, *, idempotency_key: str
    ) -> AppSchemaRegisterResponse:
        return AppSchemaRegisterResponse.model_validate(
            self._req(
                "POST",
                "/agent/v1/app-schemas",
                json_body=body.model_dump(mode="json"),
                idempotency_key=idempotency_key,
            )
        )

    def registered_act1_terms(self) -> dict[str, Any]:
        """Replace the offline recording's example digests with this node's registrations."""
        def register(kind: str, ref: str) -> str:
            return self.register_app_schema(
                AppSchemaRegisterRequest(schema_document={"kind": kind, "id": ref}),
                idempotency_key=f"act1-{kind}-{ref}",
            ).app_schema_cid

        protocol = copy.deepcopy(ACT1_DEFAULT_PROTOCOL_TERMS)
        for line in protocol["holds"]:
            line["release_rule_digest"] = register("release_rule", line["hold_id"])
        protocol["completion_predicate_digest"] = register("completion_predicate", "checkout")
        protocol["dispute_policy_digest"] = register("dispute_policy", "stay")
        return protocol

    def submit_terms_draft(
        self, body: TermsDraftRequest, *, idempotency_key: str
    ) -> PinnedTermsResponse:
        return PinnedTermsResponse.model_validate(
            self._req(
                "POST",
                "/agent/v1/terms-drafts",
                json_body=body.model_dump(mode="json"),
                idempotency_key=idempotency_key,
            )
        )

    def get_terms(self, term_cid: str) -> PinnedTermsResponse:
        return PinnedTermsResponse.model_validate(self._req("GET", f"/agent/v1/terms/{term_cid}"))

    def submit_draft(
        self, body: DraftIntentRequest, *, idempotency_key: str
    ) -> DraftDecisionResponse:
        return DraftDecisionResponse.model_validate(
            self._req(
                "POST",
                "/agent/v1/drafts",
                json_body=body.model_dump(mode="json"),
                idempotency_key=idempotency_key,
            )
        )

    def evaluate_draft(self, body: DraftIntentRequest) -> DraftDecisionResponse:
        return DraftDecisionResponse.model_validate(
            self._req("POST", "/agent/v1/drafts/evaluate", json_body=body.model_dump(mode="json"))
        )

    def list_operations(self, *, limit: int = 50) -> OperationsListResponse:
        return OperationsListResponse.model_validate(
            self._req("GET", "/agent/v1/operations", params={"limit": limit})
        )

    def get_operation(self, operation_id: str) -> OperationResponse:
        return OperationResponse.model_validate(
            self._req("GET", f"/agent/v1/operations/{operation_id}")
        )

    def reconcile_operation(
        self, operation_id: str, *, idempotency_key: str
    ) -> OperationResponse:
        return OperationResponse.model_validate(
            self._req(
                "POST",
                f"/agent/v1/operations/{operation_id}/reconcile",
                json_body={},
                idempotency_key=idempotency_key,
            )
        )

    def get_events(
        self,
        *,
        cursor: str | None = None,
        wait_ms: int = 0,
        limit: int = 50,
        kinds: list[str] | None = None,
    ) -> EventFeedResponse:
        params: dict[str, Any] = {"wait_ms": wait_ms, "limit": limit}
        if cursor is not None:
            params["cursor"] = cursor
        if kinds:
            params["kinds"] = ",".join(kinds)
        return EventFeedResponse.model_validate(self._req("GET", "/agent/v1/events", params=params))

    def get_balances(self) -> BalancesResponse:
        return BalancesResponse.model_validate(self._req("GET", "/agent/v1/balances"))

    def list_holds(self) -> HoldsResponse:
        return HoldsResponse.model_validate(self._req("GET", "/agent/v1/holds"))

    def query_memory(
        self, *, memory_class: str | None = None, object_id: str | None = None, limit: int = 50
    ) -> SpineQueryResponse:
        params: dict[str, Any] = {"limit": limit}
        if memory_class is not None:
            params["spine_class"] = memory_class
        if object_id is not None:
            params["object_id"] = object_id
        return SpineQueryResponse.model_validate(
            self._req("GET", "/agent/v1/spine/query", params=params)
        )

    def propose_promotion(
        self, body: PromotionProposalRequest, *, idempotency_key: str
    ) -> PromotionProposalResponse:
        return PromotionProposalResponse.model_validate(
            self._req(
                "POST",
                "/agent/v1/spine/promotion-proposals",
                json_body=body.model_dump(mode="json"),
                idempotency_key=idempotency_key,
            )
        )

    def submit_bom_draft(self, body: BomDraftRequest, *, idempotency_key: str) -> BomResponse:
        return BomResponse.model_validate(
            self._req(
                "POST",
                "/agent/v1/spine/bom-drafts",
                json_body=body.model_dump(mode="json"),
                idempotency_key=idempotency_key,
            )
        )

    def get_bom(self, bom_digest: str) -> BomResponse:
        return BomResponse.model_validate(self._req("GET", f"/agent/v1/spine/boms/{bom_digest}"))

    def create_sealed(
        self, body: SealedCreateRequest, *, idempotency_key: str
    ) -> SealedCreateResponse:
        return SealedCreateResponse.model_validate(
            self._req(
                "POST",
                "/agent/v1/sealed",
                json_body=body.model_dump(mode="json"),
                idempotency_key=idempotency_key,
            )
        )

    def open_sealed(
        self, sealed_id: str, *, purpose: str, idempotency_key: str
    ) -> SealedOpenResponse:
        body = SealedOpenRequest(purpose=purpose)
        return SealedOpenResponse.model_validate(
            self._req(
                "POST",
                f"/agent/v1/sealed/{sealed_id}/open",
                json_body=body.model_dump(mode="json"),
                idempotency_key=idempotency_key,
            )
        )

    def close(self) -> None:
        self._http.close()


@dataclass
class NodeHandle:
    """One running in-process agent node (engine, three FastAPI apps, API/mesh/hooks clients)."""

    account_id: str
    node_id: str
    config: AgentNodeConfig
    engine: AgentNodeEngine
    api_app: Any
    mesh_app: Any
    hooks_app: Any
    app_token: str
    hooks_token: str
    mesh_transport: SyncASGITransport
    app_client: LocalApiClient
    border_client: BorderClient
    owner_client: OwnerClient
    inspect_client: InspectClient
    hooks_client: NodeHooksClient
    signer_client: IsolatedSignerClient

    def signer_stats(self) -> dict[str, Any]:
        """Fetch live delegate-socket counters from the real isolated signer daemon."""
        res = self.signer_client.get_stats("delegate", account_id=self.account_id)
        assert res.stats is not None
        return dict(res.stats)

    def adjudicator_stats(self) -> dict[str, Any]:
        """Fetch live adjudicator-socket counters from the real isolated signer daemon."""
        res = self.signer_client.get_stats("adjudicator", account_id=self.account_id)
        assert res.stats is not None
        return dict(res.stats)

    def delegate_sign_count(self) -> int:
        """Exact count of ``SIGN_WWAP_ENVELOPE`` signatures issued on ``delegate.sock``."""
        return int(self.signer_stats().get("ops", {}).get("SIGN_WWAP_ENVELOPE", 0))

    def adjudicator_sign_count(self) -> int:
        """Exact count of ``SIGN_SPINE_DECISION`` signatures issued on ``adjudicator.sock``."""
        return int(self.adjudicator_stats().get("ops", {}).get("SIGN_SPINE_DECISION", 0))

    def close(self) -> None:
        self.app_client.close()
        self.border_client.close()
        self.owner_client.close()
        self.inspect_client.close()
        self.hooks_client.close()
        self.engine.close()


class NodeTestCluster:
    """Two real agent nodes (``sam`` and ``alex``) wired to one in-process ledger via ASGI transports.

    When ``use_real_ledger=True``, uses the real ``InProcessLedger`` assembly
    (one keyless ``SequencerService`` + three real ``ValidatorService`` replicas).
    When ``use_real_ledger=False``, uses ``FakeLedgerSequencer`` (which supports
    configurable fault injection for REJECTED, ACCEPTED-non-final, drop-after-apply,
    and forged/regressed checkpoints).
    """

    def __init__(
        self,
        *,
        tmp_path: Path,
        crypto: SessionCryptoCluster,
        signing_profile: SigningProfile = SigningProfile.TEST_128F,
        demo_hooks: bool = True,
        defer_settle_checkpoint: bool = False,
        sam_signer_override: SignerHandle | None = None,
        alex_signer_override: SignerHandle | None = None,
        use_real_ledger: bool = False,
        shared_inproc_ledger: InProcessLedger | None = None,
        ledger_wait_ms: int | None = None,
    ) -> None:
        self.tmp_path = tmp_path
        self.crypto = crypto
        self.signing_profile = signing_profile
        self.use_real_ledger = use_real_ledger or (shared_inproc_ledger is not None)
        self.demo_hooks = demo_hooks
        self.ledger_wait_ms = ledger_wait_ms
        self.inproc_ledger: InProcessLedger | None = None
        self._owns_inproc_ledger = False
        self.ledger_backend: Any = None

        if shared_inproc_ledger is not None:
            self.genesis_path = crypto.genesis_inproc_128f_path
            self.genesis = shared_inproc_ledger.genesis
            self.inproc_ledger = shared_inproc_ledger
            self._owns_inproc_ledger = False
            self.ledger_app = shared_inproc_ledger.sequencer_app
            self._ledger_transport = SyncASGITransport(self.ledger_app)
            self.ledger_client = shared_inproc_ledger.client
        elif use_real_ledger:
            assert signing_profile is SigningProfile.TEST_128F
            self.genesis_path = crypto.genesis_inproc_128f_path
            self.genesis = load_genesis(self.genesis_path)
            self.inproc_ledger = InProcessLedger(
                genesis=self.genesis,
                validator_keys_dirs=crypto.inproc_validator_keys_dirs,
                signing_profile=SigningProfile.TEST_128F,
                demo_hooks=True,
                base_dir=tmp_path / "inproc_ledger",
            )
            self.inproc_ledger.start()
            self._owns_inproc_ledger = True
            self.ledger_app = self.inproc_ledger.sequencer_app
            self._ledger_transport = SyncASGITransport(self.ledger_app)
            self.ledger_client = self.inproc_ledger.client
        else:
            self.genesis_path = (
                crypto.genesis_128s_path
                if signing_profile is SigningProfile.PRODUCTION_128S
                else crypto.genesis_128f_path
            )
            self.genesis = load_genesis(self.genesis_path)
            val_bundle = (
                crypto.validators_128s
                if signing_profile is SigningProfile.PRODUCTION_128S
                else crypto.validators_128f
            )
            self.ledger_backend = FakeLedgerSequencer(
                db_path=tmp_path / "ledger.sqlite3",
                genesis=self.genesis,
                validator_keypairs=val_bundle.keypairs,
                signing_profile=signing_profile,
                defer_settle_checkpoint=defer_settle_checkpoint,
            )
            self.ledger_app = create_sequencer_app(self.ledger_backend)
            self._ledger_transport = SyncASGITransport(self.ledger_app)
            self.ledger_client = SequencerClient(
                base_url="http://ledger-sequencer:7200",
                transport=self._ledger_transport,
            )

        self.sam_signer = sam_signer_override or crypto.signers["sam-signer"]
        self.alex_signer = alex_signer_override or crypto.signers["alex-signer"]
        self.hooks_token = f"hooks-tok-{secrets.token_hex(12)}"

        self.sam = self._build_node(
            account_id="sam",
            node_id="sam-node",
            runtime_id="sam",
            signer=self.sam_signer,
            demo_hooks=demo_hooks,
        )
        self.alex = self._build_node(
            account_id="alex",
            node_id="alex-node",
            runtime_id="alex",
            signer=self.alex_signer,
            demo_hooks=demo_hooks,
        )

        self._wire_peers()
        self._console_seq = 0

    def _wire_peers(self) -> None:
        self.sam.engine.register_peer(
            account_id="alex",
            node_id="alex-node",
            base_url="http://alex-node:7000",
            transport=self.alex.mesh_transport,
        )
        self.alex.engine.register_peer(
            account_id="sam",
            node_id="sam-node",
            base_url="http://sam-node:7000",
            transport=self.sam.mesh_transport,
        )

    def restart_node(self, which: str) -> NodeHandle:
        """Close and restart ``sam`` or ``alex`` on the exact same durable ``data_dir``."""
        if which == "sam":
            self.sam.close()
            self.sam = self._build_node(
                account_id="sam",
                node_id="sam-node",
                runtime_id="sam",
                signer=self.sam_signer,
                demo_hooks=self.demo_hooks,
            )
            self._wire_peers()
            return self.sam
        if which == "alex":
            self.alex.close()
            self.alex = self._build_node(
                account_id="alex",
                node_id="alex-node",
                runtime_id="alex",
                signer=self.alex_signer,
                demo_hooks=self.demo_hooks,
            )
            self._wire_peers()
            return self.alex
        raise ValueError(f"unknown node {which!r}")

    def build_owner_console(self, *, with_sequencer: bool = True) -> OwnerConsoleService:
        """Build a real ``OwnerConsoleService`` wired to both nodes and the real cold device."""
        self._console_seq += 1
        audit_dir = self.tmp_path / f"owner-console-{self._console_seq}"
        audit_dir.mkdir(parents=True, exist_ok=True)
        cfg = OwnerConsoleConfig(
            cold_socket=self.crypto.cold.socket_path,
            genesis_file=self.genesis_path,
            data_dir=audit_dir,
            ledger_url="http://ledger-sequencer:7200" if with_sequencer else None,
            max_status_age=24,
        )
        directory = GenesisDirectory.from_genesis(self.genesis, source_path=self.genesis_path)
        audit_log = OutcomeAuditLog(audit_dir / "outcomes.jsonl")
        seq_client = (
            SequencerClient(
                base_url="http://ledger-sequencer:7200",
                transport=self._ledger_transport,
            )
            if with_sequencer
            else None
        )
        return OwnerConsoleService(
            config=cfg,
            directory=directory,
            audit_log=audit_log,
            cold_client=self.crypto.cold.client,
            owner_clients={
                "sam-node": self.sam.owner_client,
                "alex-node": self.alex.owner_client,
            },
            sequencer_client=seq_client,
            logical_clock_provider=(
                None if with_sequencer else lambda: int(self.ledger_client.get_healthz().current_epoch)
            ),
        )

    def approve_via_owner_console(
        self,
        node: NodeHandle,
        approval_request_digest: str,
        *,
        approval_code: str | None = None,
        with_sequencer: bool = True,
    ) -> Any:
        """Complete an owner approval through the real ``OwnerConsoleService`` (no hand-built sigs)."""
        if approval_code is None:
            approval_code = f"APPROVE-{secrets.token_hex(8)}"
        console = self.build_owner_console(with_sequencer=with_sequencer)
        try:
            verified_card = console.fetch_verified_card(
                approval_request_digest,
                expected_owner=node.account_id,
            )
            return console.approve_request(
                approval_request_digest=approval_request_digest,
                approval_code=approval_code,
                verified_card=verified_card,
            )
        finally:
            if console.sequencer_client is not None:
                console.sequencer_client.close()

    def _build_node(
        self,
        *,
        account_id: str,
        node_id: str,
        runtime_id: str,
        signer: SignerHandle,
        demo_hooks: bool,
    ) -> NodeHandle:
        data_dir = self.tmp_path / f"{node_id}-data"
        token_file = self.tmp_path / f"{node_id}-tokens" / "app.token"
        cfg_kwargs: dict[str, Any] = {
            "runtime_id": runtime_id,
            "node_id": node_id,
            "account_id": account_id,
            "app_id": f"{runtime_id}-app",
            "genesis_path": self.genesis_path,
            "data_dir": data_dir,
            "signer_sock_dir": signer.socket_dir,
            "ledger_url": "http://ledger-sequencer:7200",
            "console_origin": "http://owner.localhost:8088",
            "api_bind": BindEndpoint("127.0.0.1", 7100),
            "border_bind": BindEndpoint("127.0.0.1", 7000),
            "hooks_bind": BindEndpoint("127.0.0.1", 7900),
            "app_token_file": token_file,
            "demo_hooks_enabled": demo_hooks,
            "hooks_token": self.hooks_token,
            "max_status_age": 24,
        }
        if self.ledger_wait_ms is not None:
            cfg_kwargs["ledger_wait_ms"] = self.ledger_wait_ms
        cfg = AgentNodeConfig(**cfg_kwargs)
        ledger_client = SequencerClient(
            base_url="http://ledger-sequencer:7200",
            transport=self._ledger_transport,
        )
        engine = AgentNodeEngine(
            config=cfg,
            genesis=self.genesis,
            ledger_client=ledger_client,
            signer_client=signer.client,
        )
        apps = build_node_apps(engine)
        api_app, mesh_app, hooks_app = apps.api_app, apps.mesh_app, apps.hooks_app
        api_transport = SyncASGITransport(api_app)
        mesh_transport = SyncASGITransport(mesh_app)
        hooks_transport = SyncASGITransport(hooks_app)

        app_client = LocalApiClient(
            base_url=f"http://{node_id}:7100",
            token=engine.app_token,
            transport=api_transport,
        )
        border_client = BorderClient(
            base_url=f"http://{node_id}:7000",
            transport=mesh_transport,
        )
        owner_client = OwnerClient(
            base_url=f"http://{node_id}:7000",
            transport=mesh_transport,
        )
        inspect_client = InspectClient(
            base_url=f"http://{node_id}:7000",
            transport=mesh_transport,
        )
        hooks_client = NodeHooksClient(
            base_url=f"http://{node_id}:7900",
            token=self.hooks_token,
            transport=hooks_transport,
        )
        return NodeHandle(
            account_id=account_id,
            node_id=node_id,
            config=cfg,
            engine=engine,
            api_app=api_app,
            mesh_app=mesh_app,
            hooks_app=hooks_app,
            app_token=engine.app_token,
            hooks_token=self.hooks_token,
            mesh_transport=mesh_transport,
            app_client=app_client,
            border_client=border_client,
            owner_client=owner_client,
            inspect_client=inspect_client,
            hooks_client=hooks_client,
            signer_client=signer.client,
        )

    def approve_on_console(
        self,
        node: NodeHandle,
        approval_request_digest: str,
        *,
        approval_code: str | None = None,
    ) -> Any:
        """Complete an owner approval via the real ``OwnerConsoleService`` (no hand-built sigs)."""
        return self.approve_via_owner_console(
            node,
            approval_request_digest,
            approval_code=approval_code,
            with_sequencer=True,
        )

    def _assert_mandate_registered_final(self, node: NodeHandle, mandate_digest: str) -> None:
        """Assert the node registered the mandate with the real ledger on FINAL (Ruling 18 + Ruling 21)."""
        rows = [
            m
            for m in node.engine.store.list_mandates(active_only=True)
            if m["mandate_digest"] == mandate_digest
        ]
        assert rows, f"mandate {mandate_digest} missing from {node.account_id} store"
        row = rows[-1]
        assert row["ledger_registered"] is True and row["ledger_registration_status"] == "FINAL", (
            f"real ledger did not finalize auth.mandate registration for {node.account_id}: "
            f"registered={row['ledger_registered']!r}, "
            f"status={row['ledger_registration_status']!r}, "
            f"reasons={row.get('ledger_registration_reasons')!r}"
        )

    def ensure_alex_provider_mandate(self) -> None:
        """Provision Alex's provider mandate (signed once per session on real cold device)."""
        cache_attr = "cached_alex_inproc_mandate" if self.use_real_ledger else "cached_alex_mandate"
        cached = getattr(self.crypto, cache_attr)
        if cached is not None:
            m_body, m_sig = cached
            m_digest = digest_text(record_digest("auth.mandate", m_body))
            epoch = int(self.ledger_client.get_healthz().current_epoch)
            if self.use_real_ledger:
                # Register the cached cold-root-signed mandate with THIS test's ledger via ApprovalManager.
                self.alex.engine.approvals._apply_verified_mandate(
                    dict(m_body), dict(m_sig), m_digest, epoch
                )
                self._assert_mandate_registered_final(self.alex, m_digest)
                return
            self.alex.engine.store.save_mandate(
                mandate_digest=m_digest,
                mandate_id=m_body["mandate_id"],
                parent_digest=m_body["attenuation"]["parent_mandate_digest"],
                body=m_body,
                signature=m_sig,
                epoch=epoch,
                active=True,
                ledger_registered=True,
                ledger_registration_status="FINAL",
            )
            self.ledger_backend.registered_mandates[m_digest] = dict(m_body)
            return

        req = self.alex.app_client.request_mandate(
            MandateRequestInput(
                allowed_actions=[
                    ActionKind.PUBLISH,
                    ActionKind.QUOTE_OFFER,
                    ActionKind.DELIVER_SEALED,
                    ActionKind.OBSERVE,
                    ActionKind.HOLD_RELEASE,
                    ActionKind.DISCOVER,
                ],
                recipient_rules=["sam", "alex"],
                purpose_rules=[
                    "openstay:discover",
                    "openstay:quote",
                    "openstay:book",
                    "openstay:checkout",
                    "openstay:checkin_code",
                    "protocol:sealed_delivery",
                ],
                data_scope=[
                    "openstay:region_coarse",
                    "openstay:terms_summary",
                    "protocol:sealed_delivery",
                ],
                per_asset_limits=[AssetLimitView(asset_id=FIXTURE_ASSET_ID, max_amount="1000000000")],
                fee_limits=[],
                window_epochs="240",
                expires_at="240",
            ),
            idempotency_key="alex-provider-mandate-setup",
        )
        self.approve_via_owner_console(self.alex, req.approval.approval_request_digest)
        saved = self.alex.engine.store.list_mandates(active_only=True)
        assert saved
        if self.use_real_ledger:
            self._assert_mandate_registered_final(self.alex, saved[-1]["mandate_digest"])
        setattr(self.crypto, cache_attr, (saved[-1]["body"], saved[-1]["signature"]))

    def ensure_sam_buyer_mandate(self) -> str:
        """Provision Sam's standard buyer mandate via the real OwnerConsoleService (cached per session)."""
        cache_attr = "cached_sam_inproc_mandate" if self.use_real_ledger else "cached_sam_mandate"
        cached = getattr(self.crypto, cache_attr)
        if cached is not None:
            m_body, m_sig = cached
            m_digest = digest_text(record_digest("auth.mandate", m_body))
            epoch = int(self.ledger_client.get_healthz().current_epoch)
            if self.use_real_ledger:
                # Register the cached cold-root-signed mandate with THIS test's ledger via ApprovalManager.
                self.sam.engine.approvals._apply_verified_mandate(
                    dict(m_body), dict(m_sig), m_digest, epoch
                )
                self._assert_mandate_registered_final(self.sam, m_digest)
                return str(m_body["mandate_id"])
            self.sam.engine.store.save_mandate(
                mandate_digest=m_digest,
                mandate_id=m_body["mandate_id"],
                parent_digest=m_body["attenuation"]["parent_mandate_digest"],
                body=m_body,
                signature=m_sig,
                epoch=epoch,
                active=True,
                ledger_registered=True,
                ledger_registration_status="FINAL",
            )
            self.ledger_backend.registered_mandates[m_digest] = dict(m_body)
            rev = self.sam.engine.memory.spine.capture(
                m_body["mandate_id"],
                {
                    "mandate_id": m_body["mandate_id"],
                    "mandate_digest": m_digest,
                    "budget_authority_id": m_body["budget_authority_id"],
                    "expires_at": m_body["expires_at"],
                },
                capabilities=("ingest",),
                author_principal="sam",
                purpose="protocol:mandate",
                compartment="PRIVATE",
                valid_from=format_index(epoch),
            )
            self.sam.engine.store.set_meta(f"mandate_rev:{m_body['mandate_id']}", rev.revision_id)
            return str(m_body["mandate_id"])

        req = self.sam.app_client.request_mandate(
            MandateRequestInput(
                allowed_actions=[
                    ActionKind.DISCOVER,
                    ActionKind.QUOTE_ACCEPT,
                    ActionKind.PAY_HOLD,
                    ActionKind.OBSERVE,
                    ActionKind.HOLD_RELEASE,
                ],
                recipient_rules=["alex"],
                purpose_rules=[
                    "openstay:discover",
                    "openstay:quote",
                    "openstay:book",
                    "openstay:checkout",
                    "openstay:checkin_code",
                ],
                data_scope=["openstay:region_coarse", "openstay:terms_summary"],
                per_asset_limits=[AssetLimitView(asset_id=FIXTURE_ASSET_ID, max_amount="600000000")],
                fee_limits=[],
                window_epochs="240",
                expires_at="240",
            ),
            idempotency_key=f"sam-buyer-mandate-{secrets.token_hex(6)}",
        )
        self.approve_via_owner_console(self.sam, req.approval.approval_request_digest)
        saved = self.sam.engine.store.list_mandates(active_only=True)
        assert saved
        if self.use_real_ledger:
            self._assert_mandate_registered_final(self.sam, saved[-1]["mandate_digest"])
        setattr(self.crypto, cache_attr, (saved[-1]["body"], saved[-1]["signature"]))
        return str(saved[-1]["body"]["mandate_id"])

    def advance_clock(self, hours: int) -> int:
        """Advance logical ledger clock and synchronize both nodes."""
        if self.inproc_ledger is not None:
            from wwaa_services.agent_node.hooks_contract import ClockAdvanceRequest

            assert self.inproc_ledger.hooks_client is not None
            resp = self.inproc_ledger.hooks_client.advance_clock(
                ClockAdvanceRequest(hours=str(hours)),
                idempotency_key=f"clock-{secrets.token_hex(8)}",
            )
            new_epoch = int(resp.new_epoch)
        else:
            new_epoch = self.ledger_backend.advance_clock(hours)
        self.sam.engine.status.sync_holds_and_clock()
        self.alex.engine.status.sync_holds_and_clock()
        return new_epoch

    def cold_root_signatures(self, account_id: str = "sam") -> int:
        """Return the real cold-device signature count for ``account_id``."""
        res = self.crypto.cold.client.get_stats(account_id=account_id)
        assert res.stats is not None
        per_owner = res.stats.get("signatures_by_owner") or {}
        if account_id in per_owner:
            return int(per_owner[account_id])
        return int(res.stats.get("signed_count", 0))

    def raw_client(self, app: Any) -> httpx.Client:
        """Return a raw ``httpx.Client`` against one of the node's ASGI listeners."""
        return httpx.Client(base_url="http://test-listener", transport=SyncASGITransport(app))

    def close(self) -> None:
        self.sam.close()
        self.alex.close()
        if self.inproc_ledger is not None:
            if self._owns_inproc_ledger:
                self.inproc_ledger.stop()
        else:
            self.ledger_client.close()
            self.ledger_backend.close()


@pytest.fixture(scope="session")
def shared_inproc_ledger(
    tmp_path_factory: pytest.TempPathFactory,
    crypto_cluster: SessionCryptoCluster,
) -> Iterator[InProcessLedger]:
    """Session-scoped real ``InProcessLedger`` for read/border/gate tests that do not advance clock or open holds."""
    genesis = load_genesis(crypto_cluster.genesis_inproc_128f_path)
    ledger = InProcessLedger(
        genesis=genesis,
        validator_keys_dirs=crypto_cluster.inproc_validator_keys_dirs,
        signing_profile=SigningProfile.TEST_128F,
        demo_hooks=True,
        base_dir=tmp_path_factory.mktemp("shared_inproc_ledger"),
    )
    ledger.start()
    try:
        yield ledger
    finally:
        ledger.stop()


@pytest.fixture()
def cluster(tmp_path: Path, crypto_cluster: SessionCryptoCluster) -> Iterator[NodeTestCluster]:
    """Fresh two-node + configurable test-ledger cluster using fast real ``test-128f`` checkpoints."""
    c = NodeTestCluster(tmp_path=tmp_path, crypto=crypto_cluster, use_real_ledger=False)
    try:
        yield c
    finally:
        c.close()


@pytest.fixture()
def real_cluster(
    tmp_path: Path,
    crypto_cluster: SessionCryptoCluster,
    shared_inproc_ledger: InProcessLedger,
) -> Iterator[NodeTestCluster]:
    """Fresh two-node cluster wired to the session-scoped real ``InProcessLedger`` (sequencer + 3 validators)."""
    c = NodeTestCluster(
        tmp_path=tmp_path,
        crypto=crypto_cluster,
        shared_inproc_ledger=shared_inproc_ledger,
    )
    try:
        yield c
    finally:
        c.close()


@pytest.fixture()
def fresh_real_cluster(tmp_path: Path, crypto_cluster: SessionCryptoCluster) -> Iterator[NodeTestCluster]:
    """Fresh two-node + dedicated fresh real ``InProcessLedger`` (for tests that open holds or advance clock)."""
    c = NodeTestCluster(tmp_path=tmp_path, crypto=crypto_cluster, use_real_ledger=True)
    try:
        yield c
    finally:
        c.close()

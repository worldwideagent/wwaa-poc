"""Session fixtures for owner-console tests using real cold-device and bootstrap genesis.

All cryptography is real (SLH-DSA-SHAKE-128s inside a real ``cold_device``
subprocess listening on a Unix socket under ``/tmp``; real SLH-DSA-SHAKE-128f
and FrodoKEM-640-SHAKE public records assembled into ``genesis.json`` by
``wwaa_services.bootstrap.__main__.run_bootstrap``). No cryptography is mocked
and no wall-clock assertions are made.
"""

from __future__ import annotations

import base64
import json
import os
import re
import signal
import subprocess
import sys
import time
from collections.abc import Iterator
from dataclasses import dataclass, field
from html.parser import HTMLParser
from pathlib import Path
from typing import Any

import pytest
from wwaa_core.actions import ActionKind
from wwaa_core.canonical import dumps, loads_strict
from wwaa_core.crypto_pq import (
    SUITE_FRODOKEM_640_SHAKE,
    SUITE_SLH_DSA_128F,
)
from wwaa_core.crypto_pq.secret import generate_kem_keypair, generate_sig_keypair
from wwaa_core.dst import FIXTURE_ASSET_EXPONENT, FIXTURE_ASSET_ID, digest, digest_text
from wwaa_core.errors import ReasonCode
from wwaa_core.mandates import (
    build_root_mandate,
    key_id_for_record,
    keyset_commitment,
    keyset_with_new_key,
    make_key_record,
)
from wwaa_core.types import record_digest, validate
from wwaa_ledger.quorum import SigningProfile
from wwaa_services.agent_node.api_contract import ApprovalStatusName
from wwaa_services.agent_node.border_contract import ServiceProblemError, SyncASGITransport
from wwaa_services.agent_node.mesh_contract import (
    ActionApprovalCard,
    ApprovalRequestCardResponse,
    ApprovalRequestsListResponse,
    ApprovalRequestSummary,
    AssetLimitSummary,
    MandateApprovalCard,
    OpenAmountSummary,
    OwnerApprovalAck,
    OwnerApprovalSubmission,
    OwnerClient,
    PolicyUpdateApprovalCard,
    create_owner_app,
)
from wwaa_services.bootstrap import (
    SIGNER_PUBLIC_FILENAME,
    Genesis,
    write_validator_public_record,
)
from wwaa_services.bootstrap.__main__ import run_bootstrap
from wwaa_services.cold_device.client import ColdDeviceClient
from wwaa_services.ledger_node.contract import (
    AccountStatusResponse,
    PolicyUpdateRequest,
    PolicyUpdateResponse,
    SequencerClient,
    SequencerHealthResponse,
    UnimplementedSequencerBackend,
    create_sequencer_app,
)
from wwaa_services.owner_console import (
    GenesisDirectory,
    OutcomeAuditLog,
    OwnerConsoleConfig,
    OwnerConsoleService,
    SessionSecurityStore,
    create_app,
    load_genesis_directory,
)

OWNER_PRIMARY = "acct-owner-1"
OWNER_SECONDARY = "acct-owner-2"
NODE_PRIMARY = "node-owner-1"
NODE_SECONDARY = "node-owner-2"
NODE_STANDBY = "node-standby"
SIGNER_PRIMARY = "signer-owner-1"
SIGNER_SECONDARY = "signer-owner-2"
SIGNER_STANDBY = "signer-standby"
VALIDATOR_IDS: tuple[str, ...] = ("validator-1", "validator-2", "validator-3")

PUBLIC_ORIGIN = "http://owner.localhost:8088"
CHECKPOINT_DIGEST = "s512:" + ("33" * 64)
WRITER_FENCE_DIGEST = "s512:" + ("66" * 64)
TERM_CID_SAMPLE = "s512:" + ("77" * 64)


def wait_for_file(path: Path, proc: subprocess.Popen[bytes], *, timeout: float = 60.0) -> None:
    """Wait until a subprocess creates its ready marker, raising if it exits early."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if path.exists():
            return
        rc = proc.poll()
        if rc is not None:
            stdout, stderr = proc.communicate(timeout=5)
            raise RuntimeError(
                f"cold-device exited prematurely with rc={rc}\n"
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
    """Stop a subprocess cleanly via SIGTERM."""
    if proc.poll() is not None:
        return
    proc.send_signal(signal.SIGTERM)
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=5)


def _write_signer_public_dir(pub_dir: Path) -> None:
    """Generate real 128f/FrodoKEM keys and write canonical public-only signer records."""
    pub_dir.mkdir(parents=True, exist_ok=True)
    del_kp = generate_sig_keypair(SUITE_SLH_DSA_128F)
    adj_kp = generate_sig_keypair(SUITE_SLH_DSA_128F)
    kem_kp = generate_kem_keypair(SUITE_FRODOKEM_640_SHAKE)

    del_rec = make_key_record(SUITE_SLH_DSA_128F, del_kp.public_key)
    adj_rec = make_key_record(SUITE_SLH_DSA_128F, adj_kp.public_key)
    kem_rec = make_key_record(SUITE_FRODOKEM_640_SHAKE, kem_kp.public_key)

    doc = {
        "adjudicator": {"key_id": key_id_for_record(adj_rec), "key": adj_rec},
        "delegate": {"key_id": key_id_for_record(del_rec), "key": del_rec},
        "kem": {"key_id": key_id_for_record(kem_rec), "key": kem_rec},
    }
    (pub_dir / SIGNER_PUBLIC_FILENAME).write_bytes(dumps(doc))


@dataclass
class ColdDeviceFixture:
    """Running session-scoped simulated cold-device subprocess + bootstrapped genesis."""

    proc: subprocess.Popen[bytes]
    socket_path: Path
    keys_dir: Path
    pub_dir: Path
    audit_log: Path
    client: ColdDeviceClient
    owner1_key_id: str
    owner1_public_key: bytes
    owner2_key_id: str
    owner2_public_key: bytes
    genesis_path: Path
    genesis: Genesis


@pytest.fixture(scope="session")
def cold_device(tmp_path_factory: pytest.TempPathFactory) -> Iterator[ColdDeviceFixture]:
    """Start one real cold-device daemon and run ``bootstrap`` to build ``genesis.json``."""
    base = tmp_path_factory.mktemp("console_cold")
    keys_dir = base / "keys"
    pub_root = base / "pub"
    cold_pub_dir = pub_root / "cold-device"
    sock_path = base / "cold.sock"
    audit_log = base / "cold_audit.jsonl"
    ready_file = base / "ready"

    env = os.environ.copy()
    env.setdefault("HOME", "/tmp")
    cmd = [
        sys.executable,
        "-m",
        "wwaa_services.cold_device",
        "--socket-path",
        str(sock_path),
        "--keys-dir",
        str(keys_dir),
        "--pub-dir",
        str(cold_pub_dir),
        "--audit-log",
        str(audit_log),
        "--allowed-uids",
        str(os.geteuid()),
        "--owners",
        f"{OWNER_PRIMARY},{OWNER_SECONDARY}",
        "--ready-file",
        str(ready_file),
    ]
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
    try:
        # Generate real public-only records for signers and validators while cold-device boots.
        pub_dirs: list[Path] = [cold_pub_dir]
        for signer_id in (SIGNER_PRIMARY, SIGNER_SECONDARY, SIGNER_STANDBY):
            sdir = pub_root / signer_id
            _write_signer_public_dir(sdir)
            pub_dirs.append(sdir)

        for vid in VALIDATOR_IDS:
            vkp = generate_sig_keypair(SUITE_SLH_DSA_128F)
            vrec = make_key_record(SUITE_SLH_DSA_128F, vkp.public_key)
            vdir = pub_root / vid
            write_validator_public_record(vdir, vid, vrec)
            pub_dirs.append(vdir)

        wait_for_file(ready_file, proc)

        seed_path = base / "seed.json"
        seed_doc = {
            "schema": "wwaa-poc/seed/1",
            "version": 1,
            "protocol_id": "wwaa-poc",
            "demo_only": True,
            "ledger": {
                "asset_id": FIXTURE_ASSET_ID,
                "exponent": FIXTURE_ASSET_EXPONENT,
                "log_namespace": "ledger",
                "branch_id": "main",
                "issuer": "ledger-sequencer",
                "initial_epoch": "0",
                "initial_policy_epoch": "1",
            },
            "validators": {
                "threshold": 2,
                "ids": list(VALIDATOR_IDS),
            },
            "runtimes": [
                {
                    "runtime_id": "rt-owner-1",
                    "node_id": NODE_PRIMARY,
                    "signer_id": SIGNER_PRIMARY,
                    "label": "Primary Runtime",
                },
                {
                    "runtime_id": "rt-owner-2",
                    "node_id": NODE_SECONDARY,
                    "signer_id": SIGNER_SECONDARY,
                    "label": "Secondary Runtime",
                },
                {
                    "runtime_id": "rt-standby",
                    "node_id": NODE_STANDBY,
                    "signer_id": SIGNER_STANDBY,
                    "label": "Standby Runtime",
                },
            ],
            "accounts": [
                {
                    "account_id": OWNER_PRIMARY,
                    "label": "Primary Owner",
                    "role": "owner",
                    "runtime_id": "rt-owner-1",
                    "opening_balance": "1000000000",
                },
                {
                    "account_id": OWNER_SECONDARY,
                    "label": "Secondary Owner",
                    "role": "owner",
                    "runtime_id": "rt-owner-2",
                    "opening_balance": "500000000",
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
            ],
            "bonds": [],
            "royalty_acceptances": [],
            "extra_delegates": [],
        }
        seed_path.write_text(json.dumps(seed_doc, indent=2), encoding="utf-8")

        peers_path = base / "peers.json"
        peers_doc = {
            "schema": "wwaa-poc/peers/1",
            "nodes": {
                NODE_PRIMARY: {"address": "10.213.77.2", "port": 7000},
                NODE_SECONDARY: {"address": "10.213.77.4", "port": 7000},
                NODE_STANDBY: {"address": "10.213.77.3", "port": 7000},
            },
            "sequencer": {"node_id": "ledger-sequencer", "address": "10.213.77.6", "port": 7200},
            "validators": {
                "validator-1": {"address": "10.213.77.35", "port": 7300},
                "validator-2": {"address": "10.213.77.36", "port": 7300},
                "validator-3": {"address": "10.213.77.37", "port": 7300},
            },
        }
        peers_path.write_text(json.dumps(peers_doc, indent=2), encoding="utf-8")

        genesis_path = base / "genesis" / "genesis.json"
        boot_res = run_bootstrap(
            pub_dirs=pub_dirs,
            seed_path=seed_path,
            peers=peers_path,
            output_path=genesis_path,
            signing_profile=SigningProfile.TEST_128F,
        )

        client = ColdDeviceClient(sock_path)
        pub1 = client.get_public(account_id=OWNER_PRIMARY)
        pub2 = client.get_public(account_id=OWNER_SECONDARY)
        assert pub1.ok and pub1.key_id and pub1.public_key is not None
        assert pub2.ok and pub2.key_id and pub2.public_key is not None
        yield ColdDeviceFixture(
            proc=proc,
            socket_path=sock_path,
            keys_dir=keys_dir,
            pub_dir=cold_pub_dir,
            audit_log=audit_log,
            client=client,
            owner1_key_id=pub1.key_id,
            owner1_public_key=pub1.public_key,
            owner2_key_id=pub2.key_id,
            owner2_public_key=pub2.public_key,
            genesis_path=genesis_path,
            genesis=boot_res.genesis,
        )
    finally:
        stop_process(proc)


class FakeOwnerBackend:
    """In-process fake implementing ``OwnerBackend`` over ``create_owner_app``."""

    def __init__(self, *, node_id: str, account_id: str | None) -> None:
        self.node_id = node_id
        self.account_id = account_id
        self.cards: dict[str, ApprovalRequestCardResponse] = {}
        self.submissions: list[tuple[str, OwnerApprovalSubmission]] = []
        self.reject_next: bool = False
        self.open_amounts: list[OpenAmountSummary] = []

    def add_card(self, card: ApprovalRequestCardResponse) -> None:
        self.cards[card.approval_request_digest] = card

    def list_approval_requests(
        self,
        *,
        status: ApprovalStatusName | None = None,
    ) -> ApprovalRequestsListResponse:
        return ApprovalRequestsListResponse(
            requests=[
                ApprovalRequestSummary(
                    approval_request_digest=card.approval_request_digest,
                    kind=card.kind,
                    account_id=card.account_id,
                    status=card.status,
                )
                for card in self.cards.values()
                if status is None or card.status == status
            ],
            open_amounts=self.open_amounts,
        )

    def get_approval_request(self, approval_request_digest: str) -> ApprovalRequestCardResponse:
        card = self.cards.get(approval_request_digest)
        if card is None:
            raise ServiceProblemError.not_found(f"unknown approval digest {approval_request_digest}")
        return card

    def request_key_change(self) -> ApprovalRequestSummary:
        raise ServiceProblemError.from_reason(
            ReasonCode.VERIFICATION_UNAVAILABLE, "this fake prepares no key"
        )

    def submit_owner_approval(
        self,
        body: OwnerApprovalSubmission,
        *,
        idempotency_key: str,
    ) -> OwnerApprovalAck:
        card = self.cards.get(body.approval_request_digest)
        if card is None:
            raise ServiceProblemError.not_found(f"unknown approval digest {body.approval_request_digest}")
        self.submissions.append((idempotency_key, body))
        if self.reject_next:
            self.reject_next = False
            return OwnerApprovalAck(
                approval_request_digest=body.approval_request_digest,
                accepted=False,
                status="PENDING",
                reason_codes=[ReasonCode.GRANT_RESTRICTED],
            )
        new_status = "APPROVED" if body.outcome == "APPROVED" else "REJECTED"
        self.cards[body.approval_request_digest] = card.model_copy(update={"status": new_status})
        verified_kid = body.signature["key_id"] if body.signature is not None else None
        return OwnerApprovalAck(
            approval_request_digest=body.approval_request_digest,
            accepted=True,
            status=new_status,
            verified_cold_root_key_id=verified_kid,
        )


class FakeSequencerBackend(UnimplementedSequencerBackend):
    """In-process fake implementing the ledger endpoints used by ``owner-console``."""

    def __init__(
        self,
        *,
        current_epoch: int,
        observed_epoch: int,
        max_status_age: int,
        genesis: Genesis,
    ) -> None:
        self.current_epoch = current_epoch
        self.observed_epoch = observed_epoch
        self.max_status_age = max_status_age
        self._genesis = genesis
        self.policy_updates: list[tuple[str, PolicyUpdateRequest]] = []
        self.keysets: dict[str, dict[str, Any]] = {}
        self.new_keys: dict[str, dict[str, Any]] = {}
        self.account_epochs: dict[str, str] = {
            acct.account_id: str(acct.policy_epoch or 1)
            for acct in genesis.owner_accounts()
        }

    def get_healthz(self) -> SequencerHealthResponse:
        return SequencerHealthResponse(
            status="ok",
            issuer=self._genesis.ledger.issuer,
            current_epoch=str(self.current_epoch),
            latest_checkpoint_seq="1",
            latest_checkpoint_digest=CHECKPOINT_DIGEST,
            validator_set_digest=self._genesis.validators.validator_set_digest,
            threshold=self._genesis.validators.threshold,
        )

    def get_account_status(self, account_id: str) -> AccountStatusResponse:
        acct = self._genesis.account(account_id)
        assert acct.keyset is not None and acct.policy_state is not None
        policy_epoch = self.account_epochs.get(account_id, str(acct.policy_epoch or 1))
        keyset = self.keysets.get(account_id) or {**acct.keyset, "policy_epoch": policy_epoch}
        policy_state = dict(acct.policy_state)
        policy_state["policy_epoch"] = policy_epoch
        policy_state["keyset_commitment"] = keyset_commitment(keyset)
        policy_state["checkpoint_digest"] = CHECKPOINT_DIGEST
        delegate_ids = list(keyset["delegate_key_ids"])
        return AccountStatusResponse(
            account_id=account_id,
            policy_state=policy_state,
            keyset=keyset,
            keys={**self._genesis.all_keys_for_account(account_id), **self.new_keys},
            delegate_bindings={str(acct.node_id): delegate_ids},
            active_writer_fence=None,
            observed_epoch=str(self.observed_epoch),
            max_status_age=str(self.max_status_age),
            checkpoint_seq="1",
            checkpoint_digest=CHECKPOINT_DIGEST,
            execution_domain_digest=self._genesis.ledger.execution_domain_digest,
            validator_set_digest=self._genesis.validators.validator_set_digest,
        )

    def submit_policy_update(
        self,
        body: PolicyUpdateRequest,
        *,
        idempotency_key: str,
    ) -> PolicyUpdateResponse:
        self.policy_updates.append((idempotency_key, body))
        acct = str(body.body["account_id"])
        new_epoch = str(body.body["policy_epoch"])
        self.account_epochs[acct] = new_epoch
        if body.new_keyset is not None:
            self.keysets[acct] = dict(body.new_keyset)
        self.new_keys.update(body.new_keys)
        return PolicyUpdateResponse(
            account_id=acct,
            policy_epoch=new_epoch,
            status="FINAL",
            checkpoint_seq="2",
            checkpoint_digest=CHECKPOINT_DIGEST,
        )


def make_approval_request_digest(tag_seed: str) -> str:
    """Compute a deterministic valid ``s512:`` digest for an approval request fixture."""
    return digest_text(digest("wwaa-poc/v1/approval.request", tag_seed.encode("utf-8")))


def make_mandate_card_response(
    *,
    account_id: str = OWNER_PRIMARY,
    node_id: str = NODE_PRIMARY,
    cold_key_id: str,
    policy_digest: str | None = None,
    mandate_id: str = "mandate-act1-01",
    max_amount: str = "600000000",
    fee_amount: str = "1000000",
    per_action_limits: list[dict[str, str]] | None = None,
    expires_at: str = "168",
    window_epochs: str = "168",
    status: str = "PENDING",
    recipient_rules: tuple[str, ...] = ("acct-peer-1",),
    purpose_rules: tuple[str, ...] = ("demo:reserve",),
    data_scope: tuple[str, ...] = ("demo:region_coarse",),
    budget_authority_id: str = "budget-auth-1",
    untrusted_app_label: str | None = None,
    request_seed: str = "mandate-req-1",
) -> tuple[ApprovalRequestCardResponse, dict[str, Any]]:
    """Construct a valid ``MANDATE_ISSUE`` ``ApprovalRequestCardResponse`` and its canonical mandate."""
    resolved_policy = policy_digest or ("s512:" + ("22" * 64))
    mandate = build_root_mandate(
        mandate_id=mandate_id,
        principal_id=account_id,
        delegate_id=f"delegate-{account_id}",
        audience="acct-peer-1",
        policy_digest=resolved_policy,
        allowed_actions=[ActionKind.DISCOVER, ActionKind.QUOTE_ACCEPT, ActionKind.PAY_HOLD, ActionKind.OBSERVE],
        recipient_rules=list(recipient_rules),
        purpose_rules=list(purpose_rules),
        data_scope=list(data_scope),
        per_asset_limits=[{"asset_id": FIXTURE_ASSET_ID, "max_amount": max_amount}],
        fee_limits=[{"asset_id": FIXTURE_ASSET_ID, "max_amount": fee_amount}],
        window_epochs=window_epochs,
        budget_authority_id=budget_authority_id,
        expires_at=expires_at,
        issuer_key_id=cold_key_id,
    )
    if per_action_limits is not None:
        mandate["per_action_limits"] = per_action_limits
        mandate = validate("auth.mandate", mandate)
    raw_bytes = dumps(mandate)
    payload_digest = digest_text(record_digest("auth.mandate", mandate))
    req_digest = payload_digest
    resp = ApprovalRequestCardResponse(
        approval_request_digest=req_digest,
        kind="MANDATE_ISSUE",
        subject_digest=payload_digest,
        account_id=account_id,
        node_id=node_id,
        expires_at=expires_at,
        status=status,  # type: ignore[arg-type]
        canonical_payload_b64=base64.b64encode(raw_bytes).decode("ascii"),
        canonical_payload_digest=payload_digest,
        mandate_card=MandateApprovalCard(
            mandate_id=mandate_id,
            delegate_id=f"delegate-{account_id}",
            policy_digest=resolved_policy,
            allowed_actions=[ActionKind.DISCOVER, ActionKind.QUOTE_ACCEPT, ActionKind.PAY_HOLD, ActionKind.OBSERVE],
            denied_rights_actions=[ActionKind.AI_TRAINING, ActionKind.REDISTRIBUTE],
            recipient_rules=list(recipient_rules),
            purpose_rules=list(purpose_rules),
            data_scope=list(data_scope),
            per_asset_limits=[
                AssetLimitSummary(
                    asset_id=FIXTURE_ASSET_ID,
                    exponent=FIXTURE_ASSET_EXPONENT,
                    max_amount=max_amount,
                )
            ],
            fee_limits=[
                AssetLimitSummary(
                    asset_id=FIXTURE_ASSET_ID,
                    exponent=FIXTURE_ASSET_EXPONENT,
                    max_amount=fee_amount,
                )
            ],
            budget_authority_id=budget_authority_id,
            window_epochs=window_epochs,
            expires_at=expires_at,
        ),
        untrusted_app_label=untrusted_app_label,
    )
    return resp, mandate


def make_promotion_card_response(
    *,
    account_id: str = OWNER_PRIMARY,
    node_id: str = NODE_PRIMARY,
    expires_at: str = "240",
    request_seed: str = "promo-req-1",
) -> tuple[ApprovalRequestCardResponse, dict[str, Any]]:
    """Construct a valid ``PROMOTION_APPROVAL`` card response."""
    source_rev = "s512:" + ("88" * 64)
    owner_approval = validate(
        "spine.owner_approval",
        {
            "schema": "wwaa-poc/spine.owner_approval/1",
            "kind": "PROMOTION_APPROVAL",
            "subject_digest": source_rev,
            "account_id": account_id,
            "node_id": node_id,
            "expires_at": expires_at,
        },
    )
    raw_bytes = dumps(owner_approval)
    payload_digest = digest_text(record_digest("spine.owner_approval", owner_approval))
    req_digest = payload_digest
    resp = ApprovalRequestCardResponse(
        approval_request_digest=req_digest,
        kind="PROMOTION_APPROVAL",
        subject_digest=source_rev,
        account_id=account_id,
        node_id=node_id,
        expires_at=expires_at,
        status="PENDING",
        canonical_payload_b64=base64.b64encode(raw_bytes).decode("ascii"),
        canonical_payload_digest=payload_digest,
        promotion_card=None,
    )
    return resp, owner_approval


def make_epoch_bump_card_response(
    genesis: Genesis,
    *,
    account_id: str = OWNER_PRIMARY,
    node_id: str = NODE_PRIMARY,
    expires_at: str = "240",
    request_seed: str = "epoch-bump-1",
) -> tuple[ApprovalRequestCardResponse, dict[str, Any]]:
    """Construct a valid ``EPOCH_BUMP`` card response: a new working key for the genesis keyset."""
    account = genesis.account(account_id)
    assert account.keyset is not None and account.policy_state is not None
    key = make_key_record(SUITE_SLH_DSA_128F, digest("wwaa-poc/v1/approval.request", request_seed.encode())[:32])
    key_id = key_id_for_record(key)
    keyset = keyset_with_new_key(account.keyset, key_id)
    fields = {
        "expected_policy_epoch": str(account.keyset["policy_epoch"]),
        "policy_epoch": keyset["policy_epoch"],
        "active_policy_root": account.policy_state["active_policy_root"],
        "predecessor_update_digest": None,
        "keyset_commitment": keyset_commitment(keyset),
    }
    policy_update = validate(
        "auth.policy_update",
        {"schema": "wwaa-poc/auth.policy_update/1", "account_id": account_id, **fields},
    )
    payload_digest = digest_text(record_digest("auth.policy_update", policy_update))
    resp = ApprovalRequestCardResponse(
        approval_request_digest=payload_digest,
        kind="EPOCH_BUMP",
        subject_digest=payload_digest,
        account_id=account_id,
        node_id=node_id,
        expires_at=expires_at,
        status="PENDING",
        canonical_payload_b64=base64.b64encode(dumps(policy_update)).decode("ascii"),
        canonical_payload_digest=payload_digest,
        policy_card=PolicyUpdateApprovalCard(**fields, new_delegate_key_id=key_id, new_delegate_key=key),
    )
    return resp, policy_update


def make_rebind_card_response(
    *,
    new_delegate_key_id: str,
    account_id: str = OWNER_PRIMARY,
    node_id: str = NODE_PRIMARY,
    expected_epoch: str = "1",
    new_epoch: str = "2",
    expires_at: str = "240",
    request_seed: str = "rebind-1",
) -> tuple[ApprovalRequestCardResponse, dict[str, Any]]:
    """Construct a valid ``CLIENT_REBIND`` card response."""
    rebind = validate(
        "client.rebind",
        {
            "schema": "wwaa-poc/client.rebind/1",
            "account_id": account_id,
            "expected_policy_epoch": expected_epoch,
            "policy_epoch": new_epoch,
            "new_delegate_key_id": new_delegate_key_id,
            "writer_fence": WRITER_FENCE_DIGEST,
            "predecessor_update_digest": None,
        },
    )
    raw_bytes = dumps(rebind)
    payload_digest = digest_text(record_digest("client.rebind", rebind))
    req_digest = payload_digest
    resp = ApprovalRequestCardResponse(
        approval_request_digest=req_digest,
        kind="CLIENT_REBIND",
        subject_digest=payload_digest,
        account_id=account_id,
        node_id=node_id,
        expires_at=expires_at,
        status="PENDING",
        canonical_payload_b64=base64.b64encode(raw_bytes).decode("ascii"),
        canonical_payload_digest=payload_digest,
        policy_card=PolicyUpdateApprovalCard(
            expected_policy_epoch=expected_epoch,
            policy_epoch=new_epoch,
            new_delegate_key_id=new_delegate_key_id,
            writer_fence=WRITER_FENCE_DIGEST,
            predecessor_update_digest=None,
        ),
    )
    return resp, rebind


def make_action_card_response(
    *,
    account_id: str = OWNER_PRIMARY,
    node_id: str = NODE_PRIMARY,
    expires_at: str = "200",
    request_seed: str = "action-1",
    fault: dict[str, Any] | None = None,
    intent_changes: dict[str, Any] | None = None,
) -> tuple[ApprovalRequestCardResponse, dict[str, Any]]:
    """Construct a valid ``ACTION_APPROVAL`` card response backed by canonical ``action_intent``.

    ``fault`` is a disposition that the intent then binds, with its highest cost as the amount.
    """
    kind = ActionKind.PAY_HOLD if fault is None else ActionKind.DISPUTE_SUBMIT
    amount = "500402792" if fault is None else fault["max_fault_cost"]
    bound = {} if fault is None else {
        "effect_payload_type": "dispute.disposition",
        "effect_payload_digest": digest_text(record_digest("dispute.disposition", fault)),
    }
    intent = validate(
        "action_intent",
        {
            "schema": "wwaa-poc/action_intent/1",
            "client_profile": "WWAAA-CLIENT/1.0",
            "original_operation_id": "op-exact-1",
            "principal_id": account_id,
            "delegate_id": f"delegate-{account_id}",
            "recipient_authority_id": "acct-peer-1",
            "endpoint_binding": node_id,
            "action_kind": kind.value,
            "purpose": "demo:settle",
            "data_scope_digest": "s512:" + ("a1" * 64),
            "payload_digest": "s512:" + ("a2" * 64),
            "procedure_digest": None,
            "runtime_profile_digest": None,
            "execution_params_digest": "s512:" + ("a3" * 64),
            "term_cid": TERM_CID_SAMPLE,
            "prior_binding_digest": None,
            "all_in_asset_limits": [
                {"asset_id": FIXTURE_ASSET_ID, "max_amount": amount}
            ],
            "source_manifest_digest": "s512:" + ("a4" * 64),
            "audience": "acct-peer-1",
            "nonce": "ab" * 16,
            "expires_at": expires_at,
            **bound,
            **(intent_changes or {}),
        },
    )
    raw_bytes = dumps(intent)
    payload_digest = digest_text(record_digest("action_intent", intent))
    req_digest = payload_digest
    resp = ApprovalRequestCardResponse(
        approval_request_digest=req_digest,
        kind="ACTION_APPROVAL",
        subject_digest=payload_digest,
        account_id=account_id,
        node_id=node_id,
        expires_at=expires_at,
        status="PENDING",
        canonical_payload_b64=base64.b64encode(raw_bytes).decode("ascii"),
        canonical_payload_digest=payload_digest,
        action_card=ActionApprovalCard(
            action_kind=kind,
            recipient_authority_id=intent["recipient_authority_id"],
            term_cid=TERM_CID_SAMPLE,
            all_in_asset_limits=[
                AssetLimitSummary(
                    asset_id=row["asset_id"],
                    exponent=FIXTURE_ASSET_EXPONENT,
                    max_amount=row["max_amount"],
                )
                for row in intent["all_in_asset_limits"]
            ],
            expires_at=expires_at,
            disposition=fault,
        ),
    )
    return resp, intent


@dataclass
class ConsoleHarness:
    """Complete in-process owner console wired to real cold-device, bootstrap genesis, and fakes."""

    app: Any
    service: OwnerConsoleService
    config: OwnerConsoleConfig
    directory: GenesisDirectory
    audit_log: OutcomeAuditLog
    security_store: SessionSecurityStore
    node1_backend: FakeOwnerBackend
    node2_backend: FakeOwnerBackend
    standby_backend: FakeOwnerBackend
    sequencer_backend: FakeSequencerBackend
    cold_device: ColdDeviceFixture
    _owner_clients: list[OwnerClient] = field(default_factory=list)
    _seq_client: SequencerClient | None = None

    @property
    def primary_delegate_key_id(self) -> str:
        return self.cold_device.genesis.account(OWNER_PRIMARY).delegate_keys[0].key_id

    @property
    def standby_delegate_key_id(self) -> str:
        return self.cold_device.genesis.runtime_for_node(NODE_STANDBY).delegate_key.key_id

    @property
    def primary_policy_root(self) -> str:
        root = self.cold_device.genesis.account(OWNER_PRIMARY).active_policy_root
        assert root is not None
        return root

    def close(self) -> None:
        for client in self._owner_clients:
            client.close()
        if self._seq_client is not None:
            self._seq_client.close()


@pytest.fixture
def console_harness(
    tmp_path: Path,
    cold_device: ColdDeviceFixture,
) -> Iterator[ConsoleHarness]:
    """Build a fresh owner console instance per test backed by the bootstrapped ``genesis.json``."""
    data_dir = tmp_path / "data"
    config = OwnerConsoleConfig(
        ui_bind="127.0.0.1:8088",
        public_origin=PUBLIC_ORIGIN,
        cold_socket=cold_device.socket_path,
        genesis_file=cold_device.genesis_path,
        data_dir=data_dir,
        ledger_url=cold_device.genesis.peers.sequencer.url,
    )
    directory = load_genesis_directory(cold_device.genesis_path)
    audit_log = OutcomeAuditLog(config.audit_log_path)
    security_store = SessionSecurityStore()

    node1_backend = FakeOwnerBackend(node_id=NODE_PRIMARY, account_id=OWNER_PRIMARY)
    node2_backend = FakeOwnerBackend(node_id=NODE_SECONDARY, account_id=OWNER_SECONDARY)
    standby_backend = FakeOwnerBackend(node_id=NODE_STANDBY, account_id=None)

    client1 = OwnerClient(
        cold_device.genesis.peer_for_node(NODE_PRIMARY).url,
        transport=SyncASGITransport(create_owner_app(node1_backend)),
    )
    client2 = OwnerClient(
        cold_device.genesis.peer_for_node(NODE_SECONDARY).url,
        transport=SyncASGITransport(create_owner_app(node2_backend)),
    )
    client_standby = OwnerClient(
        cold_device.genesis.peer_for_node(NODE_STANDBY).url,
        transport=SyncASGITransport(create_owner_app(standby_backend)),
    )

    seq_backend = FakeSequencerBackend(
        current_epoch=10,
        observed_epoch=10,
        max_status_age=24,
        genesis=cold_device.genesis,
    )
    seq_client = SequencerClient(
        cold_device.genesis.peers.sequencer.url,
        transport=SyncASGITransport(create_sequencer_app(seq_backend)),
    )

    service = OwnerConsoleService(
        config=config,
        directory=directory,
        audit_log=audit_log,
        cold_client=cold_device.client,
        owner_clients={
            NODE_PRIMARY: client1,
            NODE_SECONDARY: client2,
            NODE_STANDBY: client_standby,
        },
        sequencer_client=seq_client,
    )
    app = create_app(service, security_store=security_store)
    harness = ConsoleHarness(
        app=app,
        service=service,
        config=config,
        directory=directory,
        audit_log=audit_log,
        security_store=security_store,
        node1_backend=node1_backend,
        node2_backend=node2_backend,
        standby_backend=standby_backend,
        sequencer_backend=seq_backend,
        cold_device=cold_device,
        _owner_clients=[client1, client2, client_standby],
        _seq_client=seq_client,
    )
    try:
        yield harness
    finally:
        harness.close()


def extract_csrf_and_code(html: str) -> tuple[str, str]:
    """Extract the hidden ``csrf_token`` and displayed per-approval code from ``approve.html``."""
    csrf_match = re.search(r'name="csrf_token"\s+value="([^"]+)"', html)
    assert csrf_match is not None, "csrf_token input not found in HTML"
    code_match = re.search(
        r'id="approval-code-display"[^>]*>(?:<bdi>)?([A-Za-z0-9._-]+)(?:</bdi>)?</code>',
        html,
    )
    assert code_match is not None, "approval-code-display not found in HTML"
    return csrf_match.group(1), code_match.group(1)


class ElementTreeExtractor(HTMLParser):
    """Extract element structure (tags, attribute names/values, nesting) ignoring text nodes."""

    def __init__(self, *, target_id: str | None = None) -> None:
        super().__init__(convert_charrefs=False)
        self.target_id = target_id
        self._capturing = target_id is None
        self._depth = 0
        self.tokens: list[tuple[str, str, tuple[tuple[str, str | None], ...]]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr_map = dict(attrs)
        if not self._capturing and self.target_id is not None and attr_map.get("id") == self.target_id:
            self._capturing = True
            self._depth = 0
        if self._capturing:
            self._depth += 1
            self.tokens.append(("start", tag, tuple(sorted(attrs))))

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if self._capturing:
            self.tokens.append(("void", tag, tuple(sorted(attrs))))

    def handle_endtag(self, tag: str) -> None:
        if self._capturing:
            self.tokens.append(("end", tag, ()))
            self._depth -= 1
            if self.target_id is not None and self._depth <= 0:
                self._capturing = False


def collect_cold_secrets(keys_dir: Path) -> list[tuple[bytes, str]]:
    """Read raw and hex cold secret keys from ``keys_dir`` for zero-leak assertions."""
    found: list[tuple[bytes, str]] = []
    for key_file in sorted(keys_dir.glob("*.key")):
        doc = loads_strict(key_file.read_bytes(), reject_noncanonical=True)
        sk_hex = str(doc["secret_key"])
        found.append((bytes.fromhex(sk_hex), sk_hex))
    assert found
    return found

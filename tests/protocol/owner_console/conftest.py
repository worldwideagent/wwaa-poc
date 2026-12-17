"""Session fixtures for owner-console tests using a real cold-device subprocess.

All cryptography is real (SLH-DSA-SHAKE-128s inside a real ``cold_device``
subprocess listening on a Unix socket under ``/tmp``). No cryptography is
mocked and no wall-clock assertions are made.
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
from wwaa_core.crypto_pq import SUITE_SLH_DSA_128S
from wwaa_core.dst import FIXTURE_ASSET_EXPONENT, FIXTURE_ASSET_ID, digest, digest_text
from wwaa_core.errors import ReasonCode
from wwaa_core.mandates import build_root_mandate, key_id_for_record, keyset_commitment, make_key_record
from wwaa_core.types import record_digest, validate
from wwaa_services.agent_node.border_contract import ServiceProblemError, SyncASGITransport
from wwaa_services.agent_node.mesh_contract import (
    ActionApprovalCard,
    ApprovalRequestCardResponse,
    AssetLimitSummary,
    MandateApprovalCard,
    OwnerApprovalAck,
    OwnerApprovalSubmission,
    OwnerClient,
    PolicyUpdateApprovalCard,
    PromotionApprovalCard,
    create_owner_app,
)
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
PUBLIC_ORIGIN = "http://owner.localhost:8088"
EXECUTION_DOMAIN_DIGEST = "s512:" + ("11" * 64)
POLICY_ROOT_E1 = "s512:" + ("22" * 64)
POLICY_ROOT_E2 = "s512:" + ("23" * 64)
CHECKPOINT_DIGEST = "s512:" + ("33" * 64)
VALIDATOR_SET_DIGEST = "s512:" + ("44" * 64)
DELEGATE_KEY_ID_1 = "s512:" + ("55" * 64)
DELEGATE_KEY_ID_2 = "s512:" + ("56" * 64)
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


@dataclass
class ColdDeviceFixture:
    """Running session-scoped simulated cold-device subprocess."""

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


@pytest.fixture(scope="session")
def cold_device(tmp_path_factory: pytest.TempPathFactory) -> Iterator[ColdDeviceFixture]:
    """Start one real cold-device daemon subprocess for the test session."""
    base = tmp_path_factory.mktemp("console_cold")
    keys_dir = base / "keys"
    pub_dir = base / "pub"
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
        str(pub_dir),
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
        wait_for_file(ready_file, proc)
        client = ColdDeviceClient(sock_path)
        pub1 = client.get_public(account_id=OWNER_PRIMARY)
        pub2 = client.get_public(account_id=OWNER_SECONDARY)
        assert pub1.ok and pub1.key_id and pub1.public_key is not None
        assert pub2.ok and pub2.key_id and pub2.public_key is not None
        yield ColdDeviceFixture(
            proc=proc,
            socket_path=sock_path,
            keys_dir=keys_dir,
            pub_dir=pub_dir,
            audit_log=audit_log,
            client=client,
            owner1_key_id=pub1.key_id,
            owner1_public_key=pub1.public_key,
            owner2_key_id=pub2.key_id,
            owner2_public_key=pub2.public_key,
        )
    finally:
        stop_process(proc)


class FakeOwnerBackend:
    """In-process fake implementing ``OwnerBackend`` over ``create_owner_app``."""

    def __init__(self, *, node_id: str, account_id: str) -> None:
        self.node_id = node_id
        self.account_id = account_id
        self.cards: dict[str, ApprovalRequestCardResponse] = {}
        self.submissions: list[tuple[str, OwnerApprovalSubmission]] = []
        self.reject_next: bool = False

    def add_card(self, card: ApprovalRequestCardResponse) -> None:
        self.cards[card.approval_request_digest] = card

    def get_approval_request(self, approval_request_digest: str) -> ApprovalRequestCardResponse:
        card = self.cards.get(approval_request_digest)
        if card is None:
            raise ServiceProblemError.not_found(f"unknown approval digest {approval_request_digest}")
        return card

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
        cold_device: ColdDeviceFixture,
    ) -> None:
        self.current_epoch = current_epoch
        self.observed_epoch = observed_epoch
        self.max_status_age = max_status_age
        self._cold = cold_device
        self.policy_updates: list[tuple[str, PolicyUpdateRequest]] = []
        self.account_epochs: dict[str, str] = {
            OWNER_PRIMARY: "1",
            OWNER_SECONDARY: "1",
        }

    def get_healthz(self) -> SequencerHealthResponse:
        return SequencerHealthResponse(
            status="ok",
            issuer="ledger-sequencer",
            current_epoch=str(self.current_epoch),
            latest_checkpoint_seq="1",
            latest_checkpoint_digest=CHECKPOINT_DIGEST,
            validator_set_digest=VALIDATOR_SET_DIGEST,
            threshold=2,
        )

    def get_account_status(self, account_id: str) -> AccountStatusResponse:
        if account_id == OWNER_PRIMARY:
            cold_kid = self._cold.owner1_key_id
            cold_pk = self._cold.owner1_public_key
            del_kid = DELEGATE_KEY_ID_1
        else:
            cold_kid = self._cold.owner2_key_id
            cold_pk = self._cold.owner2_public_key
            del_kid = DELEGATE_KEY_ID_2

        policy_epoch = self.account_epochs.get(account_id, "1")
        key_rec = make_key_record(SUITE_SLH_DSA_128S, cold_pk)
        keyset = validate(
            "keyset",
            {
                "schema": "wwaa-poc/keyset/1",
                "account_id": account_id,
                "policy_epoch": policy_epoch,
                "delegate_key_ids": [del_kid],
                "adjudicator_key_ids": [],
                "kem_key_id": None,
                "cold_root_key_id": cold_kid,
            },
        )
        ks_commit = keyset_commitment(keyset)
        policy_state = validate(
            "account.policy_state",
            {
                "schema": "wwaa-poc/account.policy_state/1",
                "account_id": account_id,
                "policy_epoch": policy_epoch,
                "keyset_commitment": ks_commit,
                "active_policy_root": POLICY_ROOT_E1,
                "predecessor_update_digest": None,
                "checkpoint_digest": CHECKPOINT_DIGEST,
            },
        )
        return AccountStatusResponse(
            account_id=account_id,
            policy_state=policy_state,
            keyset=keyset,
            keys={cold_kid: key_rec},
            delegate_bindings={f"delegate-{account_id}": [del_kid]},
            active_writer_fence=None,
            observed_epoch=str(self.observed_epoch),
            max_status_age=str(self.max_status_age),
            checkpoint_seq="1",
            checkpoint_digest=CHECKPOINT_DIGEST,
            execution_domain_digest=EXECUTION_DOMAIN_DIGEST,
            validator_set_digest=VALIDATOR_SET_DIGEST,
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
        return PolicyUpdateResponse(
            account_id=acct,
            policy_epoch=new_epoch,
            status="FINAL",
            checkpoint_seq="2",
            checkpoint_digest=CHECKPOINT_DIGEST,
        )


def write_genesis_file(path: Path, cold_device: ColdDeviceFixture) -> Path:
    """Write a validated genesis directory JSON for the two session cold-root owners."""
    rec1 = make_key_record(SUITE_SLH_DSA_128S, cold_device.owner1_public_key)
    rec2 = make_key_record(SUITE_SLH_DSA_128S, cold_device.owner2_public_key)
    kid1 = key_id_for_record(rec1)
    kid2 = key_id_for_record(rec2)
    ks1 = validate(
        "keyset",
        {
            "schema": "wwaa-poc/keyset/1",
            "account_id": OWNER_PRIMARY,
            "policy_epoch": "1",
            "delegate_key_ids": [DELEGATE_KEY_ID_1],
            "adjudicator_key_ids": [],
            "kem_key_id": None,
            "cold_root_key_id": kid1,
        },
    )
    ks2 = validate(
        "keyset",
        {
            "schema": "wwaa-poc/keyset/1",
            "account_id": OWNER_SECONDARY,
            "policy_epoch": "1",
            "delegate_key_ids": [DELEGATE_KEY_ID_2],
            "adjudicator_key_ids": [],
            "kem_key_id": None,
            "cold_root_key_id": kid2,
        },
    )
    doc = {
        "execution_domain_digest": EXECUTION_DOMAIN_DIGEST,
        "keys": {
            kid1: rec1,
            kid2: rec2,
        },
        "accounts": {
            OWNER_PRIMARY: {
                "cold_root_key_id": kid1,
                "policy_epoch": "1",
                "keyset": ks1,
                "active_policy_root": POLICY_ROOT_E1,
                "node_ids": [NODE_PRIMARY],
                "petname": "Primary Owner",
            },
            OWNER_SECONDARY: {
                "cold_root_key_id": kid2,
                "policy_epoch": "1",
                "keyset": ks2,
                "active_policy_root": POLICY_ROOT_E1,
                "node_ids": [NODE_SECONDARY],
                "petname": "Secondary Owner",
            },
        },
        "nodes": {
            NODE_PRIMARY: {
                "account_id": OWNER_PRIMARY,
                "mesh_url": f"http://{NODE_PRIMARY}:7000",
                "delegate_key_ids": [DELEGATE_KEY_ID_1],
            },
            NODE_SECONDARY: {
                "account_id": OWNER_SECONDARY,
                "mesh_url": f"http://{NODE_SECONDARY}:7000",
                "delegate_key_ids": [DELEGATE_KEY_ID_2],
            },
        },
    }
    path.write_text(json.dumps(doc, indent=2, sort_keys=True), encoding="utf-8")
    return path


def make_approval_request_digest(tag_seed: str) -> str:
    """Compute a deterministic valid ``s512:`` digest for an approval request fixture."""
    return digest_text(digest("wwaa-poc/v1/approval.request", tag_seed.encode("utf-8")))


def make_mandate_card_response(
    *,
    account_id: str = OWNER_PRIMARY,
    node_id: str = NODE_PRIMARY,
    cold_key_id: str,
    mandate_id: str = "mandate-act1-01",
    max_amount: str = "600000000",
    fee_amount: str = "1000000",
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
    mandate = build_root_mandate(
        mandate_id=mandate_id,
        principal_id=account_id,
        delegate_id=f"delegate-{account_id}",
        audience="acct-peer-1",
        policy_digest=POLICY_ROOT_E1,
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
    raw_bytes = dumps(mandate)
    payload_digest = digest_text(record_digest("auth.mandate", mandate))
    req_digest = make_approval_request_digest(f"{request_seed}:{payload_digest}")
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
            policy_digest=POLICY_ROOT_E1,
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
    bom_rev = "s512:" + ("89" * 64)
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
    req_digest = make_approval_request_digest(f"{request_seed}:{payload_digest}")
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
        promotion_card=PromotionApprovalCard(
            proposal_id="promo-1",
            source_revision_digest=source_rev,
            target_object_id="proc-verifier-1",
            target_spine_class="PROCEDURES",
            expected_head_digest=None,
            bom_revision_digest=bom_rev,
        ),
    )
    return resp, owner_approval


def make_epoch_bump_card_response(
    *,
    account_id: str = OWNER_PRIMARY,
    node_id: str = NODE_PRIMARY,
    expected_epoch: str = "1",
    new_epoch: str = "2",
    expires_at: str = "240",
    request_seed: str = "epoch-bump-1",
) -> tuple[ApprovalRequestCardResponse, dict[str, Any]]:
    """Construct a valid ``EPOCH_BUMP`` card response."""
    new_ks_commit = "s512:" + ("91" * 64)
    policy_update = validate(
        "auth.policy_update",
        {
            "schema": "wwaa-poc/auth.policy_update/1",
            "account_id": account_id,
            "expected_policy_epoch": expected_epoch,
            "policy_epoch": new_epoch,
            "active_policy_root": POLICY_ROOT_E2,
            "predecessor_update_digest": None,
            "keyset_commitment": new_ks_commit,
        },
    )
    raw_bytes = dumps(policy_update)
    payload_digest = digest_text(record_digest("auth.policy_update", policy_update))
    req_digest = make_approval_request_digest(f"{request_seed}:{payload_digest}")
    resp = ApprovalRequestCardResponse(
        approval_request_digest=req_digest,
        kind="EPOCH_BUMP",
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
            active_policy_root=POLICY_ROOT_E2,
            keyset_commitment=new_ks_commit,
            new_delegate_key_id=DELEGATE_KEY_ID_2,
            predecessor_update_digest=None,
        ),
    )
    return resp, policy_update


def make_rebind_card_response(
    *,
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
            "new_delegate_key_id": DELEGATE_KEY_ID_2,
            "writer_fence": WRITER_FENCE_DIGEST,
            "predecessor_update_digest": None,
        },
    )
    raw_bytes = dumps(rebind)
    payload_digest = digest_text(record_digest("client.rebind", rebind))
    req_digest = make_approval_request_digest(f"{request_seed}:{payload_digest}")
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
            new_delegate_key_id=DELEGATE_KEY_ID_2,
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
) -> tuple[ApprovalRequestCardResponse, dict[str, Any]]:
    """Construct a valid ``ACTION_APPROVAL`` card response backed by canonical ``action_intent``."""
    intent = validate(
        "action_intent",
        {
            "schema": "wwaa-poc/action_intent/1",
            "client_profile": "WWAAA-CLIENT/1.0",
            "original_operation_id": "op-exact-1",
            "principal_id": account_id,
            "delegate_id": f"delegate-{account_id}",
            "recipient_authority_id": "acct-peer-1",
            "endpoint_binding": "endpoint-peer-1",
            "action_kind": "PAY_HOLD",
            "purpose": "demo:settle",
            "data_scope_digest": "s512:" + ("a1" * 64),
            "payload_digest": "s512:" + ("a2" * 64),
            "procedure_digest": None,
            "runtime_profile_digest": None,
            "execution_params_digest": "s512:" + ("a3" * 64),
            "term_cid": TERM_CID_SAMPLE,
            "prior_binding_digest": None,
            "all_in_asset_limits": [
                {"asset_id": FIXTURE_ASSET_ID, "max_amount": "500391598"}
            ],
            "source_manifest_digest": "s512:" + ("a4" * 64),
            "audience": "acct-peer-1",
            "nonce": "ab" * 16,
            "expires_at": expires_at,
        },
    )
    raw_bytes = dumps(intent)
    payload_digest = digest_text(record_digest("action_intent", intent))
    req_digest = make_approval_request_digest(f"{request_seed}:{payload_digest}")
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
            action_kind=ActionKind.PAY_HOLD,
            recipient_authority_id="acct-peer-1",
            term_cid=TERM_CID_SAMPLE,
            all_in_asset_limits=[
                AssetLimitSummary(
                    asset_id=FIXTURE_ASSET_ID,
                    exponent=FIXTURE_ASSET_EXPONENT,
                    max_amount="500391598",
                )
            ],
            expires_at=expires_at,
        ),
    )
    return resp, intent


@dataclass
class ConsoleHarness:
    """Complete in-process owner console wired to real cold-device and contract fakes."""

    app: Any
    service: OwnerConsoleService
    config: OwnerConsoleConfig
    directory: GenesisDirectory
    audit_log: OutcomeAuditLog
    security_store: SessionSecurityStore
    node1_backend: FakeOwnerBackend
    node2_backend: FakeOwnerBackend
    sequencer_backend: FakeSequencerBackend
    cold_device: ColdDeviceFixture
    _owner_clients: list[OwnerClient] = field(default_factory=list)
    _seq_client: SequencerClient | None = None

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
    """Build a fresh owner console instance per test sharing the session cold device."""
    genesis_path = write_genesis_file(tmp_path / "genesis.json", cold_device)
    data_dir = tmp_path / "data"
    config = OwnerConsoleConfig(
        ui_bind="127.0.0.1:8088",
        public_origin=PUBLIC_ORIGIN,
        cold_socket=cold_device.socket_path,
        genesis_file=genesis_path,
        data_dir=data_dir,
        ledger_url="http://ledger-sequencer:7200",
    )
    directory = load_genesis_directory(genesis_path)
    audit_log = OutcomeAuditLog(config.audit_log_path)
    security_store = SessionSecurityStore()

    node1_backend = FakeOwnerBackend(node_id=NODE_PRIMARY, account_id=OWNER_PRIMARY)
    node2_backend = FakeOwnerBackend(node_id=NODE_SECONDARY, account_id=OWNER_SECONDARY)
    owner_app1 = create_owner_app(node1_backend)
    owner_app2 = create_owner_app(node2_backend)
    client1 = OwnerClient(f"http://{NODE_PRIMARY}:7000", transport=SyncASGITransport(owner_app1))
    client2 = OwnerClient(f"http://{NODE_SECONDARY}:7000", transport=SyncASGITransport(owner_app2))

    seq_backend = FakeSequencerBackend(
        current_epoch=10,
        observed_epoch=10,
        max_status_age=24,
        cold_device=cold_device,
    )
    seq_app = create_sequencer_app(seq_backend)
    seq_client = SequencerClient("http://ledger-sequencer:7200", transport=SyncASGITransport(seq_app))

    service = OwnerConsoleService(
        config=config,
        directory=directory,
        audit_log=audit_log,
        cold_client=cold_device.client,
        owner_clients={
            NODE_PRIMARY: client1,
            NODE_SECONDARY: client2,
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
        sequencer_backend=seq_backend,
        cold_device=cold_device,
        _owner_clients=[client1, client2],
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

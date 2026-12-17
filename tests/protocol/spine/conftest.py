"""Real signing fixtures shared by the SPINE tests."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

import pytest
from wwaa_core.canonical import dumps
from wwaa_core.crypto_pq import SUITE_SLH_DSA_128F, SUITE_SLH_DSA_128S
from wwaa_core.crypto_pq.secret import KeyPair, generate_sig_keypair, sign
from wwaa_core.dst import digest_text, object_digest
from wwaa_core.spine import KeySnapshot, PromotionRequest, decision_body
from wwaa_core.types.examples import D


def key_record(pair: KeyPair, suite: str = SUITE_SLH_DSA_128F) -> dict[str, Any]:
    return {
        "schema": "wwaa-poc/key/1",
        "suite_id": suite,
        "public_key": pair.public_key.hex(),
    }


@pytest.fixture(scope="session")
def adjudicator() -> KeyPair:
    return generate_sig_keypair(SUITE_SLH_DSA_128F)


@pytest.fixture(scope="session")
def wrong_adjudicator() -> KeyPair:
    return generate_sig_keypair(SUITE_SLH_DSA_128F)


@pytest.fixture(scope="session")
def cold_root() -> KeyPair:
    return generate_sig_keypair(SUITE_SLH_DSA_128S)


@pytest.fixture(scope="session")
def snapshot(adjudicator: KeyPair, cold_root: KeyPair) -> KeySnapshot:
    adjudicator_record = key_record(adjudicator)
    cold_record = key_record(cold_root, SUITE_SLH_DSA_128S)
    adjudicator_id = digest_text(object_digest("key", adjudicator_record))
    cold_id = digest_text(object_digest("key", cold_record))
    keyset = {
        "schema": "wwaa-poc/keyset/1",
        "account_id": "acct-a",
        "policy_epoch": "1",
        "delegate_key_ids": [],
        "adjudicator_key_ids": [adjudicator_id],
        "kem_key_id": None,
        "cold_root_key_id": cold_id,
    }
    return KeySnapshot(
        keyset=keyset,
        adjudicator_key=adjudicator_record,
        cold_root_key=cold_record,
        execution_domain_digest=D(700),
        node_id="node-1",
    )


def sign_payload(
    payload: Mapping[str, Any],
    type_id: str,
    purpose: str,
    operation_id: str,
    pair: KeyPair,
    snapshot: KeySnapshot,
    *,
    authority_id: str | None = None,
    not_before: str = "0",
    expires_at: str = "100000",
) -> dict[str, Any]:
    """Sign a frozen payload through its real canonical signed context."""
    record = key_record(pair, pair_suite(pair, snapshot))
    suite = record["suite_id"]
    ctx = {
        "schema": "wwaa-poc/signed.context/1",
        "protocol_id": "wwaa-poc",
        "profile_version": "1",
        "suite_id": suite,
        "execution_domain_digest": snapshot.execution_domain_digest,
        "account_id": snapshot.keyset["account_id"],
        "policy_epoch": snapshot.keyset["policy_epoch"],
        "authority_id": snapshot.node_id if authority_id is None else authority_id,
        "purpose": purpose,
        "audience": snapshot.node_id,
        "operation_id": operation_id,
        "nonce": "42" * 16,
        "validity_and_fence": {"not_before": not_before, "expires_at": expires_at, "writer_fence": None},
        "keyset_commitment": digest_text(object_digest("keyset", snapshot.keyset)),
        "payload_digest": digest_text(object_digest(type_id, dict(payload))),
    }
    signature = sign(suite, pair.secret_key, dumps(ctx))
    return {
        "schema": "wwaa-poc/signature.block/1",
        "alg": suite,
        "key_id": digest_text(object_digest("key", record)),
        "sig": signature.hex(),
        "ctx": ctx,
    }


def pair_suite(pair: KeyPair, snapshot: KeySnapshot) -> str:
    cold_public = snapshot.cold_root_key["public_key"]
    return SUITE_SLH_DSA_128S if pair.public_key.hex() == cold_public else SUITE_SLH_DSA_128F


def owner_approval(request: PromotionRequest, snapshot: KeySnapshot) -> dict[str, Any]:
    return {
        "schema": "wwaa-poc/spine.owner_approval/1",
        "kind": "PROMOTION_APPROVAL",
        "subject_digest": request.target_revision_id,
        "account_id": snapshot.keyset["account_id"],
        "node_id": snapshot.node_id,
        "expires_at": "100000",
    }


def sign_decision(
    request: PromotionRequest,
    pair: KeyPair,
    snapshot: KeySnapshot,
    *,
    approval: Mapping[str, Any] | None = None,
    outcome: str = "PROMOTE",
    not_before: str = "0",
    expires_at: str = "100000",
) -> tuple[dict[str, Any], dict[str, Any]]:
    body = decision_body(request, approval, outcome=outcome)
    return body, sign_payload(
        body,
        "spine.promotion_decision",
        "SPINE_DECISION",
        request.request_id,
        pair,
        snapshot,
        not_before=not_before,
        expires_at=expires_at,
    )


def sign_console_approval(
    approval: Mapping[str, Any],
    pair: KeyPair,
    snapshot: KeySnapshot,
    *,
    ledger_epoch: int,
) -> dict[str, Any]:
    """Sign with the owner console's authority, audience, operation, and epoch convention."""
    approval_digest = digest_text(object_digest("spine.owner_approval", dict(approval)))
    return sign_payload(
        approval,
        "spine.owner_approval",
        "APPROVAL",
        f"approval-{approval_digest[5:21]}",
        pair,
        snapshot,
        authority_id=snapshot.keyset["account_id"],
        not_before=str(ledger_epoch),
        expires_at=str(approval["expires_at"]),
    )


def snapshot_at_epoch(snapshot: KeySnapshot, policy_epoch: int) -> KeySnapshot:
    """Return the same enrolled keys under another attested policy epoch."""
    keyset = dict(snapshot.keyset)
    keyset["policy_epoch"] = str(policy_epoch)
    return KeySnapshot(
        keyset=keyset,
        adjudicator_key=snapshot.adjudicator_key,
        cold_root_key=snapshot.cold_root_key,
        execution_domain_digest=snapshot.execution_domain_digest,
        node_id=snapshot.node_id,
    )

"""Session keys and signatures for WWAP tests.

SLH-DSA-128f signing and FrodoKEM key generation run once per session.
There is no 128s signature in this directory. Hypothesis must not try to
write a database onto the read-only test mount.
"""

from __future__ import annotations

import secrets
from dataclasses import dataclass
from typing import Any

import pytest
from hypothesis import settings
from wwaa_core.canonical import format_hex
from wwaa_core.crypto_pq import SUITE_FRODOKEM_640_SHAKE, SUITE_SLH_DSA_128F
from wwaa_core.crypto_pq.secret import generate_kem_keypair, generate_sig_keypair, sign
from wwaa_core.types import example_for, validate
from wwaa_core.types.examples import D
from wwaa_core.wwap import (
    AccountSnapshot,
    attach_signature,
    discovery_request,
    key_id_for,
    keyset_commitment_for,
    pin,
    prepare_signed_context,
    seal_to_recipient,
    sealed_delivery,
)
from wwaa_core.wwap._codec import schema

settings.register_profile(
    "wwap",
    database=None,
    deadline=None,
    derandomize=True,
    print_blob=False,
)
settings.load_profile("wwap")

SENDER = "acct-a"
AUDIENCE = "acct-b"
EPOCH = 1
NOT_BEFORE = 10
EXPIRES_AT = 20
LEDGER_EPOCH = 15
LEDGER = "ledger-issuer"
EXECUTION_DOMAIN = D(1)
SLOT = "poc:alpha"
KIND = "poc:mark"
SEALED_OPERATION = "op-sealed-1"
PLAINTEXT = b"poc-static-code"


def _key_record(suite: str, public_key: bytes) -> dict[str, Any]:
    return validate(
        "key",
        {"schema": schema("key"), "suite_id": suite, "public_key": format_hex(public_key)},
    )


def _sign(
    payload_type: str,
    payload: dict[str, Any],
    *,
    secret_key: bytes,
    key_id: str,
    account_id: str,
    audience: str,
    operation_id: str,
    nonce: bytes,
    commitment: str,
    authority_id: str,
) -> dict[str, Any]:
    material = prepare_signed_context(
        suite_id=SUITE_SLH_DSA_128F,
        execution_domain_digest=EXECUTION_DOMAIN,
        account_id=account_id,
        policy_epoch=EPOCH,
        authority_id=authority_id,
        audience=audience,
        operation_id=operation_id,
        nonce=nonce,
        not_before=NOT_BEFORE,
        expires_at=EXPIRES_AT,
        keyset_commitment=commitment,
        payload_type=payload_type,
        payload=payload,
    )
    signature = sign(SUITE_SLH_DSA_128F, secret_key, material.canonical_bytes)
    return attach_signature(
        {"schema": schema("wwap.envelope"), "v": 1, "type": payload_type, "payload": payload, "att": []},
        material,
        key_id=key_id,
        signature=signature,
    )


def _block(payload: dict[str, Any], payload_type: str, **kwargs: Any) -> dict[str, Any]:
    """One detached signature block over ``payload``. Used for co-signing.

    ``secret_key`` and ``key_id`` are not fields of the signed context. They
    are taken out before the context is built so the signer input is only the
    canonical context bytes.
    """
    secret_key = kwargs.pop("secret_key")
    key_id = kwargs.pop("key_id")
    material = prepare_signed_context(payload_type=payload_type, payload=payload, **kwargs)
    signature = sign(SUITE_SLH_DSA_128F, secret_key, material.canonical_bytes)
    return validate(
        "signature.block",
        {
            "schema": schema("signature.block"),
            "alg": SUITE_SLH_DSA_128F,
            "key_id": key_id,
            "sig": format_hex(signature),
            "ctx": material.context,
        },
    )


def _signed_pair(
    statement: dict[str, Any],
    *,
    audience_a: str,
    audience_b: str,
    operation_a: str,
    operation_b: str,
    sender_secret: bytes,
    other_secret: bytes,
    sender_key_id: str,
    other_key_id: str,
    commitment: str,
    other_commitment: str,
    common: dict[str, Any],
) -> dict[str, Any]:
    """Two real signatures over one statement. Each block names the audience it is given."""
    block_a = _block(
        statement,
        "obs.statement",
        secret_key=sender_secret,
        key_id=sender_key_id,
        account_id=SENDER,
        authority_id="authority-a",
        audience=audience_a,
        operation_id=operation_a,
        nonce=secrets.token_bytes(16),
        keyset_commitment=commitment,
        **common,
    )
    block_b = _block(
        statement,
        "obs.statement",
        secret_key=other_secret,
        key_id=other_key_id,
        account_id=AUDIENCE,
        authority_id="authority-b",
        audience=audience_b,
        operation_id=operation_b,
        nonce=secrets.token_bytes(16),
        keyset_commitment=other_commitment,
        **common,
    )
    return validate(
        "obs.cosigned",
        {"schema": schema("obs.cosigned"), "statement": statement, "att": [block_a, block_b]},
    )


@dataclass(frozen=True)
class World:
    """Real keys and the signed objects the tests tamper. Built once per session."""

    snapshot: AccountSnapshot
    envelope: dict[str, Any]
    sealed_envelope: dict[str, Any]
    box: Any
    plaintext: bytes
    term_cid: str
    sealed_operation_id: str
    statement: dict[str, Any]
    cosigned: dict[str, Any]
    peer_cosigned: dict[str, Any]
    ledger_cosigned: dict[str, Any]
    same_key: dict[str, Any]
    sender_key_id: str
    other_key_id: str
    cosign_keys: dict[str, dict[str, Any]]
    kem_key_id: str
    other_kem_key_id: str
    kem_secret: bytes
    other_kem_secret: bytes
    slot: str
    sender: str
    audience: str
    ledger_id: str
    ledger_epoch: int


@pytest.fixture(scope="session")
def world() -> World:
    sender_kp = generate_sig_keypair(SUITE_SLH_DSA_128F)
    other_kp = generate_sig_keypair(SUITE_SLH_DSA_128F)
    kem_kp = generate_kem_keypair(SUITE_FRODOKEM_640_SHAKE)
    other_kem_kp = generate_kem_keypair(SUITE_FRODOKEM_640_SHAKE)

    sender_record = _key_record(SUITE_SLH_DSA_128F, sender_kp.public_key)
    other_record = _key_record(SUITE_SLH_DSA_128F, other_kp.public_key)
    kem_record = _key_record(SUITE_FRODOKEM_640_SHAKE, kem_kp.public_key)
    other_kem_record = _key_record(SUITE_FRODOKEM_640_SHAKE, other_kem_kp.public_key)
    sender_key_id = key_id_for(sender_record)
    other_key_id = key_id_for(other_record)
    kem_key_id = key_id_for(kem_record)
    other_kem_key_id = key_id_for(other_kem_record)

    sender_keyset = validate(
        "keyset",
        {
            "schema": schema("keyset"),
            "account_id": SENDER,
            "policy_epoch": "1",
            "delegate_key_ids": [sender_key_id],
            "adjudicator_key_ids": [],
            "kem_key_id": D(22),
            "cold_root_key_id": D(23),
        },
    )
    commitment = keyset_commitment_for(sender_keyset)
    policy = validate(
        "account.policy_state",
        {
            "schema": schema("account.policy_state"),
            "account_id": SENDER,
            "policy_epoch": "1",
            "keyset_commitment": commitment,
            "active_policy_root": D(24),
            "predecessor_update_digest": None,
            "checkpoint_digest": D(25),
        },
    )
    snapshot = AccountSnapshot(
        policy_state=policy,
        keyset=sender_keyset,
        keys={sender_key_id: sender_record},
        stale=False,
    )

    interest = discovery_request(topic_prefix="poc", coarse_scope="poc:summary", max_results=20)
    envelope = _sign(
        "route.interest",
        interest["payload"],
        secret_key=sender_kp.secret_key,
        key_id=sender_key_id,
        account_id=SENDER,
        audience=AUDIENCE,
        operation_id="op-interest-1",
        nonce=secrets.token_bytes(16),
        commitment=commitment,
        authority_id="authority-a",
    )

    terms = example_for("terms")
    app_terms = terms.pop("app_terms")
    pinned = pin(terms, app_terms)
    box = seal_to_recipient(
        recipient_kem_public_key=kem_kp.public_key,
        plaintext=PLAINTEXT,
        term_cid=pinned.term_cid,
        operation_id=SEALED_OPERATION,
        recipient_key_id=kem_key_id,
    )
    release = sealed_delivery(
        order_ref=D(67),
        sender_authority_id=SENDER,
        recipient_authority_id=AUDIENCE,
        resource_ref=D(68),
        not_before=NOT_BEFORE,
        expires_at=EXPIRES_AT,
        revocation_rule_digest=D(69),
        box=box,
    )
    sealed_envelope = _sign(
        "access.release",
        release["payload"],
        secret_key=sender_kp.secret_key,
        key_id=sender_key_id,
        account_id=SENDER,
        audience=AUDIENCE,
        operation_id=SEALED_OPERATION,
        nonce=secrets.token_bytes(16),
        commitment=commitment,
        authority_id="authority-a",
    )

    statement = validate(
        "obs.statement",
        {
            "schema": schema("obs.statement"),
            "subject_ref": D(70),
            "role": "poc:observer",
            "kind": KIND,
            "observation_slot": SLOT,
            "observed_at": "15",
            "measurements_digest": D(71),
            "previous_digest": None,
        },
    )
    other_keyset = validate(
        "keyset",
        {
            "schema": schema("keyset"),
            "account_id": AUDIENCE,
            "policy_epoch": "1",
            "delegate_key_ids": [other_key_id],
            "adjudicator_key_ids": [],
            "kem_key_id": other_kem_key_id,
            "cold_root_key_id": D(26),
        },
    )
    other_commitment = keyset_commitment_for(other_keyset)
    common = {
        "suite_id": SUITE_SLH_DSA_128F,
        "execution_domain_digest": EXECUTION_DOMAIN,
        "policy_epoch": EPOCH,
        "not_before": NOT_BEFORE,
        "expires_at": EXPIRES_AT,
    }
    block_a = _block(
        statement,
        "obs.statement",
        secret_key=sender_kp.secret_key,
        key_id=sender_key_id,
        account_id=SENDER,
        authority_id="authority-a",
        audience=AUDIENCE,
        operation_id="op-obs-a",
        nonce=secrets.token_bytes(16),
        keyset_commitment=commitment,
        **common,
    )
    block_b = _block(
        statement,
        "obs.statement",
        secret_key=other_kp.secret_key,
        key_id=other_key_id,
        account_id=AUDIENCE,
        authority_id="authority-b",
        audience=AUDIENCE,
        operation_id="op-obs-b",
        nonce=secrets.token_bytes(16),
        keyset_commitment=other_commitment,
        **common,
    )
    block_a_again = _block(
        statement,
        "obs.statement",
        secret_key=sender_kp.secret_key,
        key_id=sender_key_id,
        account_id=SENDER,
        authority_id="authority-a",
        audience=AUDIENCE,
        operation_id="op-obs-a2",
        nonce=secrets.token_bytes(16),
        keyset_commitment=commitment,
        **common,
    )
    cosigned = validate(
        "obs.cosigned",
        {"schema": schema("obs.cosigned"), "statement": statement, "att": [block_a, block_b]},
    )
    pair_keys = {
        "sender_secret": sender_kp.secret_key,
        "other_secret": other_kp.secret_key,
        "sender_key_id": sender_key_id,
        "other_key_id": other_key_id,
        "commitment": commitment,
        "other_commitment": other_commitment,
        "common": common,
    }
    # Each block names the other party: the retired peer-to-peer form.
    peer_cosigned = _signed_pair(
        statement,
        audience_a=AUDIENCE,
        audience_b=SENDER,
        operation_a="op-obs-peer-a",
        operation_b="op-obs-peer-b",
        **pair_keys,
    )
    # Both blocks name the ledger.
    ledger_cosigned = _signed_pair(
        statement,
        audience_a=LEDGER,
        audience_b=LEDGER,
        operation_a="op-obs-ledger-a",
        operation_b="op-obs-ledger-b",
        **pair_keys,
    )
    same_key = {"statement": statement, "att": [block_a, block_a_again]}

    return World(
        snapshot=snapshot,
        envelope=envelope,
        sealed_envelope=sealed_envelope,
        box=box,
        plaintext=PLAINTEXT,
        term_cid=pinned.term_cid,
        sealed_operation_id=SEALED_OPERATION,
        statement=statement,
        cosigned=cosigned,
        peer_cosigned=peer_cosigned,
        ledger_cosigned=ledger_cosigned,
        same_key=same_key,
        sender_key_id=sender_key_id,
        other_key_id=other_key_id,
        cosign_keys={sender_key_id: sender_record, other_key_id: other_record},
        kem_key_id=kem_key_id,
        other_kem_key_id=other_kem_key_id,
        kem_secret=kem_kp.secret_key,
        other_kem_secret=other_kem_kp.secret_key,
        slot=SLOT,
        sender=SENDER,
        audience=AUDIENCE,
        ledger_id=LEDGER,
        ledger_epoch=LEDGER_EPOCH,
    )

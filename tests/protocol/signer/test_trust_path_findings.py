"""Regression tests for independent trust-path review findings 3, 6, and 10.

Every test uses real post-quantum cryptography (SLH-DSA-128f/128s, FrodoKEM)
and real daemon subprocesses on Unix sockets under ``/tmp``.
"""

from __future__ import annotations

import copy
import os
import secrets
import stat
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
from wwaa_core.actions import ActionKind
from wwaa_core.canonical import dumps, encode_frame
from wwaa_core.crypto_pq import SUITE_SLH_DSA_128F, SUITE_SLH_DSA_128S
from wwaa_core.crypto_pq.public import verify as pq_verify
from wwaa_core.crypto_pq.secret import generate_sig_keypair
from wwaa_core.crypto_pq.secret import sign as pq_sign
from wwaa_core.dst import FIXTURE_ASSET_ID, digest_text
from wwaa_core.errors import ReasonCode
from wwaa_core.mandates import (
    SignedMandate,
    build_mandate_signed_context,
    build_root_mandate,
    make_key_record,
    mandate_digest,
)
from wwaa_core.types import example_for, record_digest
from wwaa_core.types.signing import SignerOp, SignerResult, SignPurpose
from wwaa_ledger.quorum import SigningProfile
from wwaa_services.bootstrap import (
    PublicKeyBundle,
    build_genesis,
    read_cold_device_public_record,
    read_signer_public_record,
    write_validator_public_record,
)
from wwaa_services.isolated_signer.client import IsolatedSignerClient
from wwaa_services.isolated_signer.daemon.audit import verify_audit_log
from wwaa_services.isolated_signer.daemon.keystore import compute_key_id

from .conftest import (
    ACTIVE_POLICY_ROOT,
    CHECKPOINT_DIGEST,
    DELEGATE_A_ID,
    EXECUTION_DOMAIN_DIGEST,
    OWNER_A,
    OWNER_B,
    ColdDeviceHandle,
    IsolatedSignerHandle,
    make_signed_context,
    stop_process,
    wait_for_file,
)

pytestmark = pytest.mark.crypto

NODE_A = "node-alpha"


def _build_minimal_genesis_bytes(
    tmp_dir: Path,
    *,
    signer_pub_dir: Path,
    cold_pub_dir: Path,
) -> bytes:
    """Build a real canonical genesis.json via ``wwaa_services.bootstrap.build_genesis``."""
    val_dir = tmp_dir / f"val_pub_{secrets.token_hex(4)}"
    val_recs = {}
    for vid in ("validator-1", "validator-2", "validator-3"):
        kp = generate_sig_keypair(SUITE_SLH_DSA_128F)
        vdir = val_dir / vid
        write_validator_public_record(
            vdir,
            validator_id=vid,
            suite_id=SUITE_SLH_DSA_128F,
            public_key=kp.public_key,
            signing_profile=SigningProfile.TEST_128F,
        )
        from wwaa_services.bootstrap import read_validator_public_record

        val_recs[vid] = read_validator_public_record(vdir, holder_id=vid)

    signer_rec = read_signer_public_record(signer_pub_dir, holder_id="alpha-signer")
    cold_rec = read_cold_device_public_record(cold_pub_dir, holder_id="cold-device")
    bundle = PublicKeyBundle(
        signers={"alpha-signer": signer_rec},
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
            "issuer": "ledger-sequencer",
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
    }
    peers: dict[str, Any] = {
        "schema": "wwaa-poc/peers/1",
        "version": 1,
        "ledger_sequencer_url": "http://127.0.0.1:7200",
        "owner_console_url": "http://127.0.0.1:8088",
        "nodes": {
            NODE_A: {
                "url": "http://127.0.0.1:7000",
                "api_url": "http://127.0.0.1:7100/agent/v1",
            }
        },
        "validators": {
            "validator-1": {"url": "http://127.0.0.1:7301"},
            "validator-2": {"url": "http://127.0.0.1:7302"},
            "validator-3": {"url": "http://127.0.0.1:7303"},
        },
    }
    genesis = build_genesis(seed, bundle, peers, signing_profile=SigningProfile.TEST_128F)
    return genesis.canonical_bytes


def _write_other_signer_pub_dir(target_dir: Path) -> None:
    """Write a syntactically valid signer public_keys.json for a DIFFERENT signer keypair."""
    target_dir.mkdir(parents=True, exist_ok=True)
    from wwaa_core.crypto_pq import SUITE_FRODOKEM_640_SHAKE
    from wwaa_core.crypto_pq.secret import generate_kem_keypair

    del_kp = generate_sig_keypair(SUITE_SLH_DSA_128F)
    adj_kp = generate_sig_keypair(SUITE_SLH_DSA_128F)
    kem_kp = generate_kem_keypair(SUITE_FRODOKEM_640_SHAKE)
    doc = {
        "delegate": {
            "key_id": compute_key_id(SUITE_SLH_DSA_128F, del_kp.public_key),
            "key": make_key_record(SUITE_SLH_DSA_128F, del_kp.public_key),
        },
        "adjudicator": {
            "key_id": compute_key_id(SUITE_SLH_DSA_128F, adj_kp.public_key),
            "key": make_key_record(SUITE_SLH_DSA_128F, adj_kp.public_key),
        },
        "kem": {
            "key_id": compute_key_id(SUITE_FRODOKEM_640_SHAKE, kem_kp.public_key),
            "key": make_key_record(SUITE_FRODOKEM_640_SHAKE, kem_kp.public_key),
        },
    }
    (target_dir / "public_keys.json").write_bytes(dumps(doc))


@pytest.mark.xfail(
    strict=True,
    reason="Finding 6: signer currently starts without a cold-root pin or genesis path",
)
def test_finding_6_signer_refuses_start_without_pin_or_genesis_path(tmp_path: Path) -> None:
    """A signer configured with neither a cold-root pin nor a genesis path must refuse to start."""
    base = tmp_path / "no_pin_no_genesis"
    sock_dir = base / "sock"
    keys_dir = base / "keys"
    ready_file = base / "ready"
    env = dict(os.environ)
    env.pop("WWAA_COLD_ROOT_KEY_FILE", None)
    env.pop("WWAA_GENESIS_PATH", None)
    cmd = [
        sys.executable,
        "-m",
        "wwaa_services.isolated_signer",
        "--socket-dir",
        str(sock_dir),
        "--keys-dir",
        str(keys_dir),
        "--allowed-uids",
        str(os.geteuid()),
        "--account-id",
        OWNER_A,
        "--ready-file",
        str(ready_file),
    ]
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
    try:
        try:
            proc.communicate(timeout=10)
        except subprocess.TimeoutExpired:
            stop_process(proc)
            pytest.fail("signer started and stayed alive with neither a cold-root pin nor a genesis path")
        assert proc.returncode != 0
        assert not (sock_dir / "delegate.sock").exists()
    finally:
        stop_process(proc)


@pytest.mark.slow
@pytest.mark.xfail(
    strict=True,
    reason="Finding 6: signer lacks --genesis-path lazy cold-root pinning and allows unpinned requests",
)
def test_finding_6_lazy_genesis_pinning_and_wrong_genesis_refusal(
    tmp_path: Path,
    cold_device: ColdDeviceHandle,
) -> None:
    """Signer starts before genesis exists, refuses until valid genesis names its delegate key, then persists pin."""
    base = tmp_path / "lazy_genesis_signer"
    sock_dir = base / "sock"
    keys_dir = base / "keys"
    pub_dir = base / "pub"
    audit_log = keys_dir / "audit.jsonl"
    ready_file = base / "ready"
    genesis_path = base / "genesis" / "genesis.json"

    env = dict(os.environ)
    env.pop("WWAA_COLD_ROOT_KEY_FILE", None)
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
        "--audit-log",
        str(audit_log),
        "--allowed-uids",
        str(os.geteuid()),
        "--account-id",
        OWNER_A,
        "--genesis-path",
        str(genesis_path),
        "--ready-file",
        str(ready_file),
    ]
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
    try:
        wait_for_file(ready_file, proc)
        client = IsolatedSignerClient(sock_dir)

        # Public key export and GET_PUBLIC work before genesis exists.
        del_pub = client.get_public("delegate", account_id=OWNER_A)
        assert del_pub.ok and del_pub.public_key is not None and del_pub.key_id is not None

        # 1. Before genesis exists: APPLY_POLICY_UPDATE is refused with VERIFICATION_UNAVAILABLE.
        pu = cold_device.policy_update_payload
        pu_digest = digest_text(record_digest("auth.policy_update", pu))
        ack_ctx = make_signed_context(
            account_id=OWNER_A,
            purpose=SignPurpose.POLICY_ACK,
            payload_digest=pu_digest,
            policy_epoch="2",
            operation_id="op-f6-before-genesis",
        )
        res_before = client.apply_policy_update(
            account_id=OWNER_A,
            m=ack_ctx,
            policy_update=pu,
            cold_root_signature=cold_device.policy_update_sig_block,
        )
        assert res_before.result is SignerResult.REFUSED
        assert res_before.code is ReasonCode.VERIFICATION_UNAVAILABLE
        assert res_before.signature is None

        # 2. Before genesis exists: SIGN_DISPATCH with a rogue self-made 128s root is refused (VERIFICATION_UNAVAILABLE).
        rogue_kp = generate_sig_keypair(SUITE_SLH_DSA_128S)
        rogue_key_rec = make_key_record(SUITE_SLH_DSA_128S, rogue_kp.public_key)
        rogue_kid = compute_key_id(SUITE_SLH_DSA_128S, rogue_kp.public_key)
        rogue_root = build_root_mandate(
            mandate_id="mandate-rogue-1",
            principal_id=OWNER_A,
            delegate_id=DELEGATE_A_ID,
            audience="aud-alpha",
            policy_digest=ACTIVE_POLICY_ROOT,
            allowed_actions=(ActionKind.PAY_HOLD,),
            recipient_rules=("acct-counterparty",),
            purpose_rules=("poc:spend",),
            data_scope=("poc:summary",),
            per_asset_limits={FIXTURE_ASSET_ID: 600_000_000},
            fee_limits={FIXTURE_ASSET_ID: 10_000_000},
            budget_authority_id="budget-rogue",
            expires_at=200,
            issuer_key_id=rogue_kid,
            depth_remaining=1,
        )
        rogue_ctx = build_mandate_signed_context(
            rogue_root,
            execution_domain_digest=EXECUTION_DOMAIN_DIGEST,
            policy_epoch=1,
            authority_id=OWNER_A,
            operation_id="op-rogue-root",
            nonce=secrets.token_hex(16),
            not_before=1,
            expires_at=200,
            keyset_commitment_digest=cold_device.owner_a_keyset_commitment,
        )
        rogue_sig = pq_sign(SUITE_SLH_DSA_128S, rogue_kp.secret_key, dumps(rogue_ctx))
        rogue_signed = SignedMandate(
            body=rogue_root,
            signature={
                "schema": "wwaa-poc/signature.block/1",
                "alg": SUITE_SLH_DSA_128S,
                "key_id": rogue_kid,
                "sig": rogue_sig.hex(),
                "ctx": rogue_ctx,
            },
        )
        dispatch = example_for("dispatch.envelope")
        disp_ctx = make_signed_context(
            account_id=OWNER_A,
            purpose=SignPurpose.DISPATCH,
            payload_digest=digest_text(record_digest("dispatch.envelope", dispatch)),
            authority_id=DELEGATE_A_ID,
            policy_epoch="1",
            not_before="1",
            expires_at="200",
        )
        res_rogue = client.sign_dispatch(
            account_id=OWNER_A,
            m=disp_ctx,
            payload=dispatch,
            evidence={
                "mandate_chain": [mandate_digest(rogue_root)],
                "approval_digest": None,
                "policy_head_digest": CHECKPOINT_DIGEST,
            },
            mandate_chain=(rogue_signed,),
            public_keys={rogue_kid: rogue_key_rec},
        )
        assert res_rogue.result is SignerResult.REFUSED
        assert res_rogue.code is ReasonCode.VERIFICATION_UNAVAILABLE
        assert res_rogue.signature is None

        # 3. Wrong genesis (different delegate key for OWNER_A): refused AND must NOT persist a pin!
        wrong_pub_dir = base / "wrong_signer_pub"
        _write_other_signer_pub_dir(wrong_pub_dir)
        genesis_path.parent.mkdir(parents=True, exist_ok=True)
        genesis_path.write_bytes(
            _build_minimal_genesis_bytes(
                base,
                signer_pub_dir=wrong_pub_dir,
                cold_pub_dir=cold_device.pub_dir,
            )
        )
        res_wrong_gen = client.apply_policy_update(
            account_id=OWNER_A,
            m=ack_ctx,
            policy_update=pu,
            cold_root_signature=cold_device.policy_update_sig_block,
        )
        assert res_wrong_gen.result is SignerResult.REFUSED
        assert res_wrong_gen.code is ReasonCode.VERIFICATION_UNAVAILABLE
        state_doc = validate_state_json(keys_dir / "state.json")
        assert state_doc["pinned_cold_root"] is None

        # 4. Real genesis naming THIS signer's delegate public key: pins atomically and succeeds!
        genesis_path.write_bytes(
            _build_minimal_genesis_bytes(
                base,
                signer_pub_dir=pub_dir,
                cold_pub_dir=cold_device.pub_dir,
            )
        )
        res_ok = client.apply_policy_update(
            account_id=OWNER_A,
            m=ack_ctx,
            policy_update=pu,
            cold_root_signature=cold_device.policy_update_sig_block,
        )
        assert res_ok.ok and res_ok.signature is not None
        assert pq_verify(SUITE_SLH_DSA_128F, del_pub.public_key, dumps(ack_ctx), res_ok.signature)

        state_after = validate_state_json(keys_dir / "state.json")
        assert state_after["pinned_cold_root_key_id"] == cold_device.cold_root_a_key_id
        assert stat.S_IMODE(os.stat(keys_dir / "state.json").st_mode) == 0o600
        assert verify_audit_log(audit_log)
    finally:
        stop_process(proc)


def validate_state_json(path: Path) -> dict[str, Any]:
    from wwaa_core.canonical import loads_strict

    doc = loads_strict(path.read_bytes(), reject_noncanonical=True)
    assert isinstance(doc, dict)
    return doc


@pytest.mark.xfail(
    strict=True,
    reason="Finding 10: signer currently signs PROCEDURES promotion when owner_approval_signature is omitted",
)
def test_finding_10_procedures_promotion_refused_without_owner_approval_signature(
    isolated_signer: IsolatedSignerHandle,
    cold_device: ColdDeviceHandle,
) -> None:
    """A Procedures promotion decision without owner_approval_signature must be refused (APPROVAL_REQUIRED)."""
    client = isolated_signer.client
    approval_digest = digest_text(record_digest("spine.owner_approval", cold_device.approval_payload))
    promo = example_for("spine.promotion_decision")
    promo["spine_class"] = "PROCEDURES"
    promo["outcome"] = "PROMOTE"
    promo["target_revision_digest"] = cold_device.approval_payload["subject_digest"]
    promo["owner_approval_digest"] = approval_digest
    promo_digest = digest_text(record_digest("spine.promotion_decision", promo))
    promo_ctx = make_signed_context(
        account_id=OWNER_A,
        purpose=SignPurpose.SPINE_DECISION,
        payload_digest=promo_digest,
        authority_id=cold_device.approval_payload["node_id"],
        audience=cold_device.approval_payload["node_id"],
        operation_id="op-f10-missing-sig",
    )
    res = client.sign_spine_decision(
        account_id=OWNER_A,
        m=promo_ctx,
        payload=promo,
        evidence={"mandate_chain": [], "approval_digest": approval_digest, "policy_head_digest": None},
        owner_approval_signature=None,
    )
    assert res.result is SignerResult.REFUSED
    assert res.code is ReasonCode.APPROVAL_REQUIRED
    assert res.signature is None


@pytest.mark.xfail(
    strict=True,
    reason="Finding 10: signer does not verify owner_approval subject_digest or owner_console signed-context fields",
)
def test_finding_10_procedures_promotion_verifies_subject_and_console_context(
    isolated_signer: IsolatedSignerHandle,
    cold_device: ColdDeviceHandle,
) -> None:
    """Procedures promotion must verify owner_approval.subject_digest == target_revision_digest and console ctx."""
    client = isolated_signer.client
    approval = cold_device.approval_payload
    approval_digest = digest_text(record_digest("spine.owner_approval", approval))

    # Case A: swapped target_revision_digest != owner_approval.subject_digest -> REFUSED (APPROVAL_REQUIRED)
    swapped_promo = example_for("spine.promotion_decision")
    swapped_promo["spine_class"] = "PROCEDURES"
    swapped_promo["outcome"] = "PROMOTE"
    swapped_promo["target_revision_digest"] = "s512:" + ("ee" * 64)
    assert swapped_promo["target_revision_digest"] != approval["subject_digest"]
    swapped_promo["owner_approval_digest"] = approval_digest
    swapped_ctx = make_signed_context(
        account_id=OWNER_A,
        purpose=SignPurpose.SPINE_DECISION,
        payload_digest=digest_text(record_digest("spine.promotion_decision", swapped_promo)),
        authority_id=approval["node_id"],
        audience=approval["node_id"],
        operation_id="op-f10-swapped-target",
    )
    swapped_req = {
        "schema": "wwaa-poc/signer.request/1",
        "v": 1,
        "req_id": "req-f10-swapped",
        "type": SignerOp.SIGN_SPINE_DECISION.value,
        "account_id": OWNER_A,
        "m": swapped_ctx,
        "kem_ciphertext": None,
        "evidence": {"mandate_chain": [], "approval_digest": approval_digest, "policy_head_digest": None},
        "payload_type": "spine.promotion_decision",
        "payload": swapped_promo,
        "owner_approval": approval,
        "owner_approval_signature": cold_device.approval_sig_block,
    }
    res_swapped = client.call_raw_frame("adjudicator", encode_frame(swapped_req))
    assert res_swapped.result is SignerResult.REFUSED
    assert res_swapped.code is ReasonCode.APPROVAL_REQUIRED
    assert res_swapped.signature is None

    # Case B: matching target_revision_digest + console-convention signed context -> SIGNED
    good_promo = copy.deepcopy(swapped_promo)
    good_promo["target_revision_digest"] = approval["subject_digest"]
    good_ctx = make_signed_context(
        account_id=OWNER_A,
        purpose=SignPurpose.SPINE_DECISION,
        payload_digest=digest_text(record_digest("spine.promotion_decision", good_promo)),
        authority_id=approval["node_id"],
        audience=approval["node_id"],
        operation_id="op-f10-valid",
    )
    good_req = dict(
        swapped_req,
        req_id="req-f10-valid",
        m=good_ctx,
        payload=good_promo,
    )
    res_good = client.call_raw_frame("adjudicator", encode_frame(good_req))
    assert res_good.ok and res_good.signature is not None
    adj_pub = client.get_public("adjudicator", account_id=OWNER_A)
    assert adj_pub.ok and adj_pub.public_key is not None
    assert pq_verify(SUITE_SLH_DSA_128F, adj_pub.public_key, dumps(good_ctx), res_good.signature)


@pytest.mark.xfail(
    strict=True,
    reason="Finding 3: SIGN_DISPATCH currently signs with an empty mandate chain",
)
def test_finding_3_sign_dispatch_and_child_refuse_empty_mandate_chain(
    isolated_signer: IsolatedSignerHandle,
) -> None:
    """SIGN_DISPATCH and SIGN_CHILD_MANDATE with an empty mandate chain must be refused (VERIFICATION_UNAVAILABLE)."""
    client = isolated_signer.client
    dispatch = example_for("dispatch.envelope")
    disp_ctx = make_signed_context(
        account_id=OWNER_A,
        purpose=SignPurpose.DISPATCH,
        payload_digest=digest_text(record_digest("dispatch.envelope", dispatch)),
        policy_epoch="1",
        not_before="1",
        expires_at="200",
        operation_id="op-f3-empty-disp",
    )
    res_disp = client.sign_dispatch(account_id=OWNER_A, m=disp_ctx, payload=dispatch)
    assert res_disp.result is SignerResult.REFUSED
    assert res_disp.code is ReasonCode.VERIFICATION_UNAVAILABLE
    assert res_disp.signature is None

    child = example_for("auth.child_mandate")
    child["principal_id"] = OWNER_A
    child_ctx = make_signed_context(
        account_id=OWNER_A,
        purpose=SignPurpose.CHILD_MANDATE,
        payload_digest=digest_text(record_digest("auth.child_mandate", child)),
        policy_epoch="1",
        not_before="1",
        expires_at="200",
        operation_id="op-f3-empty-child",
    )
    res_child = client.sign_child_mandate(account_id=OWNER_A, m=child_ctx, payload=child)
    assert res_child.result is SignerResult.REFUSED
    assert res_child.code is ReasonCode.VERIFICATION_UNAVAILABLE
    assert res_child.signature is None


@pytest.mark.xfail(
    strict=True,
    reason="Finding 3: signer currently reads caller-asserted current_epoch and amount from recheck_context",
)
def test_finding_3_caller_asserted_epoch_and_amount_not_used_in_decision(
    isolated_signer: IsolatedSignerHandle,
    cold_device: ColdDeviceHandle,
) -> None:
    """Signer must use its own applied policy_epoch as clock and ignore caller-asserted epoch/amount/action_kind."""
    client = isolated_signer.client
    root = cold_device.owner_a_root_mandate
    evidence = {
        "mandate_chain": [mandate_digest(root.body)],
        "approval_digest": None,
        "policy_head_digest": CHECKPOINT_DIGEST,
    }
    dispatch = example_for("dispatch.envelope")
    disp_digest = digest_text(record_digest("dispatch.envelope", dispatch))

    # Case A: signed context starts at not_before=10 while signer's applied policy_epoch is 1.
    # Passing caller-asserted current_epoch=10 must NOT make it valid.
    future_ctx = make_signed_context(
        account_id=OWNER_A,
        purpose=SignPurpose.DISPATCH,
        payload_digest=disp_digest,
        authority_id=DELEGATE_A_ID,
        policy_epoch="1",
        not_before="10",
        expires_at="200",
        operation_id="op-f3-spoofed-clock",
    )
    res_future = client.sign_dispatch(
        account_id=OWNER_A,
        m=future_ctx,
        payload=dispatch,
        evidence=evidence,
        mandate_chain=(root,),
        current_epoch=10,
    )
    assert res_future.result is SignerResult.REFUSED
    assert res_future.code is ReasonCode.MANDATE_EXPIRED
    assert res_future.signature is None

    # Case B: valid at signer's own applied policy_epoch=1; caller-asserted amount/action_kind
    # in recheck_context must not alter the signing decision.
    valid_ctx = make_signed_context(
        account_id=OWNER_A,
        purpose=SignPurpose.DISPATCH,
        payload_digest=disp_digest,
        authority_id=DELEGATE_A_ID,
        policy_epoch="1",
        not_before="1",
        expires_at="200",
        operation_id="op-f3-ignored-amount",
    )
    res_valid = client.sign_dispatch(
        account_id=OWNER_A,
        m=valid_ctx,
        payload=dispatch,
        evidence=evidence,
        mandate_chain=(root,),
        recheck_context={
            "amount": 999_999_999,
            "fee_amount": 999_999_999,
            "action_kind": "TRANSFER",
            "current_epoch": 500,
        },
    )
    assert res_valid.ok and res_valid.signature is not None

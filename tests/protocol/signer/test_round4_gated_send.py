"""Regression tests for Round 4: Finding 2 (gated-send evidence) and Ruling 16.

Every test runs real post-quantum cryptography (SLH-DSA-128f/128s, FrodoKEM)
against real daemon subprocesses over Unix sockets under ``/tmp``.
"""

from __future__ import annotations

import copy
import os
import secrets
import stat
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest
from wwaa_core.actions import ActionKind
from wwaa_core.broker import (
    BudgetLedger,
    GateSnapshot,
    PinnedTermsEntry,
    ProposedEffect,
    evaluate,
)
from wwaa_core.canonical import dumps, encode_frame, loads_strict
from wwaa_core.crypto_pq import SUITE_SLH_DSA_128F, SUITE_SLH_DSA_128S
from wwaa_core.crypto_pq.public import verify as pq_verify
from wwaa_core.crypto_pq.secret import generate_sig_keypair
from wwaa_core.crypto_pq.secret import sign as pq_sign
from wwaa_core.dst import FIXTURE_ASSET_ID, digest_text, object_digest
from wwaa_core.errors import Decision, ReasonCode
from wwaa_core.mandates import (
    PolicyWatermark,
    SignedMandate,
    build_mandate_signed_context,
    build_root_mandate,
    make_key_record,
    mandate_digest,
)
from wwaa_core.types import example_for, record_digest, validate
from wwaa_core.types.signing import SignerOp, SignerResult, SignPurpose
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
from wwaa_services.isolated_signer.client import IsolatedSignerClient
from wwaa_services.isolated_signer.daemon.audit import verify_audit_log
from wwaa_services.isolated_signer.daemon.keystore import compute_key_id

from .conftest import (
    CHECKPOINT_DIGEST,
    DELEGATE_A_ID,
    OWNER_A,
    OWNER_B,
    ColdDeviceHandle,
    launch_isolated_signer,
    make_signed_context,
    stop_process,
    wait_for_file,
)

pytestmark = pytest.mark.crypto

NODE_A = "node-alpha"
NODE_STANDBY = "node-standby"
LEDGER_ISSUER = "ledger-sequencer"


def _build_genesis_with_runtimes(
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
                "node_id": NODE_STANDBY,
                "signer_id": "standby-signer",
                "label": "Standby Runtime",
            }
        )
        nodes_peers[NODE_STANDBY] = {"address": "127.0.0.1", "port": 7001}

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


def _make_terms(price: int = 400_000_000, hold2: int = 100_000_000) -> dict[str, Any]:
    terms = example_for("terms")
    terms["price"] = str(price)
    terms["fees"] = []
    terms["rights_dependencies"] = []
    terms["holds"] = [
        {
            "hold_id": "hold-1",
            "amount": str(price),
            "release_rule_digest": "s512:" + ("44" * 64),
            "max_hold_epochs": "168",
        },
        {
            "hold_id": "hold-2",
            "amount": str(hold2),
            "release_rule_digest": "s512:" + ("45" * 64),
            "max_hold_epochs": "168",
        },
    ]
    return validate("terms", terms)


@dataclass
class Round4Harness:
    """Genesis-pinned isolated signer paired with real cold-root mandates."""

    client: IsolatedSignerClient
    socket_dir: Path
    keys_dir: Path
    pub_dir: Path
    audit_log: Path
    genesis_path: Path
    genesis: Genesis
    delegate_key_id: str
    delegate_public_key: bytes
    root_mandate: SignedMandate


@pytest.fixture(scope="module")
def round4_harness(
    tmp_path_factory: pytest.TempPathFactory,
    cold_device: ColdDeviceHandle,
) -> Iterator[Round4Harness]:
    """Start one genesis-pinned isolated signer and sign one real cold-root mandate for it."""
    base = tmp_path_factory.mktemp("round4_signer")
    genesis_path = base / "genesis" / "genesis.json"
    proc, sock_dir, keys_dir, pub_dir, audit_log, _hook_log, ready_file = launch_isolated_signer(
        base,
        recheck_hook=None,
        cold_root_key_file=None,
        genesis_path=genesis_path,
        account_id=OWNER_A,
        wait_ready=False,
    )
    try:
        wait_for_file(ready_file, proc)
        client = IsolatedSignerClient(sock_dir)
        del_pub = client.get_public("delegate", account_id=OWNER_A)
        assert del_pub.ok and del_pub.key_id is not None and del_pub.public_key is not None

        genesis = _build_genesis_with_runtimes(
            base,
            alpha_pub_dir=pub_dir,
            cold_pub_dir=cold_device.pub_dir,
        )
        genesis_path.parent.mkdir(parents=True, exist_ok=True)
        genesis_path.write_bytes(genesis.canonical_bytes)

        acct_snap = genesis.gate_snapshot(OWNER_A)
        acct_entry = genesis.accounts[OWNER_A]
        assert acct_entry.active_policy_root is not None
        assert acct_entry.keyset_commitment is not None

        root_body = build_root_mandate(
            mandate_id="mandate-r4-alpha-1",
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
            budget_authority_id="budget-r4-alpha",
            expires_at=200,
            issuer_key_id=cold_device.cold_root_a_key_id,
            depth_remaining=2,
            window_epochs=168,
        )
        root_ctx = build_mandate_signed_context(
            root_body,
            execution_domain_digest=genesis.ledger.execution_domain_digest,
            policy_epoch=1,
            authority_id=OWNER_A,
            operation_id="op-r4-root-1",
            nonce=secrets.token_hex(16),
            not_before=1,
            expires_at=200,
            keyset_commitment_digest=acct_entry.keyset_commitment,
        )
        root_res = cold_device.client.sign_root_mandate(
            account_id=OWNER_A,
            m=root_ctx,
            payload=root_body,
            approval_code="CODE-R4-ROOT-01",
        )
        assert root_res.ok and root_res.signature is not None
        root_sig = validate(
            "signature.block",
            {
                "schema": "wwaa-poc/signature.block/1",
                "alg": SUITE_SLH_DSA_128S,
                "key_id": cold_device.cold_root_a_key_id,
                "sig": root_res.signature.hex(),
                "ctx": root_ctx,
            },
        )
        assert DELEGATE_A_ID in acct_snap.delegate_bindings
        yield Round4Harness(
            client=client,
            socket_dir=sock_dir,
            keys_dir=keys_dir,
            pub_dir=pub_dir,
            audit_log=audit_log,
            genesis_path=genesis_path,
            genesis=genesis,
            delegate_key_id=del_pub.key_id,
            delegate_public_key=del_pub.public_key,
            root_mandate=SignedMandate(body=root_body, signature=root_sig),
        )
    finally:
        stop_process(proc)


def _evaluate_pay_hold(
    harness: Round4Harness,
    *,
    terms: dict[str, Any] | None = None,
    mandate: SignedMandate | None = None,
    ledger_issuer: str = LEDGER_ISSUER,
    operation_id: str = "op-r4-pay-hold-1",
    carry_amount: int = 391_598,
) -> Any:
    """Run real ``wwaa_core.broker.evaluate`` for PAY_HOLD returning ALLOW."""
    validated_terms = _make_terms() if terms is None else terms
    term_cid = digest_text(record_digest("terms", validated_terms))
    draft = validate(
        "draft_intent",
        {
            "schema": "wwaa-poc/draft_intent/1",
            "proposal_id": f"prop-{operation_id}",
            "action_kind": ActionKind.PAY_HOLD.value,
            "purpose": "poc:spend",
            "data_scope": ["poc:summary"],
            "recipient_authority_id": "acct-counterparty",
            "proposed_params": {
                "term_cid": term_cid,
                "in_reply_to": None,
                "app_terms": validated_terms["app_terms"],
            },
            "expires_at": "180",
            "source_manifest_digest": "s512:" + ("55" * 64),
        },
    )
    snap = GateSnapshot(
        account_state=harness.genesis.gate_snapshot(OWNER_A),
        ledger_epoch=1,
        watermark=PolicyWatermark(
            observed_epoch=1,
            max_status_age=5,
            checkpoint_digest=CHECKPOINT_DIGEST,
        ),
        mandate_chain=(harness.root_mandate if mandate is None else mandate,),
        budget_ledger=BudgetLedger(),
        execution_domain_digest=harness.genesis.ledger.execution_domain_digest,
        pinned_terms={
            term_cid: PinnedTermsEntry(
                terms=validated_terms,
                expires_at=180,
                carry_amount=carry_amount,
                payee_account_id="acct-counterparty",
            )
        },
        operation_id=operation_id,
        audience="acct-counterparty",
        ledger_issuer=ledger_issuer,
    )
    ev = evaluate(
        draft,
        snap,
        proposed_effect=ProposedEffect(
            payload_type="terms",
            payload=validated_terms,
            audience=ledger_issuer,
        ),
    )
    assert ev.decision is Decision.ALLOW, ev.reason_codes
    return ev


@pytest.mark.xfail(
    strict=True,
    reason="Round 4 Finding 2: SIGN_WWAP_ENVELOPE currently signs without gated evidence",
)
def test_round4_envelope_without_evidence_refused(round4_harness: Round4Harness) -> None:
    """A well-formed SIGN_WWAP_ENVELOPE request with no evidence must be refused (VERIFICATION_UNAVAILABLE)."""
    interest = example_for("route.interest")
    interest_digest = digest_text(record_digest("route.interest", interest))
    ctx = make_signed_context(
        account_id=OWNER_A,
        purpose=SignPurpose.WWAP_ENVELOPE,
        payload_digest=interest_digest,
        authority_id=DELEGATE_A_ID,
        audience="acct-counterparty",
        operation_id="op-r4-no-evidence",
    )
    req = {
        "schema": "wwaa-poc/signer.request/1",
        "v": 1,
        "req_id": "req-r4-no-evidence",
        "type": SignerOp.SIGN_WWAP_ENVELOPE.value,
        "account_id": OWNER_A,
        "m": ctx,
        "kem_ciphertext": None,
        "evidence": {
            "mandate_chain": [],
            "approval_digest": None,
            "policy_head_digest": None,
        },
        "payload_type": "route.interest",
        "payload": interest,
    }
    res = round4_harness.client.call_raw_frame("delegate", encode_frame(req))
    assert res.result is SignerResult.REFUSED
    assert res.code is ReasonCode.VERIFICATION_UNAVAILABLE
    assert res.signature is None


@pytest.mark.xfail(
    strict=True,
    reason="Round 4 Finding 2: client.sign_gated_send and audit accounting are not implemented yet",
)
def test_round4_gated_send_happy_path_and_audit_accounting(
    round4_harness: Round4Harness,
) -> None:
    """Real evaluate() -> client.sign_gated_send(ev) verifies and records intent + mandate digests in audit log."""
    ev = _evaluate_pay_hold(round4_harness, operation_id="op-r4-happy-1")
    res = round4_harness.client.sign_gated_send(ev, account_id=OWNER_A)  # type: ignore[attr-defined]
    assert res.ok and res.signature is not None
    assert res.key_id == round4_harness.delegate_key_id
    assert ev.signed_context_bytes is not None
    assert pq_verify(
        SUITE_SLH_DSA_128F,
        round4_harness.delegate_public_key,
        ev.signed_context_bytes,
        res.signature,
    )

    entries = verify_audit_log(round4_harness.audit_log)
    last = entries[-1]
    assert last["op"] == SignerOp.SIGN_WWAP_ENVELOPE.value
    assert last["result"] == SignerResult.SIGNED.value
    assert ev.action_intent is not None
    expected_intent_digest = digest_text(record_digest("action_intent", ev.action_intent))
    expected_mandate_digest = mandate_digest(round4_harness.root_mandate.body)
    assert last["action_intent_digest"] == expected_intent_digest
    assert last["mandate_digest"] == expected_mandate_digest
    # No payload body or secret in audit log.
    audit_bytes = round4_harness.audit_log.read_bytes()
    assert b"hold-1" not in audit_bytes
    assert b"release_rule_digest" not in audit_bytes


@pytest.mark.xfail(
    strict=True,
    reason="Round 4 Finding 2: SIGN_WWAP_ENVELOPE does not yet enforce action_intent/record binding",
)
def test_round4_evidence_intent_naming_another_record_refused(
    round4_harness: Round4Harness,
) -> None:
    """Evidence whose action_intent names another record's digest must be refused and never signed."""
    ev = _evaluate_pay_hold(round4_harness, operation_id="op-r4-other-record")
    assert ev.signed_context is not None
    assert ev.action_intent is not None
    assert ev.authorization is not None
    assert ev.effect_payload is not None

    # Swap the outbound record to a different terms record whose digest differs from action_intent.
    other_terms = _make_terms(price=350_000_000, hold2=50_000_000)
    other_digest = digest_text(record_digest("terms", other_terms))
    assert other_digest != ev.action_intent["effect_payload_digest"]

    # Even if the caller also updates m.payload_digest to the swapped record, action_intent still names the original!
    swapped_ctx = copy.deepcopy(ev.signed_context)
    swapped_ctx["payload_digest"] = other_digest
    req = {
        "schema": "wwaa-poc/signer.request/1",
        "v": 1,
        "req_id": "req-r4-other-record",
        "type": SignerOp.SIGN_WWAP_ENVELOPE.value,
        "account_id": OWNER_A,
        "m": swapped_ctx,
        "kem_ciphertext": None,
        "evidence": {
            "mandate_chain": [mandate_digest(round4_harness.root_mandate.body)],
            "approval_digest": None,
            "policy_head_digest": CHECKPOINT_DIGEST,
            "action_intent": ev.action_intent,
            "authorization": ev.authorization,
        },
        "payload_type": "terms",
        "payload": other_terms,
        "recheck_context": {
            "mandate_chain": [
                {
                    "body": dict(round4_harness.root_mandate.body),
                    "signature": dict(round4_harness.root_mandate.signature),
                }
            ],
        },
    }
    res = round4_harness.client.call_raw_frame("delegate", encode_frame(req))
    assert res.result is SignerResult.REFUSED
    assert res.code in (ReasonCode.PAYLOAD_DIGEST_MISMATCH, ReasonCode.UNTYPED_PROPOSAL)
    assert res.signature is None


@pytest.mark.slow
@pytest.mark.xfail(
    strict=True,
    reason="Round 4 Finding 2: SIGN_WWAP_ENVELOPE does not yet verify mandate chain against pinned cold root",
)
def test_round4_chain_rooted_in_caller_supplied_key_refused(
    round4_harness: Round4Harness,
) -> None:
    """A mandate chain rooted in a caller-supplied 128s key must be refused (MANDATE_ISSUER_NOT_COLD_ROOT)."""
    rogue_kp = generate_sig_keypair(SUITE_SLH_DSA_128S)
    rogue_key_rec = make_key_record(SUITE_SLH_DSA_128S, rogue_kp.public_key)
    rogue_kid = compute_key_id(SUITE_SLH_DSA_128S, rogue_kp.public_key)

    acct_entry = round4_harness.genesis.accounts[OWNER_A]
    assert acct_entry.active_policy_root is not None
    assert acct_entry.keyset_commitment is not None
    rogue_body = build_root_mandate(
        mandate_id="mandate-r4-rogue-1",
        principal_id=OWNER_A,
        delegate_id=DELEGATE_A_ID,
        audience="acct-counterparty",
        policy_digest=acct_entry.active_policy_root,
        allowed_actions=(ActionKind.PAY_HOLD,),
        recipient_rules=("acct-counterparty",),
        purpose_rules=("poc:spend",),
        data_scope=("poc:summary",),
        per_asset_limits={FIXTURE_ASSET_ID: 600_000_000},
        fee_limits={FIXTURE_ASSET_ID: 10_000_000},
        budget_authority_id="budget-r4-rogue",
        expires_at=200,
        issuer_key_id=rogue_kid,
        depth_remaining=1,
    )
    rogue_ctx = build_mandate_signed_context(
        rogue_body,
        execution_domain_digest=round4_harness.genesis.ledger.execution_domain_digest,
        policy_epoch=1,
        authority_id=OWNER_A,
        operation_id="op-r4-rogue-root",
        nonce=secrets.token_hex(16),
        not_before=1,
        expires_at=200,
        keyset_commitment_digest=acct_entry.keyset_commitment,
    )
    rogue_sig = pq_sign(SUITE_SLH_DSA_128S, rogue_kp.secret_key, dumps(rogue_ctx))
    rogue_signed = SignedMandate(
        body=rogue_body,
        signature={
            "schema": "wwaa-poc/signature.block/1",
            "alg": SUITE_SLH_DSA_128S,
            "key_id": rogue_kid,
            "sig": rogue_sig.hex(),
            "ctx": rogue_ctx,
        },
    )
    rogue_digest = mandate_digest(rogue_body)

    ev = _evaluate_pay_hold(round4_harness, operation_id="op-r4-rogue-send")
    assert ev.signed_context is not None
    assert ev.action_intent is not None
    assert ev.effect_payload is not None

    ctx = copy.deepcopy(ev.signed_context)
    ctx["mandate_digest"] = rogue_digest
    auth = {
        "schema": "wwaa-poc/authorization/1",
        "action_intent_digest": digest_text(record_digest("action_intent", ev.action_intent)),
        "binding_kind": "MANDATE",
        "binding_digest": rogue_digest,
    }
    req = {
        "schema": "wwaa-poc/signer.request/1",
        "v": 1,
        "req_id": "req-r4-rogue-root",
        "type": SignerOp.SIGN_WWAP_ENVELOPE.value,
        "account_id": OWNER_A,
        "m": ctx,
        "kem_ciphertext": None,
        "evidence": {
            "mandate_chain": [rogue_digest],
            "approval_digest": None,
            "policy_head_digest": CHECKPOINT_DIGEST,
            "action_intent": ev.action_intent,
            "authorization": auth,
        },
        "payload_type": "terms",
        "payload": ev.effect_payload,
        "recheck_context": {
            "mandate_chain": [
                {"body": dict(rogue_signed.body), "signature": dict(rogue_signed.signature)}
            ],
            "public_keys": {rogue_kid: rogue_key_rec},
        },
    }
    res = round4_harness.client.call_raw_frame("delegate", encode_frame(req))
    assert res.result is SignerResult.REFUSED
    assert res.code is ReasonCode.MANDATE_ISSUER_NOT_COLD_ROOT
    assert res.signature is None


@pytest.mark.xfail(
    strict=True,
    reason="Round 4 Finding 2: SIGN_WWAP_ENVELOPE does not yet read record value via closed table",
)
def test_round4_amount_above_intent_limit_from_record_refused(
    round4_harness: Round4Harness,
) -> None:
    """A record whose value exceeds action_intent.all_in_asset_limits must be refused (BUDGET_EXCEEDED)."""
    ev = _evaluate_pay_hold(round4_harness, operation_id="op-r4-over-intent")
    assert ev.signed_context is not None
    assert ev.action_intent is not None
    assert ev.effect_payload is not None

    # The terms record carries holds summing to 500_000_000; lower the intent limit to 100_000_000
    # and rebind authorization to that lower-limit intent (no caller-asserted amount passed anywhere).
    narrow_intent = copy.deepcopy(ev.action_intent)
    narrow_intent["all_in_asset_limits"] = [{"asset_id": FIXTURE_ASSET_ID, "max_amount": "100000000"}]
    narrow_intent_digest = digest_text(record_digest("action_intent", narrow_intent))
    leaf_digest = mandate_digest(round4_harness.root_mandate.body)
    narrow_auth = {
        "schema": "wwaa-poc/authorization/1",
        "action_intent_digest": narrow_intent_digest,
        "binding_kind": "MANDATE",
        "binding_digest": leaf_digest,
    }
    req = {
        "schema": "wwaa-poc/signer.request/1",
        "v": 1,
        "req_id": "req-r4-over-intent",
        "type": SignerOp.SIGN_WWAP_ENVELOPE.value,
        "account_id": OWNER_A,
        "m": ev.signed_context,
        "kem_ciphertext": None,
        "evidence": {
            "mandate_chain": [leaf_digest],
            "approval_digest": None,
            "policy_head_digest": CHECKPOINT_DIGEST,
            "action_intent": narrow_intent,
            "authorization": narrow_auth,
        },
        "payload_type": "terms",
        "payload": ev.effect_payload,
        "recheck_context": {
            "mandate_chain": [
                {
                    "body": dict(round4_harness.root_mandate.body),
                    "signature": dict(round4_harness.root_mandate.signature),
                }
            ],
        },
    }
    res = round4_harness.client.call_raw_frame("delegate", encode_frame(req))
    assert res.result is SignerResult.REFUSED
    assert res.code is ReasonCode.BUDGET_EXCEEDED
    assert res.signature is None


@pytest.mark.slow
@pytest.mark.xfail(
    strict=True,
    reason="Round 4 Item 2: leaf delegate_key_id and genesis label-to-key binding not enforced yet",
)
def test_round4_leaf_delegate_key_binding_and_genesis_label_fallback(
    round4_harness: Round4Harness,
    cold_device: ColdDeviceHandle,
) -> None:
    """Leaf mandate must bind this signer's delegate key via delegate_key_id or genesis label mapping."""
    acct_entry = round4_harness.genesis.accounts[OWNER_A]
    assert acct_entry.active_policy_root is not None
    assert acct_entry.keyset_commitment is not None

    def _sign_root(
        mandate_id: str,
        delegate_id: str,
        *,
        delegate_key_id: str | None = None,
        approval_code: str,
    ) -> tuple[SignedMandate, str]:
        body = build_root_mandate(
            mandate_id=mandate_id,
            principal_id=OWNER_A,
            delegate_id=delegate_id,
            audience="acct-counterparty",
            policy_digest=acct_entry.active_policy_root,
            allowed_actions=(ActionKind.PAY_HOLD,),
            recipient_rules=("acct-counterparty",),
            purpose_rules=("poc:spend",),
            data_scope=("poc:summary",),
            per_asset_limits={FIXTURE_ASSET_ID: 600_000_000},
            fee_limits={FIXTURE_ASSET_ID: 10_000_000},
            budget_authority_id="budget-r4-bind",
            expires_at=200,
            issuer_key_id=cold_device.cold_root_a_key_id,
            depth_remaining=1,
        )
        if delegate_key_id is not None:
            body["delegate_key_id"] = delegate_key_id
        m_digest = digest_text(object_digest("auth.mandate", body))
        ctx = make_signed_context(
            account_id=OWNER_A,
            purpose=SignPurpose.ROOT_MANDATE,
            payload_digest=m_digest,
            suite_id=SUITE_SLH_DSA_128S,
            policy_epoch="1",
            authority_id=OWNER_A,
            audience="acct-counterparty",
            operation_id=f"op-{mandate_id}",
            not_before="1",
            expires_at="200",
            keyset_commitment_digest=acct_entry.keyset_commitment,
        )
        ctx["execution_domain_digest"] = round4_harness.genesis.ledger.execution_domain_digest
        res = cold_device.client.sign_root_mandate(
            account_id=OWNER_A,
            m=ctx,
            payload=body,
            approval_code=approval_code,
        )
        assert res.ok and res.signature is not None, f"cold_device refused {mandate_id}: {res}"
        sig_block = {
            "schema": "wwaa-poc/signature.block/1",
            "alg": SUITE_SLH_DSA_128S,
            "key_id": cold_device.cold_root_a_key_id,
            "sig": res.signature.hex(),
            "ctx": ctx,
        }
        return SignedMandate(body=body, signature=sig_block), m_digest

    def _send_with_mandate(
        signed_mandate: SignedMandate,
        m_digest: str,
        *,
        op_id: str,
    ) -> Any:
        ev = _evaluate_pay_hold(round4_harness, operation_id=op_id)
        assert ev.signed_context is not None
        assert ev.action_intent is not None
        assert ev.effect_payload is not None
        intent = copy.deepcopy(ev.action_intent)
        intent["delegate_id"] = signed_mandate.body["delegate_id"]
        intent_digest = digest_text(record_digest("action_intent", intent))
        auth = {
            "schema": "wwaa-poc/authorization/1",
            "action_intent_digest": intent_digest,
            "binding_kind": "MANDATE",
            "binding_digest": m_digest,
        }
        ctx = copy.deepcopy(ev.signed_context)
        ctx["authority_id"] = signed_mandate.body["delegate_id"]
        ctx["mandate_digest"] = m_digest
        req = {
            "schema": "wwaa-poc/signer.request/1",
            "v": 1,
            "req_id": f"req-{op_id}",
            "type": SignerOp.SIGN_WWAP_ENVELOPE.value,
            "account_id": OWNER_A,
            "m": ctx,
            "kem_ciphertext": None,
            "evidence": {
                "mandate_chain": [m_digest],
                "approval_digest": None,
                "policy_head_digest": CHECKPOINT_DIGEST,
                "action_intent": intent,
                "authorization": auth,
            },
            "payload_type": "terms",
            "payload": ev.effect_payload,
            "recheck_context": {
                "mandate_chain": [
                    {"body": dict(signed_mandate.body), "signature": dict(signed_mandate.signature)}
                ],
            },
        }
        return round4_harness.client.call_raw_frame("delegate", encode_frame(req)), ctx

    # Case A: leaf has delegate_key_id == THIS signer's delegate key -> SIGNED even with custom label
    m_good_dkid, d_good_dkid = _sign_root(
        "mandate-r4-dkid-ok",
        "custom-delegate-label",
        delegate_key_id=round4_harness.delegate_key_id,
        approval_code="CODE-R4-DKID-01",
    )
    res_good_dkid, ctx_good = _send_with_mandate(m_good_dkid, d_good_dkid, op_id="op-r4-dkid-ok")
    assert res_good_dkid.ok and res_good_dkid.signature is not None
    assert pq_verify(
        SUITE_SLH_DSA_128F,
        round4_harness.delegate_public_key,
        dumps(ctx_good),
        res_good_dkid.signature,
    )

    # Case B: leaf has delegate_key_id != THIS signer's delegate key -> REFUSED (KEY_NOT_IN_KEYSET)
    other_kp = generate_sig_keypair(SUITE_SLH_DSA_128F)
    other_kid = compute_key_id(SUITE_SLH_DSA_128F, other_kp.public_key)
    m_wrong_dkid, d_wrong_dkid = _sign_root(
        "mandate-r4-dkid-bad",
        DELEGATE_A_ID,
        delegate_key_id=other_kid,
        approval_code="CODE-R4-DKID-02",
    )
    res_wrong_dkid, _ = _send_with_mandate(m_wrong_dkid, d_wrong_dkid, op_id="op-r4-dkid-bad")
    assert res_wrong_dkid.result is SignerResult.REFUSED
    assert res_wrong_dkid.code is ReasonCode.KEY_NOT_IN_KEYSET
    assert res_wrong_dkid.signature is None

    # Case C: leaf has NO delegate_key_id and an unbound label not in genesis -> REFUSED (KEY_NOT_IN_KEYSET)
    m_unbound, d_unbound = _sign_root(
        "mandate-r4-unbound",
        "delegate-unbound-label",
        delegate_key_id=None,
        approval_code="CODE-R4-DKID-03",
    )
    res_unbound, _ = _send_with_mandate(m_unbound, d_unbound, op_id="op-r4-unbound")
    assert res_unbound.result is SignerResult.REFUSED
    assert res_unbound.code is ReasonCode.KEY_NOT_IN_KEYSET
    assert res_unbound.signature is None


@pytest.mark.xfail(
    strict=True,
    reason="Round 4 Item 3 / Ruling 16: ledger audience is not checked against genesis ledger.issuer yet",
)
def test_round4_ledger_audience_must_match_genesis_issuer(
    round4_harness: Round4Harness,
) -> None:
    """For a record whose table rule is AudienceRule.LEDGER, audience must equal genesis ledger.issuer."""
    # Gate evaluated with wrong ledger_issuer ("wrong-ledger" != genesis "ledger-sequencer").
    ev_wrong = _evaluate_pay_hold(
        round4_harness,
        ledger_issuer="wrong-ledger",
        operation_id="op-r4-wrong-ledger",
    )
    res_wrong = round4_harness.client.sign_gated_send(ev_wrong, account_id=OWNER_A)  # type: ignore[attr-defined]
    assert res_wrong.result is SignerResult.REFUSED
    assert res_wrong.code is ReasonCode.RECIPIENT_NOT_ALLOWED
    assert res_wrong.signature is None

    # Same action with audience equal to genesis ledger.issuer ("ledger-sequencer") -> SIGNED.
    ev_right = _evaluate_pay_hold(
        round4_harness,
        ledger_issuer=LEDGER_ISSUER,
        operation_id="op-r4-right-ledger",
    )
    res_right = round4_harness.client.sign_gated_send(ev_right, account_id=OWNER_A)  # type: ignore[attr-defined]
    assert res_right.ok and res_right.signature is not None


@pytest.mark.xfail(
    strict=True,
    reason="Round 4 Item 4 / Ruling 14: SIGN_DISPATCH is not yet refused unconditionally with GRANT_RESTRICTED",
)
def test_round4_sign_dispatch_refused_unconditionally(
    round4_harness: Round4Harness,
) -> None:
    """SIGN_DISPATCH is retired (Ruling 14) and must be refused unconditionally with GRANT_RESTRICTED."""
    dispatch = example_for("dispatch.envelope")
    disp_ctx = make_signed_context(
        account_id=OWNER_A,
        purpose=SignPurpose.DISPATCH,
        payload_digest=digest_text(record_digest("dispatch.envelope", dispatch)),
        authority_id=DELEGATE_A_ID,
        policy_epoch="1",
        not_before="1",
        expires_at="200",
        operation_id="op-r4-retired-dispatch",
    )
    req = {
        "schema": "wwaa-poc/signer.request/1",
        "v": 1,
        "req_id": "req-r4-retired-dispatch",
        "type": SignerOp.SIGN_DISPATCH.value,
        "account_id": OWNER_A,
        "m": disp_ctx,
        "kem_ciphertext": None,
        "evidence": {
            "mandate_chain": [],
            "approval_digest": None,
            "policy_head_digest": None,
        },
        "payload_type": "dispatch.envelope",
        "payload": dispatch,
    }
    res = round4_harness.client.call_raw_frame("delegate", encode_frame(req))
    assert res.result is SignerResult.REFUSED
    assert res.code is ReasonCode.GRANT_RESTRICTED
    assert res.signature is None


@pytest.mark.slow
@pytest.mark.xfail(
    strict=True,
    reason="Round 4 Item 5 / Ruling 16: standby runtime pin-on-rebind is not implemented yet",
)
def test_round4_standby_runtime_pin_on_rebind(
    tmp_path: Path,
    round4_harness: Round4Harness,
    cold_device: ColdDeviceHandle,
) -> None:
    """Standby runtime pins ONLY on a real cold-root client.rebind naming this signer's delegate key."""
    standby_base = tmp_path / "standby_signer"
    genesis_path = standby_base / "genesis" / "genesis.json"
    proc, sock_dir, keys_dir, pub_dir, audit_log, _hk, ready_file = launch_isolated_signer(
        standby_base,
        recheck_hook=None,
        cold_root_key_file=None,
        genesis_path=genesis_path,
        account_id=OWNER_A,
        wait_ready=False,
    )
    try:
        wait_for_file(ready_file, proc)
        client = IsolatedSignerClient(sock_dir)
        del_pub = client.get_public("delegate", account_id=OWNER_A)
        kem_pub = client.get_public("kem", account_id=OWNER_A)
        assert del_pub.ok and del_pub.key_id is not None and del_pub.public_key is not None
        assert kem_pub.ok and kem_pub.key_id is not None

        # Write real genesis naming alpha as OWNER_A's active runtime and standby with owner_account_id=None.
        genesis = _build_genesis_with_runtimes(
            standby_base,
            alpha_pub_dir=round4_harness.pub_dir,
            cold_pub_dir=cold_device.pub_dir,
            standby_pub_dir=pub_dir,
        )
        assert genesis.runtimes["standby"].owner_account_id is None
        genesis_path.parent.mkdir(parents=True, exist_ok=True)
        genesis_path.write_bytes(genesis.canonical_bytes)

        def _state() -> dict[str, Any]:
            doc = loads_strict((keys_dir / "state.json").read_bytes(), reject_noncanonical=True)
            assert isinstance(doc, dict)
            return doc

        # 1. Non-rebind policy update on unpinned standby -> REFUSED (VERIFICATION_UNAVAILABLE), no pin.
        pu = cold_device.policy_update_payload
        pu_ack = make_signed_context(
            account_id=OWNER_A,
            purpose=SignPurpose.POLICY_ACK,
            payload_digest=digest_text(record_digest("auth.policy_update", pu)),
            policy_epoch="2",
            operation_id="op-r4-standby-pu",
        )
        res_pu = client.apply_policy_update(
            account_id=OWNER_A,
            m=pu_ack,
            policy_update=pu,
            cold_root_signature=cold_device.policy_update_sig_block,
        )
        assert res_pu.result is SignerResult.REFUSED
        assert res_pu.code is ReasonCode.VERIFICATION_UNAVAILABLE
        assert _state()["pinned_cold_root"] is None

        # Helper to build and cold-sign a client.rebind.
        def _signed_rebind(
            *,
            signing_owner: str,
            signing_key_id: str,
            new_delegate_key_id: str,
            expected_epoch: str = "2",
            new_epoch: str = "3",
            approval_code: str,
        ) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
            rebind = validate(
                "client.rebind",
                {
                    "schema": "wwaa-poc/client.rebind/1",
                    "account_id": OWNER_A,
                    "expected_policy_epoch": expected_epoch,
                    "policy_epoch": new_epoch,
                    "new_delegate_key_id": new_delegate_key_id,
                    "writer_fence": "s512:" + ("ab" * 64),
                    "predecessor_update_digest": None,
                    "target_kem_key_id": kem_pub.key_id,
                },
            )
            rebind_digest = digest_text(record_digest("client.rebind", rebind))
            cold_ctx = make_signed_context(
                account_id=OWNER_A,
                purpose=SignPurpose.POLICY_UPDATE,
                payload_digest=rebind_digest,
                suite_id=SUITE_SLH_DSA_128S,
                policy_epoch=expected_epoch,
                audience=LEDGER_ISSUER,
                operation_id=f"op-rebind-{approval_code}",
            )
            # For OWNER_B signing an OWNER_A rebind, build cold_ctx with OWNER_B so cold_device signs it,
            # or sign directly with a fresh 128s key not listed for OWNER_A in genesis.
            if signing_owner == OWNER_A:
                cold_res = cold_device.client.sign_policy_update(
                    account_id=OWNER_A,
                    m=cold_ctx,
                    payload=rebind,
                    approval_code=approval_code,
                )
                assert cold_res.ok and cold_res.signature is not None
                sig_hex = cold_res.signature.hex()
            else:
                # Generate a real 128s cold root key that genesis does NOT list for OWNER_A.
                unlisted_kp = generate_sig_keypair(SUITE_SLH_DSA_128S)
                signing_key_id = compute_key_id(SUITE_SLH_DSA_128S, unlisted_kp.public_key)
                sig_hex = pq_sign(SUITE_SLH_DSA_128S, unlisted_kp.secret_key, dumps(cold_ctx)).hex()
            sig_block = {
                "schema": "wwaa-poc/signature.block/1",
                "alg": SUITE_SLH_DSA_128S,
                "key_id": signing_key_id,
                "sig": sig_hex,
                "ctx": cold_ctx,
            }
            ack_ctx = make_signed_context(
                account_id=OWNER_A,
                purpose=SignPurpose.POLICY_ACK,
                payload_digest=rebind_digest,
                policy_epoch=new_epoch,
                operation_id=f"op-ack-{approval_code}",
            )
            return rebind, sig_block, ack_ctx

        # 2. Rebind signed by OWNER_A's real cold root naming ANOTHER delegate key -> REFUSED, no pin.
        other_del_kp = generate_sig_keypair(SUITE_SLH_DSA_128F)
        other_del_kid = compute_key_id(SUITE_SLH_DSA_128F, other_del_kp.public_key)
        reb_other_key, sig_other_key, ack_other_key = _signed_rebind(
            signing_owner=OWNER_A,
            signing_key_id=cold_device.cold_root_a_key_id,
            new_delegate_key_id=other_del_kid,
            approval_code="CODE-REB-OTHERKEY",
        )
        res_other_key = client.apply_policy_update(
            account_id=OWNER_A,
            m=ack_other_key,
            policy_update=reb_other_key,
            cold_root_signature=sig_other_key,
        )
        assert res_other_key.result is SignerResult.REFUSED
        assert res_other_key.signature is None
        assert _state()["pinned_cold_root"] is None

        # 3. Rebind naming THIS signer's delegate key, signed by a cold root NOT listed for OWNER_A -> REFUSED, no pin.
        reb_wrong_root, sig_wrong_root, ack_wrong_root = _signed_rebind(
            signing_owner="unlisted",
            signing_key_id="unused",
            new_delegate_key_id=del_pub.key_id,
            approval_code="CODE-REB-WRONGROOT",
        )
        res_wrong_root = client.apply_policy_update(
            account_id=OWNER_A,
            m=ack_wrong_root,
            policy_update=reb_wrong_root,
            cold_root_signature=sig_wrong_root,
        )
        assert res_wrong_root.result is SignerResult.REFUSED
        assert res_wrong_root.code is ReasonCode.POLICY_UPDATE_NOT_COLD_ROOT
        assert res_wrong_root.signature is None
        assert _state()["pinned_cold_root"] is None

        # 4. Rebind signed by OWNER_A's real cold root naming THIS standby signer's delegate key -> PINS & SIGNS!
        reb_valid, sig_valid, ack_valid = _signed_rebind(
            signing_owner=OWNER_A,
            signing_key_id=cold_device.cold_root_a_key_id,
            new_delegate_key_id=del_pub.key_id,
            expected_epoch="2",
            new_epoch="3",
            approval_code="CODE-REB-VALID",
        )
        res_valid = client.apply_policy_update(
            account_id=OWNER_A,
            m=ack_valid,
            policy_update=reb_valid,
            cold_root_signature=sig_valid,
        )
        assert res_valid.ok and res_valid.signature is not None
        assert pq_verify(SUITE_SLH_DSA_128F, del_pub.public_key, dumps(ack_valid), res_valid.signature)

        st_after = _state()
        assert st_after["pinned_cold_root_key_id"] == cold_device.cold_root_a_key_id
        assert st_after["policy_epoch"] == 3
        assert st_after["pinned_ledger_issuer"] == LEDGER_ISSUER
        assert stat.S_IMODE(os.stat(keys_dir / "state.json").st_mode) == 0o600
        assert verify_audit_log(audit_log)
    finally:
        stop_process(proc)

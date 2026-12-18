"""Tests for Genesis model, validator-set digest, quorum, gate snapshot, and envelope snapshot."""

from __future__ import annotations

import copy
import secrets
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import pytest
from wwaa_core.actions import ActionKind
from wwaa_core.broker import BudgetLedger, GateSnapshot, PinnedTermsEntry, ProposedEffect, evaluate
from wwaa_core.canonical import dumps, format_hex, loads_strict
from wwaa_core.crypto_pq import SUITE_SLH_DSA_128F, SUITE_SLH_DSA_128S
from wwaa_core.crypto_pq.secret import sign as pq_sign
from wwaa_core.dst import FIXTURE_ASSET_EXPONENT, FIXTURE_ASSET_ID, HASH_SUITE, digest_text
from wwaa_core.errors import Decision, ReasonCode, SubState
from wwaa_core.mandates import (
    AccountStateSnapshot,
    PolicyWatermark,
    SignedMandate,
    build_mandate_signed_context,
    build_root_mandate,
)
from wwaa_core.types import record_digest, validate
from wwaa_core.types.signing import SignerResult
from wwaa_core.wwap import (
    AccountSnapshot,
    MemoryNonceStore,
    attach_signature,
    prepare_signed_context,
    unsigned_envelope,
    verify_envelope,
)
from wwaa_ledger.checkpoint import DEFAULT_COMPARTMENTS, build_checkpoint
from wwaa_ledger.quorum import (
    SigningProfile,
    build_validator_set,
    create_validator_vote,
    validator_set_digest,
    verify_quorum,
)
from wwaa_ledger.txtypes import PAYLOAD_TYPE, LedgerOp
from wwaa_services.bootstrap import (
    GenesisError,
    canonical_bytes,
    genesis_digest,
    load,
    validate_genesis,
)

from tests.protocol.bootstrap.conftest import VALIDATOR_IDS, HolderCluster


def _build_dummy_terms() -> tuple[dict[str, Any], str]:
    terms = validate(
        "terms",
        {
            "schema": "wwaa-poc/terms/1",
            "hash_suite": HASH_SUITE,
            "asset_id": FIXTURE_ASSET_ID,
            "exponent": FIXTURE_ASSET_EXPONENT,
            "price": "10000000",
            "fees": [],
            "holds": [
                {
                    "hold_id": "hold-boot-1",
                    "amount": "10000000",
                    "release_rule_digest": "s512:" + ("11" * 64),
                    "max_hold_epochs": "24",
                }
            ],
            "completion_predicate_digest": "s512:" + ("22" * 64),
            "dispute_policy_digest": "s512:" + ("33" * 64),
            "rights_dependencies": [],
            "observation_slots": ["poc:slot-1"],
            "bond_ref": None,
            "app_terms": {
                "schema": "wwaa-poc/app_terms/1",
                "app_schema_cid": "s512:" + ("44" * 64),
                "body": {"k": "v"},
            },
        },
    )
    return terms, digest_text(record_digest("terms", terms))


@pytest.mark.crypto
def test_load_genesis_is_immutable_canonical_and_matches_quorum_digest(
    bootstrapped_genesis_128s: Path,
    holder_cluster: HolderCluster,
) -> None:
    genesis = load(bootstrapped_genesis_128s)

    # Canonical bytes and digest determinism
    assert genesis.canonical_bytes == bootstrapped_genesis_128s.read_bytes()
    assert canonical_bytes(genesis) == genesis.canonical_bytes
    assert genesis_digest(genesis) == genesis.digest_text
    assert genesis.digest_text.startswith("s512:") and len(genesis.digest_text) == 133

    # Immutability: frozen dataclasses & MappingProxyType reject mutation
    with pytest.raises(AttributeError):
        genesis.demo_only = False  # type: ignore[misc]
    with pytest.raises(TypeError):
        genesis.accounts["injected"] = None  # type: ignore[index]

    # Validator set digest equals wwaa_ledger.quorum.validator_set_digest exactly
    ordered_key_records = [
        holder_cluster.validators_128s.key_records[vid] for vid in sorted(VALIDATOR_IDS)
    ]
    expected_vset = build_validator_set(ordered_key_records, threshold=2)
    expected_digest = validator_set_digest(expected_vset)
    assert genesis.validators.validator_set_digest == expected_digest
    assert dict(genesis.validators.validator_set) == expected_vset
    assert genesis.validators.threshold == 2
    assert genesis.validators.signing_profile is SigningProfile.PRODUCTION_128S

    # Standby runtime exists without an owner at height zero
    nomad_rt = genesis.runtime("nomad")
    assert nomad_rt.node_id == "nomad-node"
    assert nomad_rt.owner_account_id is None
    assert genesis.account_for_runtime("nomad") is None

    # Payee-only and system accounts
    payees = {a.account_id for a in genesis.payee_accounts()}
    assert payees == {"acoustic-lab", "hvac-coop"}
    for pid in payees:
        acct = genesis.account(pid)
        assert acct.cold_root_key is not None
        assert acct.runtime_id is None
        assert acct.delegate_keys == ()

    systems = {a.account_id for a in genesis.system_accounts()}
    assert {"issuer", "commons:collector", "commons:reserve", "suspense"} <= systems
    with pytest.raises(GenesisError):
        genesis.gate_snapshot("issuer")
    with pytest.raises(GenesisError):
        genesis.envelope_snapshot("commons:reserve")

    # Initial ledger operations are valid journal operations with exact seed amounts
    assert len(genesis.initial_ledger_ops) == 3  # ISSUE sam, ISSUE alex, BOND_POST alex
    ops_by_idem = {entry.idem_key: entry for entry in genesis.initial_ledger_ops}
    assert ops_by_idem["genesis-issue-sam"].op is LedgerOp.ISSUE_FIXTURE
    assert ops_by_idem["genesis-issue-sam"].payload["amount"] == "2000000000"
    assert ops_by_idem["genesis-issue-alex"].op is LedgerOp.ISSUE_FIXTURE
    assert ops_by_idem["genesis-issue-alex"].payload["amount"] == "150000000"
    assert ops_by_idem["genesis-bond-alex"].op is LedgerOp.BOND_POST
    assert ops_by_idem["genesis-bond-alex"].payload["amount"] == "150000000"
    assert ops_by_idem["genesis-bond-alex"].payload["bond_terms_digest"] in genesis.initial_bond_terms
    for entry in genesis.initial_ledger_ops:
        assert entry.payload_type == PAYLOAD_TYPE[entry.op]
        validated = validate(entry.payload_type, dict(entry.payload))
        assert digest_text(record_digest(entry.payload_type, validated)) == entry.payload_digest

    # Peer directory and runtime accessors
    assert genesis.peer_for_node("sam-node").port == 7000
    assert genesis.peer_for_validator("validator-1").port == 7300
    assert genesis.peers.sequencer.port == 7200
    assert genesis.runtime_for_node("alex-node").runtime_id == "alex"
    assert genesis.account_for_runtime("alex") is not None
    assert genesis.account_for_runtime("alex").account_id == "alex"  # type: ignore[union-attr]

    # Initial royalty acceptances signed by enrolled cold roots
    assert len(genesis.initial_acceptances) == 2
    for acc in genesis.initial_acceptances:
        payee = genesis.account(acc.account_id)
        assert payee.cold_root_key is not None
        assert acc.cold_root_key_id == payee.cold_root_key.key_id
        assert acc.signed is True
        assert acc.signature_block is not None


@pytest.mark.crypto
def test_quorum_verification_with_loaded_genesis_128f_profile(
    bootstrapped_genesis_128f: Path,
    holder_cluster: HolderCluster,
) -> None:
    """Verify real 2-of-3 quorum signatures against loaded genesis (fast labelled test-128f profile)."""
    genesis = load(bootstrapped_genesis_128f)
    assert genesis.validators.signing_profile is SigningProfile.TEST_128F
    assert genesis.demo_flags.redteam_enabled is True
    # Optional redteam k-old was enrolled as second delegate on sam
    sam_acct = genesis.account("sam")
    assert len(sam_acct.delegate_keys) == 2
    assert "k-old" in genesis.delegate_keys_by_label("sam")

    proposed = build_checkpoint(
        height=0,
        previous_checkpoint_digest=None,
        block_transactions=[dict(entry.payload) for entry in genesis.initial_ledger_ops],
        substate_roots={name: "s512:" + ("aa" * 64) for name in DEFAULT_COMPARTMENTS},
        validator_set=genesis.validators.validator_set,
        epoch=genesis.ledger.initial_epoch,
        issued_at=genesis.ledger.initial_epoch,
        issuer=genesis.ledger.issuer,
        log_namespace=genesis.ledger.log_namespace,
        branch_id=genesis.ledger.branch_id,
    )

    votes = []
    for vid in ("validator-1", "validator-2"):
        kp = holder_cluster.validators_128f.keypairs[vid]
        krec = holder_cluster.validators_128f.key_records[vid]
        vote = create_validator_vote(
            proposed.body,
            key_record=krec,
            sign_fn=lambda suite, msg, sk=kp.secret_key: pq_sign(suite, sk, msg),
            validator_id=vid,
            execution_domain_digest=genesis.ledger.execution_domain_digest,
            signing_profile=SigningProfile.TEST_128F,
        )
        votes.append(vote)

    quorum = verify_quorum(
        votes,
        body=proposed.body,
        validator_set=genesis.validators.validator_set,
        key_records=genesis.validator_keys_by_id(),
        signing_profile=SigningProfile.TEST_128F,
        expected_execution_domain_digest=genesis.ledger.execution_domain_digest,
    )
    assert quorum.finalized is True
    assert quorum.valid_count == 2
    assert quorum.validator_set_digest == genesis.validators.validator_set_digest


@pytest.mark.crypto
@pytest.mark.slow
def test_quorum_verification_with_loaded_genesis_production_128s(
    bootstrapped_genesis_128s: Path,
    holder_cluster: HolderCluster,
) -> None:
    """Verify real 2-of-3 SLH-DSA-128s production quorum against loaded genesis."""
    genesis = load(bootstrapped_genesis_128s)
    assert genesis.validators.signing_profile is SigningProfile.PRODUCTION_128S

    proposed = build_checkpoint(
        height=0,
        previous_checkpoint_digest=None,
        block_transactions=[dict(entry.payload) for entry in genesis.initial_ledger_ops],
        substate_roots={name: "s512:" + ("bb" * 64) for name in DEFAULT_COMPARTMENTS},
        validator_set=genesis.validators.validator_set,
        epoch=genesis.ledger.initial_epoch,
        issued_at=genesis.ledger.initial_epoch,
        issuer=genesis.ledger.issuer,
        log_namespace=genesis.ledger.log_namespace,
        branch_id=genesis.ledger.branch_id,
    )

    def _sign_vote(vid: str) -> dict[str, Any]:
        kp = holder_cluster.validators_128s.keypairs[vid]
        krec = holder_cluster.validators_128s.key_records[vid]
        return create_validator_vote(
            proposed.body,
            key_record=krec,
            sign_fn=lambda suite, msg, sk=kp.secret_key: pq_sign(suite, sk, msg),
            validator_id=vid,
            execution_domain_digest=genesis.ledger.execution_domain_digest,
            signing_profile=SigningProfile.PRODUCTION_128S,
        )

    with ThreadPoolExecutor(max_workers=2) as pool:
        votes = list(pool.map(_sign_vote, ("validator-1", "validator-3")))

    quorum = verify_quorum(
        votes,
        body=proposed.body,
        validator_set=genesis.validators.validator_set,
        key_records=genesis.validator_keys_by_id(),
        signing_profile=SigningProfile.PRODUCTION_128S,
        expected_execution_domain_digest=genesis.ledger.execution_domain_digest,
    )
    assert quorum.finalized is True
    assert quorum.valid_count == 2


@pytest.mark.crypto
def test_envelope_snapshot_verifies_real_signer_envelope_for_every_owner(
    bootstrapped_genesis_128s: Path,
    holder_cluster: HolderCluster,
) -> None:
    """Build wwaa_core.wwap.AccountSnapshot for every owner and verify a real signer-signed envelope."""
    genesis = load(bootstrapped_genesis_128s)
    nonce_store = MemoryNonceStore()
    payload = validate(
        "route.interest",
        {
            "schema": "wwaa-poc/route.interest/1",
            "topic_prefix": "poc",
            "coarse_scope": "poc:summary",
            "max_results": "10",
        },
    )

    for owner in genesis.owner_accounts():
        snap = genesis.envelope_snapshot(owner.account_id)
        assert isinstance(snap, AccountSnapshot)
        assert owner.runtime_id is not None
        rt = genesis.runtime(owner.runtime_id)
        signer_client = holder_cluster.signers[rt.signer_id].client

        env = unsigned_envelope("route.interest", payload)
        material = prepare_signed_context(
            suite_id=SUITE_SLH_DSA_128F,
            execution_domain_digest=genesis.ledger.execution_domain_digest,
            account_id=owner.account_id,
            policy_epoch=snap.policy_state["policy_epoch"],
            authority_id=owner.account_id,
            audience="alex" if owner.account_id != "alex" else "sam",
            operation_id=f"op-env-{owner.account_id}",
            nonce=secrets.token_bytes(16),
            not_before=0,
            expires_at=100,
            keyset_commitment=snap.policy_state["keyset_commitment"],
            payload_type="route.interest",
            payload=payload,
        )
        sign_res = signer_client.sign_wwap_envelope(
            account_id=owner.account_id,
            m=material.context,
            payload_type="route.interest",
            payload=payload,
        )
        assert sign_res.result is SignerResult.SIGNED, f"signer refused for {owner.account_id}: {sign_res}"
        assert sign_res.signature is not None
        assert sign_res.key_id == rt.delegate_key.key_id

        signed_env = attach_signature(
            env,
            material,
            key_id=sign_res.key_id,
            signature=sign_res.signature,
        )
        border = verify_envelope(
            dumps(signed_env),
            snapshot=snap,
            audience=material.context["audience"],
            ledger_epoch=1,
            nonce_store=nonce_store,
        )
        assert border.decision is Decision.ALLOW, f"border denied {owner.account_id}: {border}"

        # Stale snapshot returns INDETERMINATE (STALE)
        stale_snap = genesis.envelope_snapshot(owner.account_id, stale=True)
        stale_res = verify_envelope(
            dumps(signed_env),
            snapshot=stale_snap,
            audience=material.context["audience"],
            ledger_epoch=1,
            nonce_store=MemoryNonceStore(),
        )
        assert stale_res.decision is Decision.INDETERMINATE
        assert stale_res.sub_state is SubState.STALE
        assert stale_res.reason_code is ReasonCode.STATUS_WATERMARK_STALE


@pytest.mark.crypto
def test_gate_snapshot_builds_for_every_owner_and_payee(
    bootstrapped_genesis_128s: Path,
) -> None:
    """Every owner and payee account yields a validated AccountStateSnapshot usable by the gate."""
    genesis = load(bootstrapped_genesis_128s)
    for owner in genesis.owner_accounts():
        snap = genesis.gate_snapshot(owner.account_id)
        assert isinstance(snap, AccountStateSnapshot)
        assert owner.cold_root_key is not None
        assert owner.cold_root_key.key_id in snap.keys
        assert owner.runtime_id is not None
        assert owner.runtime_id in snap.delegate_bindings
        assert owner.node_id in snap.delegate_bindings
        # Evaluate with empty mandate chain -> fails closed cleanly (VERIFICATION_UNAVAILABLE, no crash)
        counterparty = "alex" if owner.account_id != "alex" else "sam"
        interest = validate(
            "route.interest",
            {
                "schema": "wwaa-poc/route.interest/1",
                "topic_prefix": "poc",
                "coarse_scope": "poc:discover",
                "max_results": "10",
            },
        )
        draft = validate(
            "draft_intent",
            {
                "schema": "wwaa-poc/draft_intent/1",
                "proposal_id": f"prop-{owner.account_id}",
                "action_kind": ActionKind.DISCOVER.value,
                "purpose": "poc:discover",
                "data_scope": ["poc:summary"],
                "recipient_authority_id": counterparty,
                "proposed_params": {"term_cid": None, "in_reply_to": None, "app_terms": None},
                "expires_at": "100",
                "source_manifest_digest": "s512:" + ("55" * 64),
            },
        )
        ev = evaluate(
            draft,
            GateSnapshot(
                account_state=snap,
                current_epoch=1,
                watermark=PolicyWatermark(
                    observed_epoch=1,
                    max_status_age=10,
                    checkpoint_digest=genesis.ledger.genesis_checkpoint_digest,
                ),
                mandate_chain=(),
                budget_ledger=BudgetLedger(),
                execution_domain_digest=genesis.ledger.execution_domain_digest,
                proposed_effect=ProposedEffect(
                    payload_type="route.interest",
                    payload=interest,
                    audience=counterparty,
                ),
                ledger_issuer=genesis.ledger_issuer(),
            ),
        )
        assert ev.decision is Decision.INDETERMINATE

    for payee in genesis.payee_accounts():
        snap = genesis.gate_snapshot(payee.account_id)
        assert isinstance(snap, AccountStateSnapshot)
        assert payee.cold_root_key is not None
        assert snap.keyset["cold_root_key_id"] == payee.cold_root_key.key_id
        assert snap.keyset["delegate_key_ids"] == []


@pytest.mark.crypto
@pytest.mark.slow
def test_gate_allows_real_cold_signed_mandate_for_every_owner(
    bootstrapped_genesis_128s: Path,
    holder_cluster: HolderCluster,
) -> None:
    """Sign a real 128s root mandate via cold-device for every owner and pass the broker gate."""
    genesis = load(bootstrapped_genesis_128s)
    terms, term_cid = _build_dummy_terms()

    for owner in genesis.owner_accounts():
        snap = genesis.gate_snapshot(owner.account_id)
        assert owner.cold_root_key is not None
        assert owner.runtime_id is not None
        counterparty = "alex" if owner.account_id != "alex" else "sam"

        mandate = build_root_mandate(
            mandate_id=f"mandate-{owner.account_id}",
            principal_id=owner.account_id,
            delegate_id=owner.runtime_id,
            audience=f"aud-{owner.account_id}",
            policy_digest=snap.policy_state["active_policy_root"],
            allowed_actions=[ActionKind.DISCOVER, ActionKind.PAY_HOLD],
            recipient_rules=[counterparty],
            purpose_rules=["poc:commerce"],
            data_scope=["poc:summary"],
            per_asset_limits={FIXTURE_ASSET_ID: 50_000_000},
            fee_limits={FIXTURE_ASSET_ID: 1_000_000},
            window_epochs=168,
            budget_authority_id=f"budget-{owner.account_id}",
            expires_at=200,
            issuer_key_id=owner.cold_root_key.key_id,
            depth_remaining=1,
        )
        m_ctx = build_mandate_signed_context(
            mandate,
            execution_domain_digest=genesis.ledger.execution_domain_digest,
            policy_epoch=snap.policy_state["policy_epoch"],
            authority_id=owner.account_id,
            operation_id=f"op-issue-{owner.account_id}",
            nonce=secrets.token_hex(16),
            not_before=0,
            expires_at=200,
            keyset_commitment_digest=snap.policy_state["keyset_commitment"],
        )
        cold_res = holder_cluster.cold.client.sign_root_mandate(
            account_id=owner.account_id,
            m=m_ctx,
            payload=mandate,
            approval_code=f"approve-{owner.account_id}-{secrets.token_hex(6)}",
        )
        assert cold_res.result is SignerResult.SIGNED, f"cold device refused {owner.account_id}: {cold_res}"
        assert cold_res.signature is not None
        sig_block = validate(
            "signature.block",
            {
                "schema": "wwaa-poc/signature.block/1",
                "alg": SUITE_SLH_DSA_128S,
                "key_id": cold_res.key_id,
                "sig": format_hex(cold_res.signature),
                "ctx": m_ctx,
            },
        )

        draft = validate(
            "draft_intent",
            {
                "schema": "wwaa-poc/draft_intent/1",
                "proposal_id": f"prop-allow-{owner.account_id}",
                "action_kind": ActionKind.PAY_HOLD.value,
                "purpose": "poc:commerce",
                "data_scope": ["poc:summary"],
                "recipient_authority_id": counterparty,
                "proposed_params": {
                    "term_cid": term_cid,
                    "in_reply_to": None,
                    "app_terms": None,
                },
                "expires_at": "100",
                "source_manifest_digest": "s512:" + ("66" * 64),
            },
        )
        evaluation = evaluate(
            draft,
            GateSnapshot(
                account_state=snap,
                current_epoch=1,
                watermark=PolicyWatermark(
                    observed_epoch=1,
                    max_status_age=10,
                    checkpoint_digest=genesis.ledger.genesis_checkpoint_digest,
                ),
                mandate_chain=(SignedMandate(body=mandate, signature=sig_block),),
                budget_ledger=BudgetLedger(),
                execution_domain_digest=genesis.ledger.execution_domain_digest,
                pinned_terms={
                    term_cid: PinnedTermsEntry(
                        terms=terms,
                        carry_amount=10_000,
                        payee_account_id=counterparty,
                    )
                },
                audience=mandate["audience"],
                operation_id=f"op-gate-{owner.account_id}",
                proposed_effect=ProposedEffect(
                    payload_type="terms",
                    payload=terms,
                    audience=genesis.ledger_issuer(),
                ),
                ledger_issuer=genesis.ledger_issuer(),
            ),
        )
        assert evaluation.decision is Decision.ALLOW, (
            f"gate did not allow {owner.account_id}: {evaluation.reason_codes}"
        )
        assert evaluation.signed_context_bytes is not None


@pytest.mark.crypto
def test_validate_genesis_rejects_tampering(bootstrapped_genesis_128s: Path) -> None:
    base = loads_strict(bootstrapped_genesis_128s.read_bytes(), reject_noncanonical=True)

    # Tampered validator_set_digest
    bad = copy.deepcopy(base)
    bad["validators"]["validator_set_digest"] = "s512:" + ("00" * 64)
    with pytest.raises(GenesisError, match="validator_set_digest"):
        validate_genesis(bad)

    # Tampered keyset_commitment
    bad = copy.deepcopy(base)
    bad["accounts"]["sam"]["keyset_commitment"] = "s512:" + ("00" * 64)
    with pytest.raises(GenesisError, match="keyset_commitment"):
        validate_genesis(bad)

    # Tampered initial op payload_digest
    bad = copy.deepcopy(base)
    bad["initial_ledger_ops"][0]["payload_digest"] = "s512:" + ("00" * 64)
    with pytest.raises(GenesisError, match="payload_digest"):
        validate_genesis(bad)

    # Tampered acceptance_digest
    bad = copy.deepcopy(base)
    bad["initial_acceptances"][0]["acceptance_digest"] = "s512:" + ("00" * 64)
    with pytest.raises(GenesisError, match="acceptance_digest"):
        validate_genesis(bad)

    # Tampered alpha_q
    bad = copy.deepcopy(base)
    bad["ledger"]["alpha_q"] = "12345"
    with pytest.raises(GenesisError, match="alpha_q"):
        validate_genesis(bad)

    # Non-canonical bytes rejected
    pretty = (str(base).replace("'", '"')).encode("utf-8")
    with pytest.raises(GenesisError):
        validate_genesis(pretty)

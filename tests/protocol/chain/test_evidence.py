"""Tests for the mechanical equivocation predicate (wwaa_ledger.evidence)."""

from __future__ import annotations

import copy
import secrets
from typing import Any

import pytest
from conftest import (
    EXECUTION_DOMAIN_DIGEST,
    ValidatorIdentity,
    ValidatorPool,
    make_sample_tx,
    make_substate_roots,
)
from wwaa_core.canonical import dumps, format_hex
from wwaa_core.dst import digest, digest_text
from wwaa_core.errors import ReasonCode
from wwaa_core.types import SchemaError, record_digest, validate
from wwaa_ledger.checkpoint import build_checkpoint
from wwaa_ledger.evidence import (
    EvidenceError,
    SignedStatement,
    build_equivocation_evidence,
    evaluate_equivocation,
    is_equivocation,
    verify_equivocation_evidence,
)
from wwaa_ledger.quorum import SigningProfile, create_validator_vote


def _flip_first_sig_hex_byte(sig_hex: str) -> str:
    raw = bytearray.fromhex(sig_hex)
    raw[0] ^= 0x01
    return raw.hex()


def _sign_observation(
    signer: ValidatorIdentity,
    *,
    subject_ref: str,
    role: str,
    kind: str,
    measurements_tag: bytes,
    observation_slot: str = "poc:completion",
    observed_at: str = "72",
    purpose: str = "WWAP_ENVELOPE",
    execution_domain_digest: str = EXECUTION_DOMAIN_DIGEST,
) -> SignedStatement:
    obs = validate(
        "obs.statement",
        {
            "schema": "wwaa-poc/obs.statement/1",
            "subject_ref": subject_ref,
            "role": role,
            "kind": kind,
            "observed_at": observed_at,
            "measurements_digest": digest_text(digest("wwaa-poc/v1/test.meas", measurements_tag)),
            "previous_digest": None,
            "observation_slot": observation_slot,
        },
    )
    obs_digest = digest_text(record_digest("obs.statement", obs))
    ctx = validate(
        "signed.context",
        {
            "schema": "wwaa-poc/signed.context/1",
            "protocol_id": "wwaa-poc",
            "profile_version": "1",
            "suite_id": signer.suite_id,
            "execution_domain_digest": execution_domain_digest,
            "account_id": signer.validator_id,
            "policy_epoch": "1",
            "authority_id": "authority-a",
            "purpose": purpose,
            "audience": "authority-b",
            "operation_id": f"obs:{role}:{kind}",
            "nonce": format_hex(secrets.token_bytes(16)),
            "validity_and_fence": {"not_before": "10", "expires_at": "1000", "writer_fence": None},
            "keyset_commitment": digest_text(digest("wwaa-poc/v1/test.ks", b"obs-ks")),
            "payload_digest": obs_digest,
        },
    )
    sig_bytes = signer.sign_fn(signer.suite_id, dumps(ctx))
    sig_block = validate(
        "signature.block",
        {
            "schema": "wwaa-poc/signature.block/1",
            "alg": signer.suite_id,
            "key_id": signer.key_id,
            "sig": format_hex(sig_bytes),
            "ctx": ctx,
        },
    )
    return SignedStatement(signature=sig_block, body=obs)


@pytest.mark.crypto
@pytest.mark.ledger
def test_checkpoint_equivocation_true_and_wire_evidence_roundtrip(pool_128f: ValidatorPool) -> None:
    """Two valid votes by one validator over different bodies at one coordinate are equivocation."""
    v0 = pool_128f.validators[0]
    p_a = build_checkpoint(
        height=0,
        previous_checkpoint_digest=None,
        block_transactions=[make_sample_tx(1)],
        substate_roots=make_substate_roots(0),
        validator_set=pool_128f.validator_set,
        epoch=1,
        issued_at=100,
    )
    p_b = build_checkpoint(
        height=0,
        previous_checkpoint_digest=None,
        block_transactions=[make_sample_tx(2)],
        substate_roots=make_substate_roots(0),
        validator_set=pool_128f.validator_set,
        epoch=1,
        issued_at=100,
    )
    assert p_a.body_digest != p_b.body_digest

    vote_a = create_validator_vote(
        p_a.body,
        key_record=v0.key_record,
        sign_fn=v0.sign_fn,
        validator_id=v0.validator_id,
        execution_domain_digest=EXECUTION_DOMAIN_DIGEST,
        signing_profile=SigningProfile.TEST_128F,
    )
    vote_b = create_validator_vote(
        p_b.body,
        key_record=v0.key_record,
        sign_fn=v0.sign_fn,
        validator_id=v0.validator_id,
        execution_domain_digest=EXECUTION_DOMAIN_DIGEST,
        signing_profile=SigningProfile.TEST_128F,
    )

    # Works with SignedStatement + body, bare validator.signature, and bare signature.block
    stmt_a = SignedStatement(signature=vote_a, body=p_a.body)
    stmt_b = SignedStatement(signature=vote_b, body=p_b.body)
    eval_res = evaluate_equivocation(stmt_a, stmt_b, v0.key_record)
    assert eval_res.is_equivocation is True
    assert eval_res.reason_code is ReasonCode.EQUIVOCATION_PROVEN
    assert is_equivocation(stmt_a, stmt_b, v0.key_record) is True
    assert is_equivocation(vote_a, vote_b, v0.key_record) is True
    assert is_equivocation(vote_a["signature"], vote_b["signature"], v0.key_record) is True

    # Wire equivocation.evidence build + verify round-trip (test-128f profile)
    ev = build_equivocation_evidence(
        p_a.body,
        vote_a,
        p_b.body,
        vote_b,
        v0.key_record,
        signing_profile=SigningProfile.TEST_128F,
    )
    # Passes frozen contract validation directly with test-128f marker (no observation_slot)
    validate("equivocation.evidence", ev)
    assert ev["slot_type"] == "checkpoint"
    assert ev["signing_profile"] == SigningProfile.TEST_128F.value
    assert "observation_slot" not in ev
    # Default rejects marked 128f evidence unless allow_test_profile=True
    assert verify_equivocation_evidence(ev, v0.key_record).is_equivocation is False
    # Unmarked 128f checkpoint evidence is refused even when allow_test_profile=True
    unmarked_ev = copy.deepcopy(ev)
    del unmarked_ev["signing_profile"]
    assert verify_equivocation_evidence(unmarked_ev, v0.key_record, allow_test_profile=True).is_equivocation is False
    # Checkpoint evidence carrying observation_slot is refused
    polluted_ckpt_ev = copy.deepcopy(ev)
    polluted_ckpt_ev["observation_slot"] = "poc:slot-a"
    assert verify_equivocation_evidence(polluted_ckpt_ev, v0.key_record, allow_test_profile=True).is_equivocation is False
    ev_res = verify_equivocation_evidence(
        ev,
        v0.key_record,
        first_body=p_a.body,
        second_body=p_b.body,
        allow_test_profile=True,
    )
    assert ev_res.is_equivocation is True
    assert ev_res.reason_code is ReasonCode.EQUIVOCATION_PROVEN


@pytest.mark.crypto
@pytest.mark.ledger
def test_observation_slot_equivocation_true_and_false_cases(delegate_128f: ValidatorIdentity) -> None:
    """Contradicting obs.statement signatures at the same observation_slot are equivocation (Act 4.4)."""
    subject = digest_text(digest("wwaa-poc/v1/test.subject", b"subject-1"))
    stmt_good = _sign_observation(
        delegate_128f,
        subject_ref=subject,
        role="poc:observer",
        kind="poc:completion",
        observation_slot="poc:slot-a",
        measurements_tag=b"measurement-pass",
    )
    stmt_conflict = _sign_observation(
        delegate_128f,
        subject_ref=subject,
        role="poc:observer",
        kind="poc:completion",
        observation_slot="poc:slot-a",
        measurements_tag=b"measurement-conflict",
    )
    assert is_equivocation(stmt_good, stmt_conflict, delegate_128f.key_record) is True

    # Build and verify frozen wire equivocation.evidence with slot_type="observation"
    assert stmt_good.body is not None and stmt_conflict.body is not None
    obs_ev = build_equivocation_evidence(
        stmt_good.body,
        stmt_good.signature,
        stmt_conflict.body,
        stmt_conflict.signature,
        delegate_128f.key_record,
    )
    validate("equivocation.evidence", obs_ev)
    assert obs_ev["slot_type"] == "observation"
    assert obs_ev["issuer"] is None
    assert obs_ev["subject_ref"] == subject
    assert obs_ev["observation_slot"] == "poc:slot-a"
    obs_ev_res = verify_equivocation_evidence(
        obs_ev,
        delegate_128f.key_record,
        first_body=stmt_good.body,
        second_body=stmt_conflict.body,
    )
    assert obs_ev_res.is_equivocation is True
    assert obs_ev_res.reason_code is ReasonCode.EQUIVOCATION_PROVEN

    # (a) Evidence whose declared observation_slot differs from the bodies' slot is refused
    mismatched_slot_ev = copy.deepcopy(obs_ev)
    mismatched_slot_ev["observation_slot"] = "poc:slot-other"
    validate("equivocation.evidence", mismatched_slot_ev)
    mismatched_res = verify_equivocation_evidence(
        mismatched_slot_ev,
        delegate_128f.key_record,
        first_body=stmt_good.body,
        second_body=stmt_conflict.body,
    )
    assert mismatched_res.is_equivocation is False
    assert mismatched_res.reason_code is ReasonCode.NOT_MECHANICAL

    # (c) Observation evidence missing observation_slot is refused at contract validation and verification
    missing_slot_ev = copy.deepcopy(obs_ev)
    del missing_slot_ev["observation_slot"]
    with pytest.raises(SchemaError, match="observation_slot"):
        validate("equivocation.evidence", missing_slot_ev)
    assert (
        verify_equivocation_evidence(
            missing_slot_ev,
            delegate_128f.key_record,
            first_body=stmt_good.body,
            second_body=stmt_conflict.body,
        ).is_equivocation
        is False
    )

    # (b) Same (subject_ref, role, kind) but DIFFERENT observation_slot -> NOT equivocation,
    # and build_equivocation_evidence refuses to build evidence from them
    stmt_other_slot = _sign_observation(
        delegate_128f,
        subject_ref=subject,
        role="poc:observer",
        kind="poc:completion",
        observation_slot="poc:slot-b",
        measurements_tag=b"measurement-conflict",
    )
    assert stmt_other_slot.body is not None
    assert is_equivocation(stmt_good, stmt_other_slot, delegate_128f.key_record) is False
    with pytest.raises(EvidenceError):
        build_equivocation_evidence(
            stmt_good.body,
            stmt_good.signature,
            stmt_other_slot.body,
            stmt_other_slot.signature,
            delegate_128f.key_record,
        )

    # Different slot (different kind) -> NOT equivocation
    stmt_other_kind = _sign_observation(
        delegate_128f,
        subject_ref=subject,
        role="poc:observer",
        kind="poc:arrival",
        observation_slot="poc:slot-a",
        measurements_tag=b"measurement-other",
    )
    assert is_equivocation(stmt_good, stmt_other_kind, delegate_128f.key_record) is False

    # Different subject -> NOT equivocation
    other_subject = digest_text(digest("wwaa-poc/v1/test.subject", b"subject-2"))
    stmt_other_subject = _sign_observation(
        delegate_128f,
        subject_ref=other_subject,
        role="poc:observer",
        kind="poc:completion",
        observation_slot="poc:slot-a",
        measurements_tag=b"measurement-conflict",
    )
    assert is_equivocation(stmt_good, stmt_other_subject, delegate_128f.key_record) is False

    # Different purpose -> NOT equivocation
    stmt_other_purpose = _sign_observation(
        delegate_128f,
        subject_ref=subject,
        role="poc:observer",
        kind="poc:completion",
        observation_slot="poc:slot-a",
        measurements_tag=b"measurement-conflict",
        purpose="DISPATCH",
    )
    assert is_equivocation(stmt_good, stmt_other_purpose, delegate_128f.key_record) is False


@pytest.mark.crypto
@pytest.mark.ledger
def test_equivocation_false_cases_comprehensive(pool_128f: ValidatorPool) -> None:
    """Everything except two valid signatures by one key over different bodies at one slot is False."""
    v0, v1, v2 = pool_128f.validators
    p0_a = build_checkpoint(
        height=0,
        previous_checkpoint_digest=None,
        block_transactions=[make_sample_tx(10)],
        substate_roots=make_substate_roots(10),
        validator_set=pool_128f.validator_set,
        epoch=1,
        issued_at=100,
    )
    p0_b = build_checkpoint(
        height=0,
        previous_checkpoint_digest=None,
        block_transactions=[make_sample_tx(11)],
        substate_roots=make_substate_roots(10),
        validator_set=pool_128f.validator_set,
        epoch=1,
        issued_at=100,
    )
    p1 = build_checkpoint(
        height=1,
        previous_checkpoint_digest=p0_a.body_digest,
        block_transactions=[make_sample_tx(12)],
        prior_events=[make_sample_tx(10)],
        substate_roots=make_substate_roots(11),
        validator_set=pool_128f.validator_set,
        epoch=2,
        issued_at=110,
    )

    vote_v0_a1 = create_validator_vote(
        p0_a.body,
        key_record=v0.key_record,
        sign_fn=v0.sign_fn,
        validator_id=v0.validator_id,
        execution_domain_digest=EXECUTION_DOMAIN_DIGEST,
        signing_profile=SigningProfile.TEST_128F,
    )
    vote_v0_a2 = create_validator_vote(
        p0_a.body,
        key_record=v0.key_record,
        sign_fn=v0.sign_fn,
        validator_id=v0.validator_id,
        execution_domain_digest=EXECUTION_DOMAIN_DIGEST,
        signing_profile=SigningProfile.TEST_128F,
    )
    vote_v0_b = create_validator_vote(
        p0_b.body,
        key_record=v0.key_record,
        sign_fn=v0.sign_fn,
        validator_id=v0.validator_id,
        execution_domain_digest=EXECUTION_DOMAIN_DIGEST,
        signing_profile=SigningProfile.TEST_128F,
    )
    vote_v1_b = create_validator_vote(
        p0_b.body,
        key_record=v1.key_record,
        sign_fn=v1.sign_fn,
        validator_id=v1.validator_id,
        execution_domain_digest=EXECUTION_DOMAIN_DIGEST,
        signing_profile=SigningProfile.TEST_128F,
    )
    vote_v0_h1 = create_validator_vote(
        p1.body,
        key_record=v0.key_record,
        sign_fn=v0.sign_fn,
        validator_id=v0.validator_id,
        execution_domain_digest=EXECUTION_DOMAIN_DIGEST,
        signing_profile=SigningProfile.TEST_128F,
    )

    # 1. Identical statement passed twice -> False
    assert is_equivocation(vote_v0_a1, vote_v0_a1, v0.key_record) is False

    # 2. Two DIFFERENT valid hedged signatures over the SAME body -> False (review U-06)
    assert vote_v0_a1["signature"]["sig"] != vote_v0_a2["signature"]["sig"]
    res_same = evaluate_equivocation(vote_v0_a1, vote_v0_a2, v0.key_record)
    assert res_same.is_equivocation is False
    assert res_same.reason_code is ReasonCode.NOT_MECHANICAL

    # 3. Different slots (height 0 vs height 1) -> False
    assert is_equivocation(vote_v0_a1, vote_v0_h1, v0.key_record) is False
    assert (
        is_equivocation(
            SignedStatement(signature=vote_v0_a1, body=p0_a.body),
            SignedStatement(signature=vote_v0_h1, body=p1.body),
            v0.key_record,
        )
        is False
    )

    # 4. Spoofing slot wrapper on votes from different heights -> False (slot is signed!)
    spoofed_slot = ("ledger.checkpoint", "ledger-sequencer", "ledger", "main", "0")
    assert (
        is_equivocation(
            SignedStatement(signature=vote_v0_a1, body=p0_a.body, slot=spoofed_slot),
            SignedStatement(signature=vote_v0_h1, body=p1.body, slot=spoofed_slot),
            v0.key_record,
        )
        is False
    )

    # 5. Different signing keys -> False
    assert is_equivocation(vote_v0_a1, vote_v1_b, v0.key_record) is False
    assert is_equivocation(vote_v0_a1, vote_v1_b, v1.key_record) is False

    # 6. Wrong key_record (v2's key record for v0's equivocation) -> False
    assert is_equivocation(vote_v0_a1, vote_v0_b, v2.key_record) is False

    # 7. Corrupted signature on statement a -> False (EVIDENCE_SIGNATURE_INVALID)
    bad_a = copy.deepcopy(vote_v0_a1)
    bad_a["signature"]["sig"] = _flip_first_sig_hex_byte(bad_a["signature"]["sig"])
    res_bad_a = evaluate_equivocation(bad_a, vote_v0_b, v0.key_record)
    assert res_bad_a.is_equivocation is False
    assert res_bad_a.reason_code is ReasonCode.EVIDENCE_SIGNATURE_INVALID

    # 8. Corrupted signature on statement b -> False
    bad_b = copy.deepcopy(vote_v0_b)
    bad_b["signature"]["sig"] = _flip_first_sig_hex_byte(bad_b["signature"]["sig"])
    assert is_equivocation(vote_v0_a1, bad_b, v0.key_record) is False

    # 9. Body digest disagrees with signed payload_digest -> False
    assert (
        is_equivocation(
            SignedStatement(signature=vote_v0_a1, body=p0_b.body),
            SignedStatement(signature=vote_v0_b, body=p0_b.body),
            v0.key_record,
        )
        is False
    )

    # 10. Different execution domain -> False
    other_domain = digest_text(digest("wwaa-poc/v1/domain.other", b"other"))
    vote_other_dom = create_validator_vote(
        p0_b.body,
        key_record=v0.key_record,
        sign_fn=v0.sign_fn,
        validator_id=v0.validator_id,
        execution_domain_digest=other_domain,
        signing_profile=SigningProfile.TEST_128F,
    )
    assert is_equivocation(vote_v0_a1, vote_other_dom, v0.key_record) is False

    # 11. Malformed key_record or statements -> False (never raises)
    assert is_equivocation(vote_v0_a1, vote_v0_b, {"bad": "key"}) is False
    assert is_equivocation({"bad": "stmt"}, vote_v0_b, v0.key_record) is False
    assert (
        is_equivocation(
            vote_v0_a1,
            vote_v0_b,
            {"schema": "wwaa-poc/key/1", "suite_id": "frodokem-640-shake-salted", "public_key": "aa" * 32},
        )
        is False
    )

    # 12. Forging wire equivocation.evidence from two different heights rejected
    forged_ev = {
        "schema": "wwaa-poc/equivocation.evidence/1",
        "issuer": "ledger-sequencer",
        "log_namespace": "ledger",
        "branch_id": "main",
        "sequence": "0",
        "key_id": v0.key_id,
        "first_body_digest": p0_a.body_digest,
        "second_body_digest": p1.body_digest,
        "first_signature": vote_v0_a1["signature"],
        "second_signature": vote_v0_h1["signature"],
        "slot_type": "checkpoint",
        "signing_profile": "test-128f",
    }
    assert verify_equivocation_evidence(forged_ev, v0.key_record, allow_test_profile=True).is_equivocation is False

    # 13. build_equivocation_evidence fails closed on non-equivocation
    with pytest.raises(EvidenceError):
        build_equivocation_evidence(
            p0_a.body,
            vote_v0_a1,
            p0_a.body,
            vote_v0_a2,
            v0.key_record,
            signing_profile=SigningProfile.TEST_128F,
        )


@pytest.mark.crypto
@pytest.mark.ledger
@pytest.mark.slow
def test_production_128s_checkpoint_equivocation_validates_against_frozen_schema(
    pool_128s: ValidatorPool,
    golden_chain_128s: tuple[list[Any], list[list[dict[str, Any]]], list[dict[str, str]]],
) -> None:
    """Real SLH-DSA-128s checkpoint equivocation passes frozen validate('equivocation.evidence')."""
    v0 = pool_128s.validators[0]
    block0 = golden_chain_128s[0][0]
    vote_a = block0.signatures[0]
    assert vote_a["signature"]["key_id"] == v0.key_id

    # Sign ONE conflicting body at the exact same height-0 coordinate
    p_b = build_checkpoint(
        height=0,
        previous_checkpoint_digest=None,
        block_transactions=[make_sample_tx(51)],
        substate_roots=make_substate_roots(0),
        validator_set=pool_128s.validator_set,
        epoch=1,
        issued_at=100,
    )
    vote_b = create_validator_vote(
        p_b.body,
        key_record=v0.key_record,
        sign_fn=v0.sign_fn,
        validator_id=v0.validator_id,
        execution_domain_digest=EXECUTION_DOMAIN_DIGEST,
        signing_profile=SigningProfile.PRODUCTION_128S,
    )

    ev = build_equivocation_evidence(
        block0.body,
        vote_a,
        p_b.body,
        vote_b,
        v0.key_record,
        signing_profile=SigningProfile.PRODUCTION_128S,
    )
    # Passes frozen contract schema directly (no test-profile escape hatch)
    validate("equivocation.evidence", ev)
    res = verify_equivocation_evidence(ev, v0.key_record, first_body=block0.body, second_body=p_b.body)
    assert res.is_equivocation is True
    assert res.reason_code is ReasonCode.EQUIVOCATION_PROVEN

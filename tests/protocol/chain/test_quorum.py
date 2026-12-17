"""Quorum edge-case tests with real SLH-DSA validator signatures."""

from __future__ import annotations

import copy
import secrets

import pytest
from conftest import EXECUTION_DOMAIN_DIGEST, ValidatorPool, make_sample_tx, make_substate_roots
from wwaa_core.canonical import dumps, format_hex
from wwaa_core.dst import digest, digest_text
from wwaa_core.types import SchemaError, validate
from wwaa_ledger.checkpoint import build_checkpoint
from wwaa_ledger.quorum import (
    SigningProfile,
    build_validator_set,
    create_validator_vote,
    validate_validator_vote_shape,
    verify_quorum,
)


def _proposed_block(pool: ValidatorPool):
    return build_checkpoint(
        height=0,
        previous_checkpoint_digest=None,
        block_transactions=[make_sample_tx(1)],
        substate_roots=make_substate_roots(0),
        validator_set=pool.validator_set,
        epoch=1,
        issued_at=100,
    )


@pytest.fixture(scope="module")
def _base_quorum(pool_128f: ValidatorPool):
    """Module-scoped proposed block and real votes from all 3 validators + outsider."""
    proposed = _proposed_block(pool_128f)
    votes = [
        create_validator_vote(
            proposed.body,
            key_record=v.key_record,
            sign_fn=v.sign_fn,
            validator_id=v.validator_id,
            execution_domain_digest=EXECUTION_DOMAIN_DIGEST,
            signing_profile=SigningProfile.TEST_128F,
        )
        for v in pool_128f.validators
    ]
    outsider = pool_128f.outsider
    assert outsider is not None
    vote_outsider = create_validator_vote(
        proposed.body,
        key_record=outsider.key_record,
        sign_fn=outsider.sign_fn,
        validator_id=outsider.validator_id,
        execution_domain_digest=EXECUTION_DOMAIN_DIGEST,
        signing_profile=SigningProfile.TEST_128F,
    )
    return proposed, votes, vote_outsider


@pytest.mark.crypto
@pytest.mark.ledger
def test_quorum_thresholds_zero_one_two_three(
    pool_128f: ValidatorPool,
    _base_quorum,
) -> None:
    """0-of-3 and 1-of-3 fail closed; 2-of-3 and 3-of-3 finalize (test-128f profile)."""
    proposed, votes, _vote_outsider = _base_quorum

    # 0 of 3 -> fails closed
    res0 = verify_quorum(
        [],
        body=proposed.body,
        validator_set=pool_128f.validator_set,
        key_records=pool_128f.key_records,
        signing_profile=SigningProfile.TEST_128F,
        expected_execution_domain_digest=EXECUTION_DOMAIN_DIGEST,
    )
    assert res0.finalized is False
    assert res0.valid_count == 0
    assert res0.signing_profile is SigningProfile.TEST_128F

    # 1 of 3 -> fails closed
    res1 = verify_quorum(
        [votes[0]],
        body=proposed.body,
        validator_set=pool_128f.validator_set,
        key_records=pool_128f.key_records,
        signing_profile=SigningProfile.TEST_128F,
        expected_execution_domain_digest=EXECUTION_DOMAIN_DIGEST,
    )
    assert res1.finalized is False
    assert res1.valid_count == 1

    # 2 of 3 -> passes
    res2 = verify_quorum(
        votes[:2],
        body=proposed.body,
        validator_set=pool_128f.validator_set,
        key_records=pool_128f.key_records,
        signing_profile=SigningProfile.TEST_128F,
        expected_execution_domain_digest=EXECUTION_DOMAIN_DIGEST,
    )
    assert res2.finalized is True
    assert res2.valid_count == 2
    assert len(res2.accepted_key_ids) == 2

    # 3 of 3 -> passes
    res3 = verify_quorum(
        votes,
        body=proposed.body,
        validator_set=pool_128f.validator_set,
        key_records=pool_128f.key_records,
        signing_profile=SigningProfile.TEST_128F,
        expected_execution_domain_digest=EXECUTION_DOMAIN_DIGEST,
    )
    assert res3.finalized is True
    assert res3.valid_count == 3
    assert len(res3.accepted_key_ids) == 3


@pytest.mark.crypto
@pytest.mark.ledger
def test_duplicate_signer_counted_once_including_hedged_resign(
    pool_128f: ValidatorPool,
    _base_quorum,
) -> None:
    """Submitting the same vote twice or two hedged signatures from one key counts as 1."""
    proposed, votes, _vote_outsider = _base_quorum
    v0 = pool_128f.validators[0]
    vote0_a = votes[0]
    vote0_b = create_validator_vote(
        proposed.body,
        key_record=v0.key_record,
        sign_fn=v0.sign_fn,
        validator_id=v0.validator_id,
        execution_domain_digest=EXECUTION_DOMAIN_DIGEST,
        signing_profile=SigningProfile.TEST_128F,
    )
    # Real hedged SLH-DSA produces two distinct valid signatures
    assert vote0_a["signature"]["sig"] != vote0_b["signature"]["sig"]

    # Identical duplicate -> 1 of 2 -> fails
    res_exact_dup = verify_quorum(
        [vote0_a, copy.deepcopy(vote0_a)],
        body=proposed.body,
        validator_set=pool_128f.validator_set,
        key_records=pool_128f.key_records,
        signing_profile=SigningProfile.TEST_128F,
    )
    assert res_exact_dup.finalized is False
    assert res_exact_dup.valid_count == 1
    assert len(res_exact_dup.rejected) == 1
    assert "duplicate" in res_exact_dup.rejected[0].reason

    # Distinct hedged re-signature by same validator -> still 1 of 2 -> fails
    res_hedged_dup = verify_quorum(
        [vote0_a, vote0_b],
        body=proposed.body,
        validator_set=pool_128f.validator_set,
        key_records=pool_128f.key_records,
        signing_profile=SigningProfile.TEST_128F,
    )
    assert res_hedged_dup.finalized is False
    assert res_hedged_dup.valid_count == 1
    assert len(res_hedged_dup.rejected) == 1

    # Adding a second distinct validator reaches quorum (2 valid, 1 duplicate ignored)
    vote1 = votes[1]
    res_ok = verify_quorum(
        [vote0_a, vote0_b, vote1],
        body=proposed.body,
        validator_set=pool_128f.validator_set,
        key_records=pool_128f.key_records,
        signing_profile=SigningProfile.TEST_128F,
    )
    assert res_ok.finalized is True
    assert res_ok.valid_count == 2
    assert len(res_ok.rejected) == 1


@pytest.mark.crypto
@pytest.mark.ledger
def test_outsider_signature_counts_for_nothing(
    pool_128f: ValidatorPool,
    _base_quorum,
) -> None:
    """A valid SLH-DSA signature from a non-member key counts for nothing."""
    proposed, votes, vote_outsider = _base_quorum
    vote_member = votes[0]

    # Even when outsider's public key is present in all_key_records, it is not in validator_set
    res = verify_quorum(
        [vote_member, vote_outsider],
        body=proposed.body,
        validator_set=pool_128f.validator_set,
        key_records=pool_128f.all_key_records,
        signing_profile=SigningProfile.TEST_128F,
    )
    assert res.finalized is False
    assert res.valid_count == 1
    assert len(res.rejected) == 1
    assert "not a member" in res.rejected[0].reason


@pytest.mark.crypto
@pytest.mark.ledger
def test_wrong_validator_set_digest_rejected(
    pool_128f: ValidatorPool,
    _base_quorum,
) -> None:
    """Votes over a different validator-set digest (keyset_commitment) count for nothing."""
    proposed, votes, _vote_outsider = _base_quorum
    assert pool_128f.outsider is not None
    other_vset = build_validator_set(
        [pool_128f.validators[0].key_record, pool_128f.outsider.key_record],
        threshold=2,
    )
    other_set_digest = digest_text(digest("wwaa-poc/v1/test.other_set", b"different-set"))

    # Validator 0 signs a valid vote with wrong keyset_commitment
    v0 = pool_128f.validators[0]
    bad_ctx = validate(
        "signed.context",
        {
            "schema": "wwaa-poc/signed.context/1",
            "protocol_id": "wwaa-poc",
            "profile_version": "1",
            "suite_id": v0.suite_id,
            "execution_domain_digest": EXECUTION_DOMAIN_DIGEST,
            "account_id": v0.validator_id,
            "policy_epoch": proposed.body["epoch"],
            "authority_id": proposed.body["issuer"],
            "purpose": "CHECKPOINT",
            "audience": proposed.body["log_namespace"],
            "operation_id": f"checkpoint:{proposed.body['log_namespace']}:{proposed.body['branch_id']}:{proposed.body['sequence']}",
            "nonce": format_hex(secrets.token_bytes(16)),
            "validity_and_fence": {"not_before": "100", "expires_at": "1100", "writer_fence": None},
            "keyset_commitment": other_set_digest,
            "payload_digest": proposed.body_digest,
        },
    )
    bad_sig = v0.sign_fn(v0.suite_id, dumps(bad_ctx))
    bad_vote = {
        "schema": "wwaa-poc/validator.signature/1",
        "body_digest": proposed.body_digest,
        "signing_profile": "test-128f",
        "signature": {
            "schema": "wwaa-poc/signature.block/1",
            "alg": v0.suite_id,
            "key_id": v0.key_id,
            "sig": format_hex(bad_sig),
            "ctx": bad_ctx,
        },
    }
    good_vote = votes[1]

    res = verify_quorum(
        [bad_vote, good_vote],
        body=proposed.body,
        validator_set=pool_128f.validator_set,
        key_records=pool_128f.key_records,
        signing_profile=SigningProfile.TEST_128F,
    )
    assert res.finalized is False
    assert res.valid_count == 1
    assert any("validator_set_digest" in r.reason for r in res.rejected)

    # Verifying against a different pinned validator_set also fails immediately
    res_wrong_pinned = verify_quorum(
        [good_vote],
        body=proposed.body,
        validator_set=other_vset,
        key_records=pool_128f.all_key_records,
        signing_profile=SigningProfile.TEST_128F,
    )
    assert res_wrong_pinned.finalized is False
    assert res_wrong_pinned.reason is not None
    assert "validator_set_digest" in res_wrong_pinned.reason


@pytest.mark.crypto
@pytest.mark.ledger
@pytest.mark.parametrize("bad_purpose", ["DISPATCH", "WWAP_ENVELOPE", "APPROVAL", "ROOT_MANDATE"])
def test_wrong_purpose_rejected(
    pool_128f: ValidatorPool,
    _base_quorum,
    bad_purpose: str,
) -> None:
    """Real signatures by a validator key over any non-CHECKPOINT purpose count for nothing."""
    proposed, votes, _vote_outsider = _base_quorum
    v0 = pool_128f.validators[0]

    wrong_purpose_ctx = validate(
        "signed.context",
        {
            "schema": "wwaa-poc/signed.context/1",
            "protocol_id": "wwaa-poc",
            "profile_version": "1",
            "suite_id": v0.suite_id,
            "execution_domain_digest": EXECUTION_DOMAIN_DIGEST,
            "account_id": v0.validator_id,
            "policy_epoch": proposed.body["epoch"],
            "authority_id": proposed.body["issuer"],
            "purpose": bad_purpose,
            "audience": proposed.body["log_namespace"],
            "operation_id": f"checkpoint:{proposed.body['log_namespace']}:{proposed.body['branch_id']}:{proposed.body['sequence']}",
            "nonce": format_hex(secrets.token_bytes(16)),
            "validity_and_fence": {"not_before": "100", "expires_at": "1100", "writer_fence": None},
            "keyset_commitment": proposed.body["validator_set_digest"],
            "payload_digest": proposed.body_digest,
        },
    )
    sig_bytes = v0.sign_fn(v0.suite_id, dumps(wrong_purpose_ctx))
    bad_vote = {
        "schema": "wwaa-poc/validator.signature/1",
        "body_digest": proposed.body_digest,
        "signing_profile": "test-128f",
        "signature": {
            "schema": "wwaa-poc/signature.block/1",
            "alg": v0.suite_id,
            "key_id": v0.key_id,
            "sig": format_hex(sig_bytes),
            "ctx": wrong_purpose_ctx,
        },
    }
    good_vote = votes[1]

    res = verify_quorum(
        [bad_vote, good_vote],
        body=proposed.body,
        validator_set=pool_128f.validator_set,
        key_records=pool_128f.key_records,
        signing_profile=SigningProfile.TEST_128F,
    )
    assert res.finalized is False
    assert res.valid_count == 1
    assert len(res.rejected) == 1
    assert "purpose" in res.rejected[0].reason.lower()


@pytest.mark.crypto
@pytest.mark.ledger
def test_test_profile_votes_rejected_under_production_profile(
    pool_128f: ValidatorPool,
    _base_quorum,
) -> None:
    """Marked test-128f votes MUST be refused whenever production-128s is required."""
    proposed, votes, _vote_outsider = _base_quorum
    assert votes[0]["signing_profile"] == SigningProfile.TEST_128F.value
    assert votes[1]["signing_profile"] == SigningProfile.TEST_128F.value

    with pytest.raises(SchemaError, match="signing_profile"):
        validate_validator_vote_shape(votes[0], signing_profile=SigningProfile.PRODUCTION_128S)

    res = verify_quorum(
        votes[:2],
        body=proposed.body,
        validator_set=pool_128f.validator_set,
        key_records=pool_128f.key_records,
        signing_profile=SigningProfile.PRODUCTION_128S,
    )
    assert res.finalized is False
    assert res.valid_count == 0
    assert len(res.rejected) == 2


@pytest.mark.crypto
@pytest.mark.ledger
def test_unmarked_128f_vote_is_refused(
    pool_128f: ValidatorPool,
    _base_quorum,
) -> None:
    """A 128f validator vote missing the ``signing_profile: test-128f`` marker MUST be refused."""
    proposed, votes, _vote_outsider = _base_quorum
    unmarked = copy.deepcopy(votes[0])
    del unmarked["signing_profile"]

    # Refused directly by the frozen contract and by validate_validator_vote_shape
    with pytest.raises(SchemaError, match="128s"):
        validate("validator.signature", unmarked)
    with pytest.raises(SchemaError, match="128s"):
        validate_validator_vote_shape(unmarked, signing_profile=SigningProfile.TEST_128F)
    with pytest.raises(SchemaError, match="128s"):
        validate_validator_vote_shape(unmarked, signing_profile=SigningProfile.PRODUCTION_128S)

    # Counts for nothing in quorum verification even under TEST_128F
    res = verify_quorum(
        [unmarked, votes[1]],
        body=proposed.body,
        validator_set=pool_128f.validator_set,
        key_records=pool_128f.key_records,
        signing_profile=SigningProfile.TEST_128F,
    )
    assert res.finalized is False
    assert res.valid_count == 1
    assert len(res.rejected) == 1
    assert "128s" in res.rejected[0].reason

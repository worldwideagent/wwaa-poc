"""Meta-test proving that CHAIN tamper tests fail against a planted always-true verifier.

Every cryptographic tamper check is constructed once and executed against:
1. The real liboqs SLH-DSA verifier (``wwaa_core.crypto_pq.public.verify``) — all checks MUST pass.
2. A planted always-true stub verifier (``lambda *_: True``) — EVERY check MUST fail
   with ``AssertionError``, proving the tests genuinely exercise signature verification.
"""

from __future__ import annotations

import copy
from collections.abc import Callable
from typing import Any

import pytest
from conftest import EXECUTION_DOMAIN_DIGEST, ValidatorPool, make_sample_tx, make_substate_roots
from wwaa_core.canonical import dumps, format_hex
from wwaa_core.crypto_pq.public import verify as real_verify
from wwaa_core.dst import digest, digest_text
from wwaa_ledger.checkpoint import (
    FinalizedCheckpoint,
    build_checkpoint,
    checkpoint_body_digest,
    verify_chain,
)
from wwaa_ledger.evidence import is_equivocation
from wwaa_ledger.quorum import VerifyFn, create_validator_vote


def _flip_hex_byte(hex_str: str, pos: int = 0, mask: int = 0x01) -> str:
    raw = bytearray.fromhex(hex_str)
    raw[pos] ^= mask
    return raw.hex()


@pytest.fixture(scope="module")
def _meta_tamper_artifacts(
    pool_128f: ValidatorPool,
    chain_128f: tuple[list[FinalizedCheckpoint], list[list[dict[str, Any]]], list[dict[str, str]]],
) -> dict[str, Any]:
    """Pre-sign the few extra real signatures once so real and meta tests share exact inputs."""
    blocks = chain_128f[0]
    v0 = pool_128f.validators[0]
    ctx_bytes = dumps(blocks[0].signatures[0]["signature"]["ctx"])
    wrong_key_sig = format_hex(pool_128f.validators[2].sign_fn(pool_128f.profile.suite_id, ctx_bytes))

    p_a = build_checkpoint(
        height=0,
        previous_checkpoint_digest=None,
        block_transactions=[make_sample_tx(70)],
        substate_roots=make_substate_roots(70),
        validator_set=pool_128f.validator_set,
        epoch=1,
        issued_at=700,
    )
    p_b = build_checkpoint(
        height=0,
        previous_checkpoint_digest=None,
        block_transactions=[make_sample_tx(71)],
        substate_roots=make_substate_roots(70),
        validator_set=pool_128f.validator_set,
        epoch=1,
        issued_at=700,
    )
    vote_real = create_validator_vote(
        p_a.body,
        key_record=v0.key_record,
        sign_fn=v0.sign_fn,
        validator_id=v0.validator_id,
        execution_domain_digest=EXECUTION_DOMAIN_DIGEST,
        signing_profile=pool_128f.profile,
    )
    vote_b = create_validator_vote(
        p_b.body,
        key_record=v0.key_record,
        sign_fn=v0.sign_fn,
        validator_id=v0.validator_id,
        execution_domain_digest=EXECUTION_DOMAIN_DIGEST,
        signing_profile=pool_128f.profile,
    )
    return {
        "wrong_key_sig": wrong_key_sig,
        "vote_real": vote_real,
        "vote_b": vote_b,
    }


def _cryptographic_tamper_checks(
    pool: ValidatorPool,
    blocks: list[FinalizedCheckpoint],
    artifacts: dict[str, Any],
    verify_fn: VerifyFn,
) -> list[tuple[str, Callable[[], None]]]:
    """Build cryptographic tamper checks that depend on real signature verification."""
    checks: list[tuple[str, Callable[[], None]]] = []

    # 1. Flip one signature bit on each block in the 3-block chain
    for block_idx in range(len(blocks)):
        def _make_sig_bit_flip(idx: int) -> Callable[[], None]:
            def _check() -> None:
                tampered = copy.deepcopy(blocks)
                sigs = list(tampered[idx].signatures)
                # Flip a bit in the first signature; quorum is 2-of-3 with 2 sigs present,
                # so breaking 1 signature drops valid count from 2 to 1.
                sigs[0]["signature"]["sig"] = _flip_hex_byte(sigs[0]["signature"]["sig"], pos=17, mask=0x04)
                tampered[idx] = FinalizedCheckpoint(
                    body=tampered[idx].body,
                    body_digest=tampered[idx].body_digest,
                    tx_root=tampered[idx].tx_root,
                    compartment_manifest=tampered[idx].compartment_manifest,
                    signing_profile=tampered[idx].signing_profile,
                    signatures=tuple(sigs),
                    status=tampered[idx].status,
                )
                res = verify_chain(
                    tampered,
                    validator_set=pool.validator_set,
                    key_records=pool.key_records,
                    expected_profile=pool.profile,
                    expected_execution_domain_digest=EXECUTION_DOMAIN_DIGEST,
                    verify_fn=verify_fn,
                )
                assert not res.valid and res.first_bad_index == idx, (
                    f"unexpectedly accepted flipped signature on block {idx}"
                )
            return _check

        checks.append((f"block_{block_idx}_sig_bit_flip", _make_sig_bit_flip(block_idx)))

    # 2. Forge a modified block body AND rewrite body_digest + vote payload_digest without re-signing
    def _check_forged_block_body_without_resigning() -> None:
        tampered = copy.deepcopy(blocks)
        orig = tampered[2]
        forged_body = copy.deepcopy(orig.body)
        forged_body["issued_at"] = str(int(forged_body["issued_at"]) + 5)
        forged_digest = checkpoint_body_digest(forged_body)
        forged_sigs = copy.deepcopy(list(orig.signatures))
        for vote in forged_sigs:
            vote["body_digest"] = forged_digest
            vote["signature"]["ctx"]["payload_digest"] = forged_digest
        tampered[2] = FinalizedCheckpoint(
            body=forged_body,
            body_digest=forged_digest,
            tx_root=orig.tx_root,
            compartment_manifest=orig.compartment_manifest,
            signing_profile=orig.signing_profile,
            signatures=tuple(forged_sigs),
            status=orig.status,
        )
        res = verify_chain(
            tampered,
            validator_set=pool.validator_set,
            key_records=pool.key_records,
            expected_profile=pool.profile,
            expected_execution_domain_digest=EXECUTION_DOMAIN_DIGEST,
            verify_fn=verify_fn,
        )
        assert not res.valid and res.first_bad_index == 2, (
            "unexpectedly accepted forged block body with rewritten payload_digest"
        )

    checks.append(("forged_block_body_without_resigning", _check_forged_block_body_without_resigning))

    # 3. Mutate signed.context nonce inside a vote without re-signing
    def _check_tampered_signed_context_nonce() -> None:
        tampered = copy.deepcopy(blocks)
        sigs = copy.deepcopy(list(tampered[0].signatures))
        sigs[0]["signature"]["ctx"]["nonce"] = _flip_hex_byte(sigs[0]["signature"]["ctx"]["nonce"], pos=0, mask=0xFF)
        tampered[0] = FinalizedCheckpoint(
            body=tampered[0].body,
            body_digest=tampered[0].body_digest,
            tx_root=tampered[0].tx_root,
            compartment_manifest=tampered[0].compartment_manifest,
            signing_profile=tampered[0].signing_profile,
            signatures=tuple(sigs),
            status=tampered[0].status,
        )
        res = verify_chain(
            tampered,
            validator_set=pool.validator_set,
            key_records=pool.key_records,
            expected_profile=pool.profile,
            expected_execution_domain_digest=EXECUTION_DOMAIN_DIGEST,
            verify_fn=verify_fn,
        )
        assert not res.valid and res.first_bad_index == 0, (
            "unexpectedly accepted tampered signed.context nonce"
        )

    checks.append(("tampered_signed_context_nonce", _check_tampered_signed_context_nonce))

    # 4. Substitute a signature produced by validator-2's secret key under validator-1's key_id
    def _check_wrong_secret_key_for_claimed_key_id() -> None:
        tampered = copy.deepcopy(blocks)
        sigs = copy.deepcopy(list(tampered[0].signatures))
        sigs[0]["signature"]["sig"] = artifacts["wrong_key_sig"]
        tampered[0] = FinalizedCheckpoint(
            body=tampered[0].body,
            body_digest=tampered[0].body_digest,
            tx_root=tampered[0].tx_root,
            compartment_manifest=tampered[0].compartment_manifest,
            signing_profile=tampered[0].signing_profile,
            signatures=tuple(sigs),
            status=tampered[0].status,
        )
        res = verify_chain(
            tampered,
            validator_set=pool.validator_set,
            key_records=pool.key_records,
            expected_profile=pool.profile,
            expected_execution_domain_digest=EXECUTION_DOMAIN_DIGEST,
            verify_fn=verify_fn,
        )
        assert not res.valid and res.first_bad_index == 0, (
            "unexpectedly accepted signature from wrong validator secret key"
        )

    checks.append(("wrong_secret_key_for_claimed_key_id", _check_wrong_secret_key_for_claimed_key_id))

    # 5 & 6. Equivocation tamper checks (forged payload_digest and flipped signature byte)
    v0 = pool.validators[0]
    vote_real = artifacts["vote_real"]

    def _check_forged_equivocation_payload_digest() -> None:
        forged_vote = copy.deepcopy(vote_real)
        fake_digest = digest_text(digest("wwaa-poc/v1/test.forged", b"forged-body"))
        forged_vote["body_digest"] = fake_digest
        forged_vote["signature"]["ctx"]["payload_digest"] = fake_digest
        assert not is_equivocation(vote_real, forged_vote, v0.key_record, verify_fn=verify_fn), (
            "unexpectedly accepted forged equivocation evidence without valid signature"
        )

    checks.append(("forged_equivocation_payload_digest", _check_forged_equivocation_payload_digest))

    def _check_flipped_sig_in_equivocation() -> None:
        vote_b = copy.deepcopy(artifacts["vote_b"])
        vote_b["signature"]["sig"] = _flip_hex_byte(vote_b["signature"]["sig"], pos=5, mask=0x08)
        assert not is_equivocation(vote_real, vote_b, v0.key_record, verify_fn=verify_fn), (
            "unexpectedly accepted equivocation with corrupted signature"
        )

    checks.append(("flipped_sig_in_equivocation", _check_flipped_sig_in_equivocation))

    return checks


@pytest.mark.crypto
@pytest.mark.ledger
def test_cryptographic_tamper_checks_pass_with_real_verifier(
    pool_128f: ValidatorPool,
    chain_128f: tuple[list[FinalizedCheckpoint], list[list[dict[str, Any]]], list[dict[str, str]]],
    _meta_tamper_artifacts: dict[str, Any],
) -> None:
    blocks, _batches, _substates = chain_128f
    checks = _cryptographic_tamper_checks(pool_128f, blocks, _meta_tamper_artifacts, real_verify)
    assert len(checks) >= 8
    for _name, check in checks:
        check()


@pytest.mark.crypto
@pytest.mark.ledger
def test_meta_tamper_checks_fail_against_planted_always_true_verifier(
    pool_128f: ValidatorPool,
    chain_128f: tuple[list[FinalizedCheckpoint], list[list[dict[str, Any]]], list[dict[str, str]]],
    _meta_tamper_artifacts: dict[str, Any],
) -> None:
    """Every cryptographic tamper test MUST fail when signature verification is replaced by True."""
    blocks, _batches, _substates = chain_128f

    def always_true_verify(
        _suite: str,
        _public_key: bytes,
        _message: bytes,
        _signature: bytes,
    ) -> bool:
        return True

    checks = _cryptographic_tamper_checks(pool_128f, blocks, _meta_tamper_artifacts, always_true_verify)
    assert len(checks) >= 8
    for name, check in checks:
        with pytest.raises(AssertionError, match="unexpectedly accepted"):
            check()
        assert name

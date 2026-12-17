"""Checkpoint block construction, field-flip tampering, and chain verification tests."""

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
from wwaa_core.dst import digest, digest_text, tag_for
from wwaa_core.types import example_for, validate
from wwaa_ledger.checkpoint import (
    COMPARTMENT_MANIFEST_TAG,
    FinalizedCheckpoint,
    build_checkpoint,
    compute_tx_root,
    deserialize_chain,
    serialize_chain,
    verify_chain,
    verify_checkpoint,
)
from wwaa_ledger.quorum import SigningProfile


def _flip_digest(d: str) -> str:
    last = "0" if d[-1] != "0" else "1"
    return d[:-1] + last


def _mutate_body_field(body: dict[str, Any], field: str) -> dict[str, Any]:
    mutated = copy.deepcopy(body)
    val = mutated[field]
    if field == "schema":
        mutated[field] = "wwaa-poc/ledger.checkpoint/2"
    elif field == "hash_suite":
        mutated[field] = "sha256"
    elif field == "status":
        mutated[field] = "ISSUED_FINAL"
    elif field == "previous_checkpoint_digest":
        mutated[field] = digest_text(digest("wwaa-poc/v1/test.flip", b"fake-prev")) if val is None else _flip_digest(val)
    elif field == "threshold":
        mutated[field] = 3 if val != 3 else 1
    elif isinstance(val, str) and val.startswith("s512:"):
        mutated[field] = _flip_digest(val)
    elif isinstance(val, str) and val.isdigit():
        mutated[field] = str(int(val) + 1)
    elif isinstance(val, str):
        mutated[field] = val + "-x"
    else:
        raise AssertionError(f"unhandled field {field!r}: {val!r}")
    return mutated


@pytest.mark.crypto
@pytest.mark.ledger
def test_chain_verifies_from_genesis_and_rechecks_roots(
    pool_128f: ValidatorPool,
    chain_128f: tuple[list[FinalizedCheckpoint], list[list[dict[str, Any]]], list[dict[str, str]]],
) -> None:
    """Valid 3-block test-128f chain passes full verification, including tx/history/substate roots."""
    blocks, tx_batches, substate_list = chain_128f
    assert COMPARTMENT_MANIFEST_TAG == tag_for("compartment.manifest")
    for block in blocks:
        validate("finalized.checkpoint", block.to_dict())
        validate("compartment.manifest", block.compartment_manifest)
    chain_res = verify_chain(
        blocks,
        validator_set=pool_128f.validator_set,
        key_records=pool_128f.key_records,
        expected_profile=SigningProfile.TEST_128F,
        expected_execution_domain_digest=EXECUTION_DOMAIN_DIGEST,
    )
    assert chain_res.valid is True
    assert chain_res.verified_blocks == 3
    assert chain_res.first_bad_index is None

    cumulative: list[dict[str, Any]] = []
    for block, batch, substates in zip(blocks, tx_batches, substate_list, strict=True):
        cumulative.extend(batch)
        res = verify_checkpoint(
            block,
            validator_set=pool_128f.validator_set,
            key_records=pool_128f.key_records,
            expected_profile=SigningProfile.TEST_128F,
            expected_execution_domain_digest=EXECUTION_DOMAIN_DIGEST,
            block_transactions=batch,
            cumulative_events=cumulative,
            substate_roots=substates,
        )
        assert res.valid is True
        assert res.signing_profile == SigningProfile.TEST_128F.value

        # Mutating a single transaction in the batch breaks tx_root verification
        bad_batch = copy.deepcopy(batch)
        bad_batch[0]["tx_id"] = "tx-tampered"
        res_bad_tx = verify_checkpoint(
            block,
            validator_set=pool_128f.validator_set,
            key_records=pool_128f.key_records,
            expected_profile=SigningProfile.TEST_128F,
            block_transactions=bad_batch,
        )
        assert res_bad_tx.valid is False
        assert res_bad_tx.reason is not None and "tx_root" in res_bad_tx.reason

        # Mutating a single sub-state root breaks omniroot verification
        bad_substates = dict(substates)
        bad_substates["postings"] = _flip_digest(bad_substates["postings"])
        res_bad_omni = verify_checkpoint(
            block,
            validator_set=pool_128f.validator_set,
            key_records=pool_128f.key_records,
            expected_profile=SigningProfile.TEST_128F,
            substate_roots=bad_substates,
        )
        assert res_bad_omni.valid is False
        assert res_bad_omni.reason is not None and "omniroot" in res_bad_omni.reason


@pytest.mark.crypto
@pytest.mark.ledger
def test_flipping_every_field_of_every_block_breaks_at_that_block(
    pool_128f: ValidatorPool,
    chain_128f: tuple[list[FinalizedCheckpoint], list[list[dict[str, Any]]], list[dict[str, str]]],
) -> None:
    """Flipping ANY field of ANY block in the chain breaks verification at THAT exact block."""
    blocks, _tx_batches, _substates = chain_128f
    all_body_fields = tuple(blocks[0].body.keys())
    assert len(all_body_fields) == 17

    for target_idx in range(len(blocks)):
        for field in all_body_fields:
            tampered_chain = copy.deepcopy(blocks)
            orig = tampered_chain[target_idx]
            mutated_body = _mutate_body_field(orig.body, field)
            tampered_chain[target_idx] = FinalizedCheckpoint(
                body=mutated_body,
                body_digest=orig.body_digest,
                tx_root=orig.tx_root,
                compartment_manifest=orig.compartment_manifest,
                signing_profile=orig.signing_profile,
                signatures=orig.signatures,
                status=orig.status,
            )
            res = verify_chain(
                tampered_chain,
                validator_set=pool_128f.validator_set,
                key_records=pool_128f.key_records,
                expected_profile=SigningProfile.TEST_128F,
                expected_execution_domain_digest=EXECUTION_DOMAIN_DIGEST,
            )
            assert res.valid is False, f"flipping body.{field} on block {target_idx} was accepted"
            assert res.first_bad_index == target_idx, (
                f"flipping body.{field} on block {target_idx} reported first_bad_index={res.first_bad_index}"
            )
            assert res.reason

        # Also flip each wrapper field on FinalizedCheckpoint
        for wrapper_case in ("body_digest", "tx_root", "status", "signing_profile", "compartment_manifest"):
            tampered_chain = copy.deepcopy(blocks)
            orig = tampered_chain[target_idx]
            kwargs: dict[str, Any] = {
                "body": copy.deepcopy(orig.body),
                "body_digest": orig.body_digest,
                "tx_root": orig.tx_root,
                "compartment_manifest": copy.deepcopy(orig.compartment_manifest),
                "signing_profile": orig.signing_profile,
                "signatures": orig.signatures,
                "status": orig.status,
            }
            if wrapper_case == "body_digest":
                kwargs["body_digest"] = _flip_digest(orig.body_digest)
            elif wrapper_case == "tx_root":
                kwargs["tx_root"] = _flip_digest(orig.tx_root)
            elif wrapper_case == "status":
                kwargs["status"] = "PROPOSED"
            elif wrapper_case == "signing_profile":
                kwargs["signing_profile"] = SigningProfile.PRODUCTION_128S
            elif wrapper_case == "compartment_manifest":
                kwargs["compartment_manifest"]["tx_count"] = "999"

            tampered_chain[target_idx] = FinalizedCheckpoint(**kwargs)
            res = verify_chain(
                tampered_chain,
                validator_set=pool_128f.validator_set,
                key_records=pool_128f.key_records,
                expected_profile=SigningProfile.TEST_128F,
                expected_execution_domain_digest=EXECUTION_DOMAIN_DIGEST,
            )
            assert res.valid is False, f"flipping wrapper.{wrapper_case} on block {target_idx} was accepted"
            assert res.first_bad_index == target_idx
            assert res.reason


@pytest.mark.crypto
@pytest.mark.ledger
def test_merkle_leaves_and_block_ids_exclude_randomised_signatures(
    pool_128f: ValidatorPool,
    delegate_128f: ValidatorIdentity,
) -> None:
    """Two envelopes with different randomised signatures over one payload yield the same Merkle root."""
    payload = example_for("route.interest")
    payload_digest = digest_text(digest("wwaa-poc/v1/route.interest", dumps(payload)))

    def _signed_env() -> dict[str, Any]:
        ctx = validate(
            "signed.context",
            {
                "schema": "wwaa-poc/signed.context/1",
                "protocol_id": "wwaa-poc",
                "profile_version": "1",
                "suite_id": delegate_128f.suite_id,
                "execution_domain_digest": EXECUTION_DOMAIN_DIGEST,
                "account_id": "acct-a",
                "policy_epoch": "1",
                "authority_id": "authority-a",
                "purpose": "WWAP_ENVELOPE",
                "audience": "acct-b",
                "operation_id": "op-1",
                "nonce": format_hex(secrets.token_bytes(16)),
                "validity_and_fence": {"not_before": "10", "expires_at": "20", "writer_fence": None},
                "keyset_commitment": digest_text(digest("wwaa-poc/v1/test.ks", b"ks")),
                "payload_digest": payload_digest,
            },
        )
        sig = delegate_128f.sign_fn(delegate_128f.suite_id, dumps(ctx))
        return validate(
            "wwap.envelope",
            {
                "schema": "wwaa-poc/wwap.envelope/1",
                "v": 1,
                "type": "route.interest",
                "payload": payload,
                "att": [
                    {
                        "schema": "wwaa-poc/signature.block/1",
                        "alg": delegate_128f.suite_id,
                        "key_id": delegate_128f.key_id,
                        "sig": format_hex(sig),
                        "ctx": ctx,
                    }
                ],
            },
        )

    env1 = _signed_env()
    env2 = _signed_env()
    assert env1["att"][0]["sig"] != env2["att"][0]["sig"]
    assert compute_tx_root([env1]) == compute_tx_root([env2])

    p1 = build_checkpoint(
        height=0,
        previous_checkpoint_digest=None,
        block_transactions=[env1],
        substate_roots=make_substate_roots(0),
        validator_set=pool_128f.validator_set,
        epoch=1,
        issued_at=100,
    )
    p2 = build_checkpoint(
        height=0,
        previous_checkpoint_digest=None,
        block_transactions=[env2],
        substate_roots=make_substate_roots(0),
        validator_set=pool_128f.validator_set,
        epoch=1,
        issued_at=100,
    )
    assert p1.tx_root == p2.tx_root
    assert p1.body_digest == p2.body_digest


@pytest.mark.crypto
@pytest.mark.ledger
def test_chain_linkage_and_serialization_edge_cases(
    pool_128f: ValidatorPool,
    chain_128f: tuple[list[FinalizedCheckpoint], list[list[dict[str, Any]]], list[dict[str, str]]],
) -> None:
    blocks, _batches, _substates = chain_128f

    # Empty chain rejected
    empty_res = verify_chain(
        [],
        validator_set=pool_128f.validator_set,
        key_records=pool_128f.key_records,
        expected_profile=SigningProfile.TEST_128F,
    )
    assert empty_res.valid is False
    assert empty_res.first_bad_index == 0

    # Suffix starting at height 1 (missing genesis) rejected at index 0
    suffix_res = verify_chain(
        blocks[1:],
        validator_set=pool_128f.validator_set,
        key_records=pool_128f.key_records,
        expected_profile=SigningProfile.TEST_128F,
    )
    assert suffix_res.valid is False
    assert suffix_res.first_bad_index == 0

    # Omitting middle block (height 0 -> height 2) rejected at index 1
    gap_res = verify_chain(
        [blocks[0], blocks[2]],
        validator_set=pool_128f.validator_set,
        key_records=pool_128f.key_records,
        expected_profile=SigningProfile.TEST_128F,
    )
    assert gap_res.valid is False
    assert gap_res.first_bad_index == 1
    assert gap_res.reason is not None and "sequence gap" in gap_res.reason

    # Default expected_profile is PRODUCTION_128S, so test-128f chain fails closed by default
    prod_default_res = verify_chain(
        blocks,
        validator_set=pool_128f.validator_set,
        key_records=pool_128f.key_records,
    )
    assert prod_default_res.valid is False
    assert prod_default_res.first_bad_index == 0

    # Canonical serialization round-trip verifies cleanly
    raw = serialize_chain(
        blocks,
        validator_set=pool_128f.validator_set,
        key_records=pool_128f.key_records,
        execution_domain_digest=EXECUTION_DOMAIN_DIGEST,
    )
    restored_blocks, restored_vset, restored_keys, restored_domain = deserialize_chain(raw)
    assert restored_domain == EXECUTION_DOMAIN_DIGEST
    rt_res = verify_chain(
        restored_blocks,
        validator_set=restored_vset,
        key_records=restored_keys,
        expected_profile=SigningProfile.TEST_128F,
        expected_execution_domain_digest=restored_domain,
    )
    assert rt_res.valid is True
    assert rt_res.verified_blocks == 3
    # Individual block to_bytes / from_bytes round-trip
    assert FinalizedCheckpoint.from_bytes(blocks[0].to_bytes()) == blocks[0]
    # Make sure a sample tx works in standalone build
    assert build_checkpoint(
        height=0,
        previous_checkpoint_digest=None,
        block_transactions=[make_sample_tx(99)],
        substate_roots=make_substate_roots(99),
        validator_set=pool_128f.validator_set,
        epoch=1,
        issued_at=200,
    ).body["status"] == "PROPOSED"

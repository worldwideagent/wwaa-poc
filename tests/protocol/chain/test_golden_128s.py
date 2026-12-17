"""Fixed golden 3-block chain signed with production SLH-DSA-SHAKE-128s.

Per plan ruling 9, production checkpoints and the fixed golden chain use real
SLH-DSA-SHAKE-128s signatures. Tests that sign with 128s carry ``@pytest.mark.slow``.
Stored-bytes verification also runs against the committed public-only golden
chain fixture (``fixtures/golden_chain_128s.json``) with zero secret keys.
"""

from __future__ import annotations

import copy
import pathlib
from typing import Any

import pytest
from conftest import EXECUTION_DOMAIN_DIGEST, ValidatorPool
from wwaa_core.crypto_pq import SIG_SUITES, SUITE_SLH_DSA_128S
from wwaa_core.types import validate
from wwaa_ledger.checkpoint import (
    FinalizedCheckpoint,
    compartment_manifest_digest,
    deserialize_chain,
    serialize_chain,
    verify_chain,
    verify_checkpoint,
)
from wwaa_ledger.quorum import SigningProfile

GOLDEN_FIXTURE_PATH = pathlib.Path(__file__).resolve().parent / "fixtures" / "golden_chain_128s.json"


@pytest.mark.crypto
@pytest.mark.ledger
@pytest.mark.slow
def test_fresh_golden_three_block_chain_128s_and_roundtrip_bytes(
    pool_128s: ValidatorPool,
    golden_chain_128s: tuple[list[FinalizedCheckpoint], list[list[dict[str, Any]]], list[dict[str, str]]],
) -> None:
    """Build, verify, serialize to canonical bytes, and re-verify a 3-block 128s chain."""
    blocks, tx_batches, substate_list = golden_chain_128s
    assert len(blocks) == 3

    expected_sig_hex_len = SIG_SUITES[SUITE_SLH_DSA_128S].signature_len * 2
    for idx, block in enumerate(blocks):
        assert block.signing_profile is SigningProfile.PRODUCTION_128S
        assert block.body["sequence"] == str(idx)
        assert len(block.signatures) == 2
        for vote in block.signatures:
            # Every production vote must pass the frozen validator.signature contract directly
            validate("validator.signature", vote)
            assert vote["signature"]["alg"] == SUITE_SLH_DSA_128S
            assert len(vote["signature"]["sig"]) == expected_sig_hex_len

    # Verify in-memory under default (production-128s) profile
    res = verify_chain(
        blocks,
        validator_set=pool_128s.validator_set,
        key_records=pool_128s.key_records,
        expected_execution_domain_digest=EXECUTION_DOMAIN_DIGEST,
    )
    assert res.valid is True
    assert res.verified_blocks == 3

    # Verify each block's tx_root, cumulative history_root, and omniroot
    cumulative: list[dict[str, Any]] = []
    for block, batch, substates in zip(blocks, tx_batches, substate_list, strict=True):
        cumulative.extend(batch)
        block_res = verify_checkpoint(
            block,
            validator_set=pool_128s.validator_set,
            key_records=pool_128s.key_records,
            expected_execution_domain_digest=EXECUTION_DOMAIN_DIGEST,
            block_transactions=batch,
            cumulative_events=cumulative,
            substate_roots=substates,
        )
        assert block_res.valid is True
        assert block_res.signing_profile == SigningProfile.PRODUCTION_128S.value

    # Serialize to canonical bytes and verify from stored bytes
    stored_bytes = serialize_chain(
        blocks,
        validator_set=pool_128s.validator_set,
        key_records=pool_128s.key_records,
        execution_domain_digest=EXECUTION_DOMAIN_DIGEST,
    )
    loaded_blocks, loaded_vset, loaded_keys, loaded_domain = deserialize_chain(stored_bytes)
    stored_res = verify_chain(
        loaded_blocks,
        validator_set=loaded_vset,
        key_records=loaded_keys,
        expected_execution_domain_digest=loaded_domain,
    )
    assert stored_res.valid is True
    assert stored_res.verified_blocks == 3


@pytest.mark.crypto
@pytest.mark.ledger
def test_committed_golden_three_block_chain_128s_verifies_from_stored_bytes() -> None:
    """Verify the committed public-only 3-block 128s golden chain directly from stored bytes."""
    raw = GOLDEN_FIXTURE_PATH.read_bytes()
    assert b"secret_key" not in raw

    blocks, vset, key_records, domain_digest = deserialize_chain(raw)
    assert len(blocks) == 3
    for block in blocks:
        assert block.signing_profile is SigningProfile.PRODUCTION_128S
        validate("finalized.checkpoint", block.to_dict())
        validate("compartment.manifest", block.compartment_manifest)
        assert compartment_manifest_digest(block.compartment_manifest) == block.body["compartment_manifest_digest"]
        for vote in block.signatures:
            validate("validator.signature", vote)

    res = verify_chain(
        blocks,
        validator_set=vset,
        key_records=key_records,
        expected_execution_domain_digest=domain_digest,
    )
    assert res.valid is True
    assert res.verified_blocks == 3

    # Flipping a signature bit in block 1 of the stored golden chain breaks verification at block 1
    tampered = copy.deepcopy(blocks)
    bad_sigs = list(tampered[1].signatures)
    sig_hex = bad_sigs[0]["signature"]["sig"]
    flipped = bytearray.fromhex(sig_hex)
    flipped[-1] ^= 0x80
    bad_sigs[0]["signature"]["sig"] = flipped.hex()
    tampered[1] = FinalizedCheckpoint(
        body=tampered[1].body,
        body_digest=tampered[1].body_digest,
        tx_root=tampered[1].tx_root,
        compartment_manifest=tampered[1].compartment_manifest,
        signing_profile=tampered[1].signing_profile,
        signatures=tuple(bad_sigs),
        status=tampered[1].status,
    )
    bad_res = verify_chain(
        tampered,
        validator_set=vset,
        key_records=key_records,
        expected_execution_domain_digest=domain_digest,
    )
    assert bad_res.valid is False
    assert bad_res.first_bad_index == 1

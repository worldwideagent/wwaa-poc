"""Tests for wwaa_verify2.merkle (domain-separated count-bound Merkle trees)."""

from __future__ import annotations

from typing import Any

import pytest
from wwaa_verify2 import digest, merkle


@pytest.mark.kat
def test_merkle_vectors(merkle_vectors: dict[str, Any]) -> None:
    assert merkle_vectors["format"] == "wwaa-poc.merkle-vectors/1"
    by_id: dict[str, dict[str, Any]] = {}

    for case in merkle_vectors["cases"]:
        by_id[case["id"]] = case
        leaves = [bytes.fromhex(x) for x in case["leaves_hex"]]
        leaf_hashes = [merkle.leaf_hash(x) for x in leaves]
        assert [h.hex() for h in leaf_hashes] == case["leaf_hashes_hex"], case["id"]

        troot = merkle.tree_root_from_hashes(leaf_hashes)
        if len(leaves) == 0:
            assert troot is None
            assert case["tree_root_hex"] is None
        else:
            assert troot is not None
            assert troot.hex() == case["tree_root_hex"], case["id"]

        broot = merkle.merkle_root(leaves)
        assert digest.format_digest(broot) == case["bound_root_text"], case["id"]

        for p in case["proofs"]:
            path = [bytes.fromhex(step) for step in p["path_hex"]]
            idx = p["index"]
            size = p["size"]
            assert merkle.verify_inclusion(leaves[idx], idx, size, path, broot), (
                f"inclusion failed for {case['id']} index {idx}"
            )
            assert merkle.verify_inclusion(
                leaves[idx], idx, size, path, case["bound_root_text"]
            )

    # 3 leaves vs 4 leaves with duplicated last leaf MUST differ (odd node promoted, never duplicated).
    assert by_id["merkle-n3"]["tree_root_hex"] != by_id["merkle-n4-dup-last"]["tree_root_hex"]
    assert by_id["merkle-n3"]["bound_root_text"] != by_id["merkle-n4-dup-last"]["bound_root_text"]


@pytest.mark.unit
def test_merkle_rfc6962_split_equivalence_and_all_proofs() -> None:
    """Verify bottom-up odd-node promotion equals RFC 6962 largest-power-of-2 split."""

    def rfc6962_tree_root(hashes: list[bytes]) -> bytes:
        n = len(hashes)
        if n == 1:
            return hashes[0]
        k = 1 << ((n - 1).bit_length() - 1)
        return merkle.node_hash(rfc6962_tree_root(hashes[:k]), rfc6962_tree_root(hashes[k:]))

    for size in range(1, 18):
        leaves = [f"item-{i}".encode("ascii") for i in range(size)]
        hashes = [merkle.leaf_hash(x) for x in leaves]
        assert merkle.tree_root_from_hashes(hashes) == rfc6962_tree_root(hashes)
        root = merkle.merkle_root(leaves)
        for idx in range(size):
            proof = merkle.inclusion_proof(leaves, idx)
            assert len(proof.path) == merkle.expected_proof_length(idx, size)
            assert merkle.verify_inclusion(leaves[idx], proof.index, proof.size, proof.path, root)


@pytest.mark.unit
def test_merkle_rejects_tampering_wrong_path_length_and_domain_confusion() -> None:
    leaves = [f"rec-{i}".encode("ascii") for i in range(7)]
    root = merkle.merkle_root(leaves)
    proof = merkle.inclusion_proof(leaves, 4)
    assert merkle.verify_inclusion(leaves[4], proof.index, proof.size, proof.path, root)

    # Tampered leaf.
    assert not merkle.verify_inclusion(b"rec-4!", proof.index, proof.size, proof.path, root)

    # Tampered sibling byte.
    bad_step = bytearray(proof.path[0])
    bad_step[0] ^= 0x01
    bad_path = (bytes(bad_step),) + proof.path[1:]
    assert not merkle.verify_inclusion(leaves[4], proof.index, proof.size, bad_path, root)

    # Wrong index / wrong size.
    assert not merkle.verify_inclusion(leaves[4], 3, proof.size, proof.path, root)
    assert not merkle.verify_inclusion(leaves[4], proof.index, proof.size + 1, proof.path, root)
    assert not merkle.verify_inclusion(leaves[4], -1, proof.size, proof.path, root)
    assert not merkle.verify_inclusion(leaves[4], proof.size, proof.size, proof.path, root)
    assert not merkle.verify_inclusion(leaves[4], 0, 0, (), root)

    # Truncated path or extra trailing sibling rejected.
    assert not merkle.verify_inclusion(leaves[4], proof.index, proof.size, proof.path[:-1], root)
    assert not merkle.verify_inclusion(
        leaves[4], proof.index, proof.size, proof.path + (b"\x00" * 64,), root
    )

    # Wrong sibling digest length or malformed expected_root string rejected.
    assert not merkle.verify_inclusion(leaves[4], proof.index, proof.size, (b"\x00" * 32,), root)
    assert not merkle.verify_inclusion(leaves[4], proof.index, proof.size, proof.path, "bad-root")

    # Second-preimage domain separation between leaf (0x00) and node (0x01).
    h0 = merkle.leaf_hash(b"A")
    h1 = merkle.leaf_hash(b"B")
    assert merkle.leaf_hash(h0 + h1) != merkle.node_hash(h0, h1)
    assert merkle.merkle_root([h0 + h1]) != merkle.merkle_root([b"A", b"B"])

    # Empty tree cannot produce an inclusion proof.
    with pytest.raises(merkle.MerkleError):
        merkle.inclusion_proof([], 0)

"""Tests for count-bound SHAKE256-512 Merkle trees and independent KAT vectors."""

from __future__ import annotations

import json
import pathlib

import pytest
from wwaa_core.dst import DIGEST_BYTES, digest_text
from wwaa_core.merkle import (
    MerkleError,
    MerkleProof,
    bind_root,
    expected_proof_length,
    hash_leaf,
    hash_node,
    inclusion_proof,
    inclusion_proof_canonical,
    merkle_root,
    merkle_root_canonical_text,
    merkle_root_text,
    merkle_tree_root,
    verify_inclusion,
    verify_inclusion_canonical,
)

VECTORS_PATH = pathlib.Path(__file__).resolve().parents[3] / "protocol" / "schemas" / "vectors" / "merkle.v1.json"
MERKLE_VECTORS = json.loads(VECTORS_PATH.read_text(encoding="utf-8"))


@pytest.mark.kat
@pytest.mark.parametrize("case", MERKLE_VECTORS["cases"], ids=lambda c: c["id"])
def test_independent_merkle_vectors_reproduced_exactly(case: dict) -> None:
    """Every case in protocol/schemas/vectors/merkle.v1.json must match byte for byte."""
    leaves = [bytes.fromhex(h) for h in case["leaves_hex"]]

    # Leaf hashes
    computed_leaf_hashes = [hash_leaf(leaf).hex() for leaf in leaves]
    assert computed_leaf_hashes == case["leaf_hashes_hex"]

    # Unbound tree root
    tree_root = merkle_tree_root(leaves)
    if case["tree_root_hex"] is None:
        assert tree_root is None
    else:
        assert tree_root is not None
        assert tree_root.hex() == case["tree_root_hex"]

    # Count-bound root
    bound_root_bytes = merkle_root(leaves)
    bound_root_txt = merkle_root_text(leaves)
    assert bound_root_txt == case["bound_root_text"]
    assert digest_text(bound_root_bytes) == case["bound_root_text"]

    # Inclusion proofs match vector paths exactly and verify cleanly
    for vec_proof in case["proofs"]:
        idx = vec_proof["index"]
        expected = MerkleProof.from_dict(vec_proof)
        generated = inclusion_proof(leaves, idx)
        assert generated == expected
        assert generated.to_dict() == vec_proof
        assert verify_inclusion(leaves[idx], generated, bound_root_txt) is True
        assert verify_inclusion(leaves[idx], generated, bound_root_bytes) is True


@pytest.mark.kat
def test_odd_node_promotion_never_duplicates_last_leaf() -> None:
    """3-leaf tree root MUST differ from 4-leaf tree with duplicated last leaf."""
    by_id = {c["id"]: c for c in MERKLE_VECTORS["cases"]}
    n3_leaves = [bytes.fromhex(h) for h in by_id["merkle-n3"]["leaves_hex"]]
    n4_dup_leaves = [bytes.fromhex(h) for h in by_id["merkle-n4-dup-last"]["leaves_hex"]]

    assert merkle_tree_root(n3_leaves) != merkle_tree_root(n4_dup_leaves)
    assert merkle_root_text(n3_leaves) != merkle_root_text(n4_dup_leaves)


@pytest.mark.unit
@pytest.mark.parametrize("size", list(range(1, 18)))
def test_all_indices_roundtrip_and_tamper_rejected(size: int) -> None:
    leaves = [f"item-{i}".encode() for i in range(size)]
    root = merkle_root_text(leaves)

    for idx in range(size):
        proof = inclusion_proof(leaves, idx)
        assert len(proof.path) == expected_proof_length(idx, size)
        assert verify_inclusion(leaves[idx], proof, root) is True

        # Mutated leaf must fail
        mutated_leaf = leaves[idx] + b"\x00"
        assert verify_inclusion(mutated_leaf, proof, root) is False

        # Wrong index must fail when tree has > 1 leaf
        if size > 1:
            other_idx = (idx + 1) % size
            assert verify_inclusion(leaves[other_idx], proof, root) is False
            wrong_idx_proof = MerkleProof(index=other_idx, size=size, path=proof.path)
            assert verify_inclusion(leaves[idx], wrong_idx_proof, root) is False

        # Mutated sibling must fail
        for step_i in range(len(proof.path)):
            bad_step = bytearray(proof.path[step_i])
            bad_step[0] ^= 0x01
            bad_path = list(proof.path)
            bad_path[step_i] = bytes(bad_step)
            assert verify_inclusion(leaves[idx], MerkleProof(idx, size, tuple(bad_path)), root) is False


@pytest.mark.unit
def test_leaf_node_domain_separation_prevents_second_preimage() -> None:
    """Treating an internal node preimage as a leaf cannot forge a root."""
    a, b = b"left", b"right"
    la, lb = hash_leaf(a), hash_leaf(b)
    # Trying to pass (la || lb) as a single leaf differs both in prefix (0x00 vs 0x01) and count (1 vs 2)
    assert hash_leaf(la + lb) != hash_node(la, lb)
    assert merkle_root([la + lb]) != merkle_root([a, b])


@pytest.mark.unit
def test_malformed_proofs_and_inputs_fail_closed() -> None:
    leaves = [b"a", b"b", b"c"]
    root = merkle_root_text(leaves)
    proof = inclusion_proof(leaves, 0)

    # Truncated and extended paths rejected
    assert verify_inclusion(b"a", MerkleProof(0, 3, proof.path[:-1]), root) is False
    assert verify_inclusion(b"a", MerkleProof(0, 3, proof.path + (b"\x00" * DIGEST_BYTES,)), root) is False
    # Wrong sibling length rejected
    assert verify_inclusion(b"a", MerkleProof(0, 3, (b"\x00" * 32, proof.path[1])), root) is False
    # Wrong size (count binding) rejected
    assert verify_inclusion(b"a", MerkleProof(0, 4, proof.path), root) is False
    assert verify_inclusion(b"a", MerkleProof(0, 0, ()), merkle_root_text([])) is False
    # Negative / out-of-range index rejected
    assert verify_inclusion(b"a", MerkleProof(-1, 3, proof.path), root) is False
    assert verify_inclusion(b"a", MerkleProof(3, 3, proof.path), root) is False
    # Bad root string / length rejected
    assert verify_inclusion(b"a", proof, "not-a-digest") is False
    assert verify_inclusion(b"a", proof, b"\x00" * 32) is False
    # Bad leaf type rejected
    assert verify_inclusion("not-bytes", proof, root) is False  # type: ignore[arg-type]

    with pytest.raises(MerkleError):
        inclusion_proof([], 0)
    with pytest.raises(MerkleError):
        bind_root(0, b"\x00" * DIGEST_BYTES)
    with pytest.raises(MerkleError):
        bind_root(1, None)
    with pytest.raises(MerkleError):
        hash_node(b"\x00" * 31, b"\x00" * 64)


@pytest.mark.unit
def test_canonical_json_merkle_helpers() -> None:
    items = [{"b": 2, "a": 1}, {"x": "ok", "n": 0}, {"z": [1, 2, 3]}]
    # Key order in Python dicts must not affect canonical leaf hashing
    reordered = [{"a": 1, "b": 2}, {"n": 0, "x": "ok"}, {"z": [1, 2, 3]}]
    assert merkle_root_canonical_text(items) == merkle_root_canonical_text(reordered)

    root = merkle_root_canonical_text(items)
    proof = inclusion_proof_canonical(items, 1)
    assert verify_inclusion_canonical({"n": 0, "x": "ok"}, proof, root) is True
    assert verify_inclusion_canonical({"n": 1, "x": "ok"}, proof, root) is False
    # Non-canonical float rejected cleanly
    assert verify_inclusion_canonical({"n": 0.5}, proof, root) is False

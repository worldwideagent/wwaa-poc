"""Count-bound SHAKE256-512 Merkle trees and inclusion proofs.

Construction (WWAA v5.3 public draft pp. 94, 485; review U-11):
- Leaf hash: ``SHAKE256(0x00 || leaf_bytes, 64)``.
- Internal node hash: ``SHAKE256(0x01 || left || right, 64)``.
- Odd-node handling: an unpaired rightmost node is promoted unchanged to the
  next level and is never duplicated (prevents second-preimage / last-leaf
  duplication attacks).
- Count-bound root: ``H("wwaa-poc/v1/merkle.root", u64be(n) || tree_root)``
  for ``n >= 1``, and ``H("wwaa-poc/v1/merkle.root", u64be(0))`` for ``n == 0``.

Honesty note:
- Leaf/node domain separation, odd-node promotion, and leaf-count binding
  follow the public draft spec (pp. 94, 485).
- The empty-tree rule (``n == 0``) is a PoC completion (the draft sample on
  p. 485 omits ``n == 0``; see review U-11).
- Consistency proofs are not implemented in this PoC.
"""

from __future__ import annotations

import hashlib
import hmac
import struct
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from wwaa_core.canonical import CanonicalError, dumps, format_hex, parse_hex
from wwaa_core.dst import (
    DIGEST_BYTES,
    MERKLE_LEAF_PREFIX,
    MERKLE_NODE_PREFIX,
    DigestError,
    digest,
    digest_text,
    parse_digest_text,
    tag_for,
)

MERKLE_ROOT_TAG: str = tag_for("merkle.root")
_MAX_U64: int = (1 << 64) - 1


class MerkleError(ValueError):
    """Raised when a Merkle tree input or proof request is invalid."""


@dataclass(frozen=True, slots=True)
class MerkleProof:
    """Inclusion proof for a single leaf at ``index`` in a tree of ``size`` leaves.

    ``path`` holds the 64-byte sibling digests ordered bottom-up (from leaf
    level toward the root). Promoted odd nodes emit no sibling at that level.
    """

    index: int
    size: int
    path: tuple[bytes, ...]

    def to_dict(self) -> dict[str, Any]:
        """Serialise the proof to a JSON-compatible dictionary."""
        return {
            "index": self.index,
            "size": self.size,
            "path_hex": [format_hex(step) for step in self.path],
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> MerkleProof:
        """Parse a proof dictionary produced by ``to_dict`` or vector files."""
        if not isinstance(data, dict):
            raise MerkleError("proof must be a dict")
        index = data.get("index")
        size = data.get("size")
        path_hex = data.get("path_hex")
        if type(index) is not int or type(size) is not int:
            raise MerkleError("proof index and size must be integers")
        if not isinstance(path_hex, list):
            raise MerkleError("proof path_hex must be a list")
        steps: list[bytes] = []
        for entry in path_hex:
            if not isinstance(entry, str):
                raise MerkleError("proof path entries must be hex strings")
            try:
                raw = parse_hex(entry)
            except CanonicalError as exc:
                raise MerkleError(f"invalid hex in proof path: {exc}") from exc
            if len(raw) != DIGEST_BYTES:
                raise MerkleError(f"proof path entry must be {DIGEST_BYTES} bytes")
            steps.append(raw)
        return cls(index=index, size=size, path=tuple(steps))


def hash_leaf(data: bytes) -> bytes:
    """Return ``SHAKE256(0x00 || data, 64)``."""
    if not isinstance(data, bytes):
        raise MerkleError("leaf data must be bytes")
    shake = hashlib.shake_256()
    shake.update(MERKLE_LEAF_PREFIX)
    shake.update(data)
    return shake.digest(DIGEST_BYTES)


def hash_node(left: bytes, right: bytes) -> bytes:
    """Return ``SHAKE256(0x01 || left || right, 64)`` for two 64-byte child digests."""
    if not isinstance(left, bytes) or len(left) != DIGEST_BYTES:
        raise MerkleError(f"left child must be {DIGEST_BYTES} bytes")
    if not isinstance(right, bytes) or len(right) != DIGEST_BYTES:
        raise MerkleError(f"right child must be {DIGEST_BYTES} bytes")
    shake = hashlib.shake_256()
    shake.update(MERKLE_NODE_PREFIX)
    shake.update(left)
    shake.update(right)
    return shake.digest(DIGEST_BYTES)


def bind_root(leaf_count: int, tree_root: bytes | None) -> bytes:
    """Bind a tree root to its leaf count under ``wwaa-poc/v1/merkle.root``.

    For ``leaf_count == 0``, ``tree_root`` must be ``None`` and the preimage is
    ``u64be(0)``. For ``leaf_count >= 1``, ``tree_root`` must be 64 bytes and
    the preimage is ``u64be(leaf_count) || tree_root``.
    """
    if type(leaf_count) is not int or leaf_count < 0 or leaf_count > _MAX_U64:
        raise MerkleError("leaf_count must be an integer in 0..2**64-1")
    count_bytes = struct.pack(">Q", leaf_count)
    if leaf_count == 0:
        if tree_root is not None:
            raise MerkleError("empty tree must have tree_root=None")
        return digest(MERKLE_ROOT_TAG, count_bytes)
    if not isinstance(tree_root, bytes) or len(tree_root) != DIGEST_BYTES:
        raise MerkleError(f"non-empty tree_root must be {DIGEST_BYTES} bytes")
    return digest(MERKLE_ROOT_TAG, count_bytes + tree_root)


def tree_root_from_leaf_hashes(leaf_hashes: Sequence[bytes]) -> bytes | None:
    """Compute the unbound Merkle tree root from pre-hashed 64-byte leaf digests.

    Returns ``None`` when ``leaf_hashes`` is empty. An odd node at any level is
    promoted unchanged (never duplicated).
    """
    if not leaf_hashes:
        return None
    level: list[bytes] = []
    for item in leaf_hashes:
        if not isinstance(item, bytes) or len(item) != DIGEST_BYTES:
            raise MerkleError(f"each leaf hash must be {DIGEST_BYTES} bytes")
        level.append(item)
    while len(level) > 1:
        next_level: list[bytes] = []
        limit = len(level)
        i = 0
        while i < limit:
            if i + 1 < limit:
                next_level.append(hash_node(level[i], level[i + 1]))
            else:
                next_level.append(level[i])
            i += 2
        level = next_level
    return level[0]


def merkle_tree_root(leaves: Sequence[bytes]) -> bytes | None:
    """Compute the unbound Merkle tree root over raw leaf byte sequences."""
    leaf_hashes = [hash_leaf(leaf) for leaf in leaves]
    return tree_root_from_leaf_hashes(leaf_hashes)


def merkle_root(leaves: Sequence[bytes]) -> bytes:
    """Compute the count-bound 64-byte Merkle root over raw leaf byte sequences."""
    tree = merkle_tree_root(leaves)
    return bind_root(len(leaves), tree)


def merkle_root_text(leaves: Sequence[bytes]) -> str:
    """Compute the count-bound Merkle root formatted as ``s512:<128 hex>``."""
    return digest_text(merkle_root(leaves))


def expected_proof_length(index: int, size: int) -> int:
    """Return the exact number of sibling hashes required for ``(index, size)``."""
    if type(index) is not int or type(size) is not int or size <= 0 or not 0 <= index < size:
        raise MerkleError("index must satisfy 0 <= index < size with size > 0")
    steps = 0
    idx = index
    level_size = size
    while level_size > 1:
        if idx % 2 == 1:
            steps += 1
        elif idx + 1 < level_size:
            steps += 1
        idx //= 2
        level_size = (level_size + 1) // 2
    return steps


def inclusion_proof(leaves: Sequence[bytes], index: int) -> MerkleProof:
    """Build a bottom-up inclusion proof for ``leaves[index]``."""
    size = len(leaves)
    if type(index) is not int or size <= 0 or not 0 <= index < size:
        raise MerkleError(f"leaf index {index!r} out of range for size {size}")
    level = [hash_leaf(leaf) for leaf in leaves]
    path: list[bytes] = []
    idx = index
    while len(level) > 1:
        if idx % 2 == 1:
            path.append(level[idx - 1])
        elif idx + 1 < len(level):
            path.append(level[idx + 1])
        next_level: list[bytes] = []
        i = 0
        limit = len(level)
        while i < limit:
            if i + 1 < limit:
                next_level.append(hash_node(level[i], level[i + 1]))
            else:
                next_level.append(level[i])
            i += 2
        level = next_level
        idx //= 2
    return MerkleProof(index=index, size=size, path=tuple(path))


def verify_inclusion(
    leaf: bytes,
    proof: MerkleProof,
    expected_root: bytes | str,
) -> bool:
    """Verify that ``leaf`` is included at ``proof.index`` in a tree with ``expected_root``.

    Never raises on malformed proofs, wrong digest lengths, out-of-range
    indices, or mismatched roots; returns ``False`` fail-closed.
    """
    if not isinstance(leaf, bytes) or not isinstance(proof, MerkleProof):
        return False
    expected_bytes = _coerce_root_bytes(expected_root)
    if expected_bytes is None:
        return False
    if (
        type(proof.index) is not int
        or type(proof.size) is not int
        or proof.size <= 0
        or proof.size > _MAX_U64
        or not 0 <= proof.index < proof.size
    ):
        return False
    if not isinstance(proof.path, tuple):
        return False
    if len(proof.path) != expected_proof_length(proof.index, proof.size):
        return False
    for sibling in proof.path:
        if not isinstance(sibling, bytes) or len(sibling) != DIGEST_BYTES:
            return False

    node = hash_leaf(leaf)
    idx = proof.index
    level_size = proof.size
    step = 0
    while level_size > 1:
        if idx % 2 == 1:
            node = hash_node(proof.path[step], node)
            step += 1
        elif idx + 1 < level_size:
            node = hash_node(node, proof.path[step])
            step += 1
        idx //= 2
        level_size = (level_size + 1) // 2
    if step != len(proof.path):
        return False
    computed = bind_root(proof.size, node)
    return hmac.compare_digest(computed, expected_bytes)


def hash_canonical_leaf(item: Any) -> bytes:
    """Hash a canonical JSON value as a Merkle leaf: ``SHAKE256(0x00 || JCS(item), 64)``."""
    return hash_leaf(dumps(item))


def merkle_root_canonical(items: Sequence[Any]) -> bytes:
    """Compute the count-bound 64-byte Merkle root over canonical JSON objects."""
    return merkle_root([dumps(item) for item in items])


def merkle_root_canonical_text(items: Sequence[Any]) -> str:
    """Compute the count-bound ``s512:`` Merkle root over canonical JSON objects."""
    return digest_text(merkle_root_canonical(items))


def inclusion_proof_canonical(items: Sequence[Any], index: int) -> MerkleProof:
    """Build an inclusion proof for ``items[index]`` after JCS serialisation."""
    return inclusion_proof([dumps(item) for item in items], index)


def verify_inclusion_canonical(
    item: Any,
    proof: MerkleProof,
    expected_root: bytes | str,
) -> bool:
    """Verify inclusion of a canonical JSON object against ``expected_root``."""
    try:
        raw = dumps(item)
    except CanonicalError:
        return False
    return verify_inclusion(raw, proof, expected_root)


def _coerce_root_bytes(expected_root: bytes | str) -> bytes | None:
    if isinstance(expected_root, bytes):
        return expected_root if len(expected_root) == DIGEST_BYTES else None
    if isinstance(expected_root, str):
        try:
            return parse_digest_text(expected_root)
        except DigestError:
            return None
    return None


__all__ = [
    "MERKLE_ROOT_TAG",
    "MerkleError",
    "MerkleProof",
    "bind_root",
    "expected_proof_length",
    "hash_canonical_leaf",
    "hash_leaf",
    "hash_node",
    "inclusion_proof",
    "inclusion_proof_canonical",
    "merkle_root",
    "merkle_root_canonical",
    "merkle_root_canonical_text",
    "merkle_root_text",
    "merkle_tree_root",
    "tree_root_from_leaf_hashes",
    "verify_inclusion",
    "verify_inclusion_canonical",
]

"""Domain-separated SHAKE256-512 Merkle trees and inclusion-proof verification.

Frozen conventions (RULINGS.md, PLAN.md, Review-U U-11):
- Leaf hash: SHAKE256(0x00 || leaf_bytes, 64)
- Node hash: SHAKE256(0x01 || left || right, 64)
- Odd trailing nodes are promoted unchanged and NEVER duplicated (eliminating
  CVE-2012-2459-style duplicate-leaf ambiguity). This tree shape is identical
  to RFC 6962's largest-power-of-two split for every leaf count n >= 1.
- Bound root:
  - n == 0: H("wwaa-poc/v1/merkle.root", u64be(0))
  - n >= 1: H("wwaa-poc/v1/merkle.root", u64be(n) || tree_root)

Spec reference: WWAA v5.3 pp. 94, 485 (leaf/node domain separation, bound leaf
count, no last-leaf duplication). Empty-tree definition is a PoC ruling.
"""

from __future__ import annotations

import hashlib
import hmac
import struct
from collections.abc import Sequence
from dataclasses import dataclass

from .digest import DIGEST_LEN, format_digest, parse_digest, tagged_digest

LEAF_PREFIX: bytes = b"\x00"
NODE_PREFIX: bytes = b"\x01"
MERKLE_ROOT_TAG: str = "wwaa-poc/v1/merkle.root"
_MAX_U64: int = (1 << 64) - 1


class MerkleError(ValueError):
    """Raised on malformed Merkle inputs, node lengths, or proof parameters."""


@dataclass(frozen=True)
class MerkleProof:
    """Inclusion proof for a single leaf at ``index`` in a tree of ``size`` leaves."""

    index: int
    size: int
    path: tuple[bytes, ...]

    def __post_init__(self) -> None:
        if not isinstance(self.size, int) or isinstance(self.size, bool) or self.size < 1:
            raise MerkleError(f"tree size must be >= 1, got {self.size!r}")
        if self.size > _MAX_U64:
            raise MerkleError("tree size exceeds uint64 range")
        if (
            not isinstance(self.index, int)
            or isinstance(self.index, bool)
            or not (0 <= self.index < self.size)
        ):
            raise MerkleError(f"leaf index {self.index!r} out of range [0, {self.size})")
        for step in self.path:
            if not isinstance(step, bytes) or len(step) != DIGEST_LEN:
                raise MerkleError(f"every proof step must be {DIGEST_LEN} bytes")


def leaf_hash(leaf_bytes: bytes) -> bytes:
    """Compute leaf digest SHAKE256(0x00 || leaf_bytes) -> 64 bytes."""
    if not isinstance(leaf_bytes, bytes):
        raise TypeError(f"leaf_bytes must be bytes, got {type(leaf_bytes).__name__}")
    h = hashlib.shake_256()
    h.update(LEAF_PREFIX)
    h.update(leaf_bytes)
    return h.digest(DIGEST_LEN)


def node_hash(left: bytes, right: bytes) -> bytes:
    """Compute interior node digest SHAKE256(0x01 || left || right) -> 64 bytes."""
    if not isinstance(left, bytes) or not isinstance(right, bytes):
        raise TypeError("left and right node digests must be bytes")
    if len(left) != DIGEST_LEN or len(right) != DIGEST_LEN:
        raise MerkleError(
            f"node children must each be {DIGEST_LEN} bytes, got {len(left)} and {len(right)}"
        )
    h = hashlib.shake_256()
    h.update(NODE_PREFIX)
    h.update(left)
    h.update(right)
    return h.digest(DIGEST_LEN)


def bind_root(leaf_count: int, tree_root: bytes | None) -> bytes:
    """Bind a tree root to its exact leaf count via H('wwaa-poc/v1/merkle.root', ...)."""
    if not isinstance(leaf_count, int) or isinstance(leaf_count, bool) or leaf_count < 0:
        raise MerkleError(f"leaf_count must be a non-negative integer, got {leaf_count!r}")
    if leaf_count > _MAX_U64:
        raise MerkleError("leaf_count exceeds uint64 range")

    count_bytes = struct.pack(">Q", leaf_count)
    if leaf_count == 0:
        if tree_root is not None:
            raise MerkleError("tree_root must be None when leaf_count == 0")
        return tagged_digest(MERKLE_ROOT_TAG, count_bytes)

    if not isinstance(tree_root, bytes) or len(tree_root) != DIGEST_LEN:
        raise MerkleError(f"tree_root must be {DIGEST_LEN} bytes for leaf_count >= 1")
    return tagged_digest(MERKLE_ROOT_TAG, count_bytes + tree_root)


def tree_root_from_hashes(leaf_hashes: Sequence[bytes]) -> bytes | None:
    """Compute the unbound Merkle tree root from pre-hashed 64-byte leaf digests.

    Returns None for an empty sequence. Odd trailing nodes are promoted unchanged.
    """
    n = len(leaf_hashes)
    if n == 0:
        return None
    for idx, lh in enumerate(leaf_hashes):
        if not isinstance(lh, bytes) or len(lh) != DIGEST_LEN:
            raise MerkleError(f"leaf hash at index {idx} must be {DIGEST_LEN} bytes")

    level: list[bytes] = list(leaf_hashes)
    while len(level) > 1:
        next_level: list[bytes] = []
        i = 0
        m = len(level)
        while i + 1 < m:
            next_level.append(node_hash(level[i], level[i + 1]))
            i += 2
        if i < m:
            # Odd node is promoted unchanged, never duplicated.
            next_level.append(level[i])
        level = next_level
    return level[0]


def merkle_root_from_hashes(leaf_hashes: Sequence[bytes]) -> bytes:
    """Compute the count-bound Merkle root from pre-hashed 64-byte leaf digests."""
    return bind_root(len(leaf_hashes), tree_root_from_hashes(leaf_hashes))


def merkle_root(leaves: Sequence[bytes]) -> bytes:
    """Compute the count-bound Merkle root over raw leaf byte strings."""
    return merkle_root_from_hashes([leaf_hash(leaf) for leaf in leaves])


def merkle_root_text(leaves: Sequence[bytes]) -> str:
    """Compute the count-bound Merkle root and format as ``s512:<128 hex>``."""
    return format_digest(merkle_root(leaves))


def expected_proof_length(index: int, size: int) -> int:
    """Return the exact number of sibling hashes required for ``(index, size)``."""
    if not isinstance(size, int) or isinstance(size, bool) or size < 1:
        raise MerkleError(f"size must be >= 1, got {size!r}")
    if not isinstance(index, int) or isinstance(index, bool) or not (0 <= index < size):
        raise MerkleError(f"index {index!r} out of range [0, {size})")
    idx = index
    last = size - 1
    steps = 0
    while last > 0:
        if (idx & 1) or (idx < last):
            steps += 1
        idx >>= 1
        last >>= 1
    return steps


def inclusion_proof(leaves: Sequence[bytes], index: int) -> MerkleProof:
    """Build an inclusion proof for ``leaves[index]`` under odd-node promotion."""
    size = len(leaves)
    if size < 1:
        raise MerkleError("cannot build an inclusion proof for an empty tree")
    if not isinstance(index, int) or isinstance(index, bool) or not (0 <= index < size):
        raise MerkleError(f"index {index!r} out of range [0, {size})")

    level: list[bytes] = [leaf_hash(leaf) for leaf in leaves]
    path: list[bytes] = []
    idx = index
    while len(level) > 1:
        m = len(level)
        if idx & 1:
            path.append(level[idx - 1])
        elif idx + 1 < m:
            path.append(level[idx + 1])
        # Else: idx is the odd last node and is promoted without a sibling.

        next_level: list[bytes] = []
        i = 0
        while i + 1 < m:
            next_level.append(node_hash(level[i], level[i + 1]))
            i += 2
        if i < m:
            next_level.append(level[i])
        level = next_level
        idx >>= 1

    return MerkleProof(index=index, size=size, path=tuple(path))


def verify_inclusion_hash(
    leaf_digest: bytes,
    index: int,
    size: int,
    path: Sequence[bytes],
    expected_root: bytes | str,
) -> bool:
    """Verify an inclusion proof given an already-hashed 64-byte leaf digest.

    Returns False (never raises on proof mismatch) if the index, size, path
    length, node sizes, or recomputed root do not match ``expected_root``.
    """
    if not isinstance(leaf_digest, bytes) or len(leaf_digest) != DIGEST_LEN:
        return False
    if isinstance(expected_root, str):
        try:
            root_bytes = parse_digest(expected_root)
        except ValueError:
            return False
    elif isinstance(expected_root, bytes):
        if len(expected_root) != DIGEST_LEN:
            return False
        root_bytes = expected_root
    else:
        return False

    if (
        not isinstance(size, int)
        or isinstance(size, bool)
        or size < 1
        or size > _MAX_U64
    ):
        return False
    if (
        not isinstance(index, int)
        or isinstance(index, bool)
        or not (0 <= index < size)
    ):
        return False

    for step in path:
        if not isinstance(step, bytes) or len(step) != DIGEST_LEN:
            return False

    cur = leaf_digest
    idx = index
    last = size - 1
    path_pos = 0
    path_len = len(path)

    while last > 0:
        if idx & 1:
            if path_pos >= path_len:
                return False
            cur = node_hash(path[path_pos], cur)
            path_pos += 1
        elif idx < last:
            if path_pos >= path_len:
                return False
            cur = node_hash(cur, path[path_pos])
            path_pos += 1
        # Else: promoted odd node consumes no sibling at this level.
        idx >>= 1
        last >>= 1

    if path_pos != path_len:
        # Reject proofs with trailing unused siblings.
        return False

    computed = bind_root(size, cur)
    return hmac.compare_digest(computed, root_bytes)


def verify_inclusion(
    leaf_bytes: bytes,
    index: int,
    size: int,
    path: Sequence[bytes],
    expected_root: bytes | str,
) -> bool:
    """Verify an inclusion proof for raw ``leaf_bytes`` against ``expected_root``."""
    if not isinstance(leaf_bytes, bytes):
        return False
    return verify_inclusion_hash(leaf_hash(leaf_bytes), index, size, path, expected_root)

"""Domain-separated SHAKE256-512 digests and s512 text encoding.

Frozen convention (RULINGS.md, PLAN.md):
- H(tag, x) = SHAKE256(u8(len(tag)) || tag || x) with 64-byte (512-bit) output.
- Tags are UTF-8 (ASCII) strings of length 2..255 (e.g. "wwaa-poc/v1/<type>").
  Requiring length >= 2 ensures the leading length byte (>= 0x02) never
  collides with the Merkle leaf (0x00) and node (0x01) prefixes.
- Canonical text representation: "s512:" followed by 128 lower-case hex chars.

Spec reference: FIPS 202 (SHAKE256); WWAA v5.3 p. 441 (CRY-004: candidate
default SHAKE256 with 512 output bits and algorithm/length/purpose binding).
"""

from __future__ import annotations

import hashlib
import hmac

DIGEST_LEN: int = 64
DIGEST_PREFIX: str = "s512:"
_LOWER_HEX_CHARS = frozenset("0123456789abcdef")


class DigestError(ValueError):
    """Raised when a digest tag, raw digest, or s512 text form is invalid."""


def shake256(data: bytes, length: int = DIGEST_LEN) -> bytes:
    """Compute raw SHAKE256(data) with ``length`` output bytes (default 64)."""
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise TypeError(f"expected bytes-like data, got {type(data).__name__}")
    if not isinstance(length, int) or isinstance(length, bool) or length < 0:
        raise DigestError(f"invalid SHAKE256 output length: {length!r}")
    return hashlib.shake_256(data).digest(length)


def _normalize_tag(tag: str | bytes) -> bytes:
    if isinstance(tag, str):
        try:
            tag_bytes = tag.encode("ascii")
        except UnicodeEncodeError as exc:
            raise DigestError("digest tag must be pure ASCII") from exc
    elif isinstance(tag, bytes):
        if any(b >= 0x80 for b in tag):
            raise DigestError("digest tag bytes must be pure ASCII")
        tag_bytes = tag
    else:
        raise TypeError(f"digest tag must be str or bytes, got {type(tag).__name__}")

    if len(tag_bytes) < 2 or len(tag_bytes) > 255:
        raise DigestError(
            f"digest tag length must be in 2..255 to remain disjoint from Merkle prefixes, got {len(tag_bytes)}"
        )
    return tag_bytes


def tagged_digest(tag: str | bytes, data: bytes) -> bytes:
    """Compute H(tag, data) = SHAKE256(u8(len(tag)) || tag || data) -> 64 bytes."""
    tag_bytes = _normalize_tag(tag)
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise TypeError(f"expected bytes-like data, got {type(data).__name__}")
    hasher = hashlib.shake_256()
    hasher.update(bytes([len(tag_bytes)]))
    hasher.update(tag_bytes)
    hasher.update(data)
    return hasher.digest(DIGEST_LEN)


# Mathematical shorthand matching RULINGS.md: H(tag, x).
H = tagged_digest


def format_digest(raw: bytes) -> str:
    """Format a 64-byte digest as ``s512:<128 lower-case hex>``."""
    if not isinstance(raw, bytes):
        raise TypeError(f"expected bytes, got {type(raw).__name__}")
    if len(raw) != DIGEST_LEN:
        raise DigestError(f"expected {DIGEST_LEN}-byte digest, got {len(raw)} bytes")
    return DIGEST_PREFIX + raw.hex()


def parse_digest(text: str) -> bytes:
    """Strictly parse ``s512:<128 lower-case hex>`` into 64 raw bytes."""
    if not isinstance(text, str):
        raise TypeError(f"expected str, got {type(text).__name__}")
    if not text.startswith(DIGEST_PREFIX):
        raise DigestError(f"digest must start with {DIGEST_PREFIX!r}")
    hex_part = text[len(DIGEST_PREFIX) :]
    if len(hex_part) != DIGEST_LEN * 2:
        raise DigestError(
            f"expected {DIGEST_LEN * 2} hex characters after {DIGEST_PREFIX!r}, got {len(hex_part)}"
        )
    if any(ch not in _LOWER_HEX_CHARS for ch in hex_part):
        raise DigestError("digest hex must contain only lower-case hexadecimal digits [0-9a-f]")
    return bytes.fromhex(hex_part)


def tagged_digest_text(tag: str | bytes, data: bytes) -> str:
    """Compute H(tag, data) and return its ``s512:<128 hex>`` text form."""
    return format_digest(tagged_digest(tag, data))


def digest_equal(left: bytes | str, right: bytes | str) -> bool:
    """Constant-time equality check for two 64-byte digests (raw bytes or s512 text)."""
    left_bytes = parse_digest(left) if isinstance(left, str) else left
    right_bytes = parse_digest(right) if isinstance(right, str) else right
    if not isinstance(left_bytes, bytes) or not isinstance(right_bytes, bytes):
        raise TypeError("digests must be bytes or s512 strings")
    if len(left_bytes) != DIGEST_LEN or len(right_bytes) != DIGEST_LEN:
        raise DigestError(f"expected {DIGEST_LEN}-byte digests")
    return hmac.compare_digest(left_bytes, right_bytes)

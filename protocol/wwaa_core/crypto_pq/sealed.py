"""Sealed delivery box: FrodoKEM-640-SHAKE + SHAKE256 KDF + ChaCha20-Poly1305.

This module never touches KEM secret keys and never imports ``wwaa_core.crypto_pq.secret``.
Decapsulation happens inside the isolated signer process via ``secret.kem_decapsulate``;
the adjacent node process then passes the returned shared secret to
``open_with_shared_secret`` to authenticate and decrypt the payload.

Construction (PoC design following review-U U-12 and spec p. 444 CRY-015/018):
1. ``seal`` performs a fresh ``frodokem-640-shake-salted`` encapsulation to the
   recipient's KEM public key, yielding ``(kem_ciphertext, shared_secret)``.
2. A 32-byte ChaCha20-Poly1305 key is derived via SHAKE256 over unambiguously
   length-prefixed inputs:
       ``u8(len(tag)) || tag``
       ``|| u32be(len(suite)) || suite``
       ``|| u32be(len(shared_secret)) || shared_secret``
       ``|| u32be(len(kem_ciphertext)) || kem_ciphertext``
       ``|| u32be(len(binding)) || binding``
   Binding the KEM ciphertext and caller-supplied binding context prevents
   ciphertext substitution and replay of a sealed box under different terms.
3. The plaintext is encrypted with ChaCha20-Poly1305 using ``binding`` as
   associated data (AAD) and a fixed 12-byte zero nonce (``SEALED_NONCE``).

Nonce rule (RFC 8439):
- ChaCha20-Poly1305 requires every ``(key, nonce)`` pair to be strictly unique.
- Here, every call to ``seal`` generates a brand-new FrodoKEM encapsulation and
  therefore a fresh, single-use 32-byte AEAD key bound to that encapsulation's
  ``kem_ciphertext``. Because the key is never reused for a second encryption,
  the fixed 12-byte all-zero nonce ``b"\\x00" * 12`` satisfies RFC 8439 (the
  same single-shot rule used by RFC 9180 HPKE at sequence 0).
- Callers MUST NEVER reuse a shared secret or derived AEAD key for a second
  message; any retry that re-seals plaintext MUST invoke ``seal`` again to
  create a fresh encapsulation.

Security and honesty notes:
- FrodoKEM-640-SHAKE yields a 16-byte (128-bit) shared secret; expanding it to
  32 bytes for ChaCha20-Poly1305 does NOT provide 256-bit security (NIST
  category 1 only).
- A KEM + AEAD box alone does NOT authenticate the sender (spec p. 444
  CRY-015/017). Callers must sign the enclosing envelope with the sender's
  SLH-DSA key and verify that signature before asking the signer to decapsulate.
- This sealed-delivery composition is an unreviewed PoC design.
"""

from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

from . import (
    SUITE_FRODOKEM_640_SHAKE,
    InvalidInputLengthError,
    SealedBoxError,
    get_kem_suite,
)
from .public import kem_encapsulate

# Single-use key per encapsulation -> fixed 12-byte zero nonce (RFC 8439 / HPKE seq 0).
SEALED_NONCE: bytes = b"\x00" * 12
AEAD_KEY_LEN: int = 32
AEAD_TAG_LEN: int = 16
MAX_DOMAIN_TAG_LEN: int = 255


@dataclass(frozen=True, slots=True)
class SealedBox:
    """Ciphertext bundle produced by ``seal`` and opened by ``open_with_shared_secret``."""

    suite: str
    kem_ciphertext: bytes
    aead_ciphertext: bytes


def _validate_tag(tag: bytes) -> None:
    if not isinstance(tag, bytes):
        raise TypeError(f"domain tag must be bytes, got {type(tag).__name__}")
    if not (1 <= len(tag) <= MAX_DOMAIN_TAG_LEN):
        raise InvalidInputLengthError(
            f"domain tag length must be in 1..{MAX_DOMAIN_TAG_LEN}, got {len(tag)}"
        )


def _derive_aead_key(
    suite: str,
    tag: bytes,
    shared_secret: bytes,
    kem_ciphertext: bytes,
    binding: bytes,
) -> bytes:
    """Derive a 32-byte ChaCha20-Poly1305 key via length-prefixed SHAKE256."""
    suite_bytes = suite.encode("ascii")
    h = hashlib.shake_256()
    # u8 length prefix on tag matches the repository's H(tag, x) framing convention.
    h.update(struct.pack("!B", len(tag)))
    h.update(tag)
    # u32be length prefixes on the remaining fields make the encoding strictly injective.
    for field in (suite_bytes, shared_secret, kem_ciphertext, binding):
        h.update(struct.pack("!I", len(field)))
        h.update(field)
    return h.digest(AEAD_KEY_LEN)


def seal(
    recipient_kem_public_key: bytes,
    plaintext: bytes,
    tag: bytes,
    binding: bytes,
    *,
    suite: str = SUITE_FRODOKEM_640_SHAKE,
) -> SealedBox:
    """Seal ``plaintext`` to ``recipient_kem_public_key`` under ``tag`` and ``binding``.

    Each call performs a fresh FrodoKEM encapsulation so the derived AEAD key is
    single-use. ``binding`` is mixed into the KDF and passed as ChaCha20-Poly1305
    associated data so the box cannot be replayed under different terms.
    """
    _validate_tag(tag)
    if not isinstance(plaintext, bytes):
        raise TypeError(f"plaintext must be bytes, got {type(plaintext).__name__}")
    if not isinstance(binding, bytes):
        raise TypeError(f"binding must be bytes, got {type(binding).__name__}")

    kem_ciphertext, shared_secret = kem_encapsulate(suite, recipient_kem_public_key)
    key = _derive_aead_key(suite, tag, shared_secret, kem_ciphertext, binding)
    aead_ciphertext = ChaCha20Poly1305(key).encrypt(SEALED_NONCE, plaintext, binding)
    return SealedBox(
        suite=suite,
        kem_ciphertext=kem_ciphertext,
        aead_ciphertext=aead_ciphertext,
    )


def open_with_shared_secret(
    box: SealedBox,
    shared_secret: bytes,
    tag: bytes,
    binding: bytes,
) -> bytes:
    """Authenticate and decrypt a ``SealedBox`` using a signer-decapsulated shared secret.

    Raises a uniform ``SealedBoxError`` on any integrity, binding, tag, suite,
    or length mismatch so callers cannot accidentally leak distinguishing oracles.
    """
    if not isinstance(box, SealedBox):
        raise SealedBoxError("sealed box authentication failed")
    if (
        not isinstance(shared_secret, bytes)
        or not isinstance(tag, bytes)
        or not isinstance(binding, bytes)
        or not isinstance(box.kem_ciphertext, bytes)
        or not isinstance(box.aead_ciphertext, bytes)
    ):
        raise SealedBoxError("sealed box authentication failed")
    if not (1 <= len(tag) <= MAX_DOMAIN_TAG_LEN):
        raise SealedBoxError("sealed box authentication failed")

    try:
        spec = get_kem_suite(box.suite)
    except Exception as exc:
        raise SealedBoxError("sealed box authentication failed") from exc

    if (
        len(shared_secret) != spec.shared_secret_len
        or len(box.kem_ciphertext) != spec.ciphertext_len
        or len(box.aead_ciphertext) < AEAD_TAG_LEN
    ):
        raise SealedBoxError("sealed box authentication failed")

    key = _derive_aead_key(box.suite, tag, shared_secret, box.kem_ciphertext, binding)
    try:
        return ChaCha20Poly1305(key).decrypt(SEALED_NONCE, box.aead_ciphertext, binding)
    except InvalidTag as exc:
        raise SealedBoxError("sealed box authentication failed") from exc


__all__ = [
    "AEAD_KEY_LEN",
    "AEAD_TAG_LEN",
    "MAX_DOMAIN_TAG_LEN",
    "SEALED_NONCE",
    "SealedBox",
    "open_with_shared_secret",
    "seal",
]

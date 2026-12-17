"""Post-quantum cryptographic primitives for wwaa-poc (protocol plane, leaf package).

This package is a LEAF module: it imports only the Python standard library,
``oqs`` (liboqs 0.17.0 / liboqs-python 0.17.0), and ``cryptography``
(``ChaCha20Poly1305`` only). It is the sole package in the repository allowed
to import ``oqs`` and must never import any other ``wwaa_core`` module.

Module split (enforced by import contracts):
- ``wwaa_core.crypto_pq`` (this module): suite ids, liboqs mechanism mapping,
  exact byte lengths, signing context constant, and exception types. Does NOT
  import ``secret`` or ``oqs``.
- ``wwaa_core.crypto_pq.public``: signature verification and KEM encapsulation.
  Safe for nodes, inspector, watchtower, and verifiers.
- ``wwaa_core.crypto_pq.secret``: key generation, signing, and KEM decapsulation.
  Restricted to the isolated signer, cold device, validators, and red-team actor.
- ``wwaa_core.crypto_pq.sealed``: FrodoKEM-640-SHAKE + SHAKE256 KDF +
  ChaCha20-Poly1305 sealed delivery box (``seal`` and ``open_with_shared_secret``).
- ``wwaa_core.crypto_pq.selftest``: fail-closed start-up self-test.

Spec vs. PoC honesty note:
- Follows the draft WWAA v5.3 specification's requirement to name suites explicitly,
  pin parameter sets and context strings, bound key/signature lengths, and fail
  closed on unsupported suites (Ch. 36, pp. 439-444: CRY-001..003, CRY-009,
  CRY-011, CRY-015, CRY-018).
- Departs from the spec's candidate tiers (SLH-DSA-SHAKE-256s, conjunctive
  SLH-DSA-SHAKE-256s AND ML-DSA-87, ML-DSA-65 on p. 442; ML-KEM on p. 444):
  per the design brief, this PoC uses NIST category 1 SLH-DSA-SHAKE-128s / 128f
  and salted FrodoKEM-640-SHAKE via liboqs 0.17.0.
- Not FIPS-validated, not constant-time, and not production-ready; liboqs and
  its portable C SLH-DSA implementation carry explicit non-production warnings.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType

# Frozen suite identifiers (wire-level names).
SUITE_SLH_DSA_128S: str = "slh-dsa-shake-128s"
SUITE_SLH_DSA_128F: str = "slh-dsa-shake-128f"
SUITE_FRODOKEM_640_SHAKE: str = "frodokem-640-shake-salted"

# Frozen FIPS 205 pure-mode context string used by all protocol signatures.
SIGNING_CONTEXT: bytes = b"wwaa-poc/v1"

# FIPS 205 section 10.2 caps the context string at 255 bytes.
MAX_CONTEXT_LENGTH: int = 255

# Pinned liboqs version baked into protocol-base.
EXPECTED_LIBOQS_VERSION: str = "0.17.0"


class CryptoError(Exception):
    """Base error for post-quantum cryptographic operations."""


class UnknownSuiteError(CryptoError, ValueError):
    """Raised when a caller requests an unsupported or unknown suite id."""


class InvalidKeyLengthError(CryptoError, ValueError):
    """Raised when a public or secret key does not match the suite's exact byte length."""


class InvalidInputLengthError(CryptoError, ValueError):
    """Raised when a ciphertext, signature, or tag violates exact length rules."""


class SealedBoxError(CryptoError):
    """Uniform error raised when opening a sealed delivery box fails."""


@dataclass(frozen=True, slots=True)
class SigSuiteSpec:
    """Exact liboqs mechanism name and byte lengths for a signature suite (FIPS 205 Table 2)."""

    suite_id: str
    oqs_mechanism: str
    public_key_len: int
    secret_key_len: int
    signature_len: int


@dataclass(frozen=True, slots=True)
class KemSuiteSpec:
    """Exact liboqs mechanism name and byte lengths for a KEM suite (salted FrodoKEM >= 0.16)."""

    suite_id: str
    oqs_mechanism: str
    public_key_len: int
    secret_key_len: int
    ciphertext_len: int
    shared_secret_len: int


SIG_SUITES: Mapping[str, SigSuiteSpec] = MappingProxyType(
    {
        SUITE_SLH_DSA_128S: SigSuiteSpec(
            suite_id=SUITE_SLH_DSA_128S,
            oqs_mechanism="SLH_DSA_PURE_SHAKE_128S",
            public_key_len=32,
            secret_key_len=64,
            signature_len=7856,
        ),
        SUITE_SLH_DSA_128F: SigSuiteSpec(
            suite_id=SUITE_SLH_DSA_128F,
            oqs_mechanism="SLH_DSA_PURE_SHAKE_128F",
            public_key_len=32,
            secret_key_len=64,
            signature_len=17088,
        ),
    }
)

KEM_SUITES: Mapping[str, KemSuiteSpec] = MappingProxyType(
    {
        SUITE_FRODOKEM_640_SHAKE: KemSuiteSpec(
            suite_id=SUITE_FRODOKEM_640_SHAKE,
            oqs_mechanism="FrodoKEM-640-SHAKE",
            public_key_len=9616,
            secret_key_len=19888,
            ciphertext_len=9752,
            shared_secret_len=16,
        ),
    }
)


def get_sig_suite(suite: str) -> SigSuiteSpec:
    """Return the specification for a signature suite id or raise UnknownSuiteError."""
    if not isinstance(suite, str):
        raise UnknownSuiteError(f"signature suite must be str, got {type(suite).__name__}")
    spec = SIG_SUITES.get(suite)
    if spec is None:
        raise UnknownSuiteError(f"unsupported signature suite: {suite!r}")
    return spec


def get_kem_suite(suite: str) -> KemSuiteSpec:
    """Return the specification for a KEM suite id or raise UnknownSuiteError."""
    if not isinstance(suite, str):
        raise UnknownSuiteError(f"KEM suite must be str, got {type(suite).__name__}")
    spec = KEM_SUITES.get(suite)
    if spec is None:
        raise UnknownSuiteError(f"unsupported KEM suite: {suite!r}")
    return spec


__all__ = [
    "EXPECTED_LIBOQS_VERSION",
    "MAX_CONTEXT_LENGTH",
    "SIGNING_CONTEXT",
    "SUITE_FRODOKEM_640_SHAKE",
    "SUITE_SLH_DSA_128F",
    "SUITE_SLH_DSA_128S",
    "KEM_SUITES",
    "SIG_SUITES",
    "CryptoError",
    "InvalidInputLengthError",
    "InvalidKeyLengthError",
    "KemSuiteSpec",
    "SealedBoxError",
    "SigSuiteSpec",
    "UnknownSuiteError",
    "get_kem_suite",
    "get_sig_suite",
]

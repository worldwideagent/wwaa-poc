"""Secret-key post-quantum operations: key generation, signing, and KEM decapsulation.

RESTRICTED MODULE — IMPORT CONTRACT:
Only the isolated signer (``wwaa_services.isolated_signer``), the cold device
(``wwaa_services.cold_device``), validators (``wwaa_services.ledger_node`` /
validator components), and the red-team actor (``scenarios.redteam``) — plus
tests and benchmarks — may import this module. Agent nodes, the inspector, the
watchtower, the sequencer, the SDK, and applications must NEVER import it; an
import-linter contract enforces this separation.

Signing behaviour:
- Pure FIPS 205 SLH-DSA with the frozen context string ``SIGNING_CONTEXT``
  (``b"wwaa-poc/v1"``); no prehash (HashSLH-DSA) mode is exposed.
- Hedged (randomized) signing as implemented by liboqs 0.17.0 (``addrnd`` drawn
  from liboqs's system RNG); two signatures over identical bytes differ and both
  verify. Callers must therefore hash bodies without signatures (spec p. 555).
- Each liboqs ``Signature`` / ``KeyEncapsulation`` instance is scoped to a single
  call via context manager so no native handle is shared across threads. Note that
  liboqs's portable C SLH-DSA implementation uses a large stack; call it on
  full-stack threads or dedicated processes.

Process-wide signature counters:
- Every call to ``sign`` increments a thread-safe per-suite counter readable via
  ``get_sign_counts()`` and ``get_sign_count(suite)``, so tests and audits can
  enforce signing budgets and verify zero-signer-call invariants.
"""

from __future__ import annotations

import threading
from typing import NamedTuple

import oqs

from . import (
    SIG_SUITES,
    SIGNING_CONTEXT,
    CryptoError,
    InvalidInputLengthError,
    InvalidKeyLengthError,
    get_kem_suite,
    get_sig_suite,
)


class KeyPair(NamedTuple):
    """Immutable public/secret key pair returned by key generation.

    Supports both tuple unpacking (``pk, sk = generate_sig_keypair(...)``) and
    named attribute access (``kp.public_key``, ``kp.secret_key``).
    """

    public_key: bytes
    secret_key: bytes


_COUNTER_LOCK = threading.Lock()
_SIGN_COUNTS: dict[str, int] = {suite_id: 0 for suite_id in SIG_SUITES}


def get_sign_counts() -> dict[str, int]:
    """Return a snapshot of process-wide signature counts keyed by suite id."""
    with _COUNTER_LOCK:
        return dict(_SIGN_COUNTS)


def get_sign_count(suite: str) -> int:
    """Return the process-wide signature count for one signature suite id."""
    spec = get_sig_suite(suite)
    with _COUNTER_LOCK:
        return _SIGN_COUNTS[spec.suite_id]


def reset_sign_counts() -> None:
    """Reset the process-wide per-suite signature counters to zero (for tests/audits)."""
    with _COUNTER_LOCK:
        for suite_id in _SIGN_COUNTS:
            _SIGN_COUNTS[suite_id] = 0


def generate_sig_keypair(suite: str) -> KeyPair:
    """Generate a fresh SLH-DSA key pair for ``suite``."""
    spec = get_sig_suite(suite)
    with oqs.Signature(spec.oqs_mechanism) as signer:
        public_key = signer.generate_keypair()
        secret_key = signer.export_secret_key()

    if len(public_key) != spec.public_key_len or len(secret_key) != spec.secret_key_len:
        raise CryptoError(
            f"liboqs returned unexpected key lengths for {spec.suite_id}: "
            f"pk={len(public_key)}, sk={len(secret_key)}"
        )
    return KeyPair(public_key=public_key, secret_key=secret_key)


def generate_kem_keypair(suite: str) -> KeyPair:
    """Generate a fresh KEM key pair for ``suite``."""
    spec = get_kem_suite(suite)
    with oqs.KeyEncapsulation(spec.oqs_mechanism) as kem:
        public_key = kem.generate_keypair()
        secret_key = kem.export_secret_key()

    if len(public_key) != spec.public_key_len or len(secret_key) != spec.secret_key_len:
        raise CryptoError(
            f"liboqs returned unexpected KEM key lengths for {spec.suite_id}: "
            f"pk={len(public_key)}, sk={len(secret_key)}"
        )
    return KeyPair(public_key=public_key, secret_key=secret_key)


def sign(suite: str, secret_key: bytes, message: bytes) -> bytes:
    """Sign ``message`` with pure SLH-DSA under ``SIGNING_CONTEXT`` (hedged).

    Validates suite id, secret-key exact length, and message type BEFORE invoking
    liboqs, and increments the process-wide per-suite signature counter.
    """
    spec = get_sig_suite(suite)
    if not isinstance(secret_key, bytes) or len(secret_key) != spec.secret_key_len:
        got = len(secret_key) if isinstance(secret_key, bytes) else type(secret_key).__name__
        raise InvalidKeyLengthError(
            f"{spec.suite_id} secret key must be {spec.secret_key_len} bytes, got {got}"
        )
    if not isinstance(message, bytes):
        raise TypeError(f"message must be bytes, got {type(message).__name__}")

    with oqs.Signature(spec.oqs_mechanism, secret_key=secret_key) as signer:
        signature = signer.sign_with_ctx_str(message, SIGNING_CONTEXT)

    if len(signature) != spec.signature_len:
        raise CryptoError(
            f"liboqs returned unexpected signature length for {spec.suite_id}: "
            f"{len(signature)} != {spec.signature_len}"
        )

    with _COUNTER_LOCK:
        _SIGN_COUNTS[spec.suite_id] += 1

    return signature


def kem_decapsulate(suite: str, secret_key: bytes, ciphertext: bytes) -> bytes:
    """Decapsulate a KEM ciphertext with the recipient's secret key.

    Validates suite id, secret-key exact length, and ciphertext exact length
    BEFORE invoking liboqs.
    """
    spec = get_kem_suite(suite)
    if not isinstance(secret_key, bytes) or len(secret_key) != spec.secret_key_len:
        got = len(secret_key) if isinstance(secret_key, bytes) else type(secret_key).__name__
        raise InvalidKeyLengthError(
            f"{spec.suite_id} secret key must be {spec.secret_key_len} bytes, got {got}"
        )
    if not isinstance(ciphertext, bytes) or len(ciphertext) != spec.ciphertext_len:
        got = len(ciphertext) if isinstance(ciphertext, bytes) else type(ciphertext).__name__
        raise InvalidInputLengthError(
            f"{spec.suite_id} ciphertext must be {spec.ciphertext_len} bytes, got {got}"
        )

    with oqs.KeyEncapsulation(spec.oqs_mechanism, secret_key=secret_key) as kem:
        shared_secret = kem.decap_secret(ciphertext)

    if len(shared_secret) != spec.shared_secret_len:
        raise CryptoError(
            f"liboqs returned unexpected shared-secret length for {spec.suite_id}: "
            f"{len(shared_secret)} != {spec.shared_secret_len}"
        )
    return shared_secret


__all__ = [
    "KeyPair",
    "generate_kem_keypair",
    "generate_sig_keypair",
    "get_sign_count",
    "get_sign_counts",
    "kem_decapsulate",
    "reset_sign_counts",
    "sign",
]

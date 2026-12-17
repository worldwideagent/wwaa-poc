"""Public-key-only post-quantum operations: signature verification and KEM encapsulation.

This module never touches secret keys and never imports ``wwaa_core.crypto_pq.secret``.
It is safe for agent nodes, the inspector, the watchtower, and verifiers to import.

Exact key and signature byte lengths are enforced BEFORE liboqs is invoked
(defending against short-key or short-signature parser bugs; spec p. 441 CRY-005
and p. 442 CRY-011). ``verify`` always binds ``SIGNING_CONTEXT`` (``b"wwaa-poc/v1"``)
and never raises on malformed input.
"""

from __future__ import annotations

import oqs

from . import (
    MAX_CONTEXT_LENGTH,
    SIG_SUITES,
    SIGNING_CONTEXT,
    CryptoError,
    InvalidKeyLengthError,
    get_kem_suite,
)


def _verify_with_context(
    suite: str,
    public_key: bytes,
    message: bytes,
    signature: bytes,
    context: bytes,
) -> bool:
    """Internal helper verifying a pure SLH-DSA signature under an explicit context string.

    Exists for ``verify`` (which pins ``SIGNING_CONTEXT``) and for FIPS 205 ACVP
    known-answer tests whose vectors carry case-specific context strings.
    Protocol callers must call ``verify(...)`` so the project context is never omitted.

    Returns ``False`` on any malformed input (wrong type, unknown suite, wrong key
    or signature length, context > 255 bytes) BEFORE liboqs is invoked; never raises.
    """
    if not isinstance(suite, str):
        return False
    spec = SIG_SUITES.get(suite)
    if spec is None:
        return False
    if (
        not isinstance(public_key, bytes)
        or not isinstance(message, bytes)
        or not isinstance(signature, bytes)
        or not isinstance(context, bytes)
    ):
        return False
    if len(public_key) != spec.public_key_len:
        return False
    if len(signature) != spec.signature_len:
        return False
    if len(context) > MAX_CONTEXT_LENGTH:
        return False

    try:
        with oqs.Signature(spec.oqs_mechanism) as verifier:
            return bool(verifier.verify_with_ctx_str(message, signature, context, public_key))
    except Exception:
        return False


def verify(
    suite: str,
    public_key: bytes,
    message: bytes,
    signature: bytes,
) -> bool:
    """Verify a pure SLH-DSA signature under the frozen project context ``b"wwaa-poc/v1"``.

    Performs strict suite, type, and exact-length checks before calling liboqs.
    Never raises on malformed input; returns ``False`` on any validation or
    verification failure.
    """
    return _verify_with_context(suite, public_key, message, signature, SIGNING_CONTEXT)


def liboqs_version() -> str:
    """Return the runtime liboqs library version string."""
    return str(oqs.oqs_version())


def kem_encapsulate(suite: str, public_key: bytes) -> tuple[bytes, bytes]:
    """Encapsulate a fresh shared secret to a recipient KEM public key.

    Returns ``(ciphertext, shared_secret)``. Validates the suite id and exact
    public-key byte length BEFORE calling liboqs.
    """
    spec = get_kem_suite(suite)
    if not isinstance(public_key, bytes) or len(public_key) != spec.public_key_len:
        got = len(public_key) if isinstance(public_key, bytes) else type(public_key).__name__
        raise InvalidKeyLengthError(
            f"{spec.suite_id} public key must be {spec.public_key_len} bytes, got {got}"
        )

    with oqs.KeyEncapsulation(spec.oqs_mechanism) as kem:
        ciphertext, shared_secret = kem.encap_secret(public_key)

    if len(ciphertext) != spec.ciphertext_len or len(shared_secret) != spec.shared_secret_len:
        raise CryptoError(
            f"liboqs returned unexpected KEM lengths for {spec.suite_id}: "
            f"ct={len(ciphertext)}, ss={len(shared_secret)}"
        )
    return ciphertext, shared_secret


__all__ = [
    "kem_encapsulate",
    "liboqs_version",
    "verify",
]

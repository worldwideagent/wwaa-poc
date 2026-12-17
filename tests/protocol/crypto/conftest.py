"""Shared fixtures for post-quantum crypto tests.

Key pairs and slow 128s signatures are module/session-scoped so tests run real
liboqs cryptography without blowing the 40-second directory budget.
Only tests marked ``@pytest.mark.slow`` should depend on ``signed_128s``.
"""

from __future__ import annotations

from dataclasses import dataclass

import pytest
from wwaa_core.crypto_pq import (
    SUITE_FRODOKEM_640_SHAKE,
    SUITE_SLH_DSA_128F,
    SUITE_SLH_DSA_128S,
)
from wwaa_core.crypto_pq.secret import (
    KeyPair,
    generate_kem_keypair,
    generate_sig_keypair,
    sign,
)


@dataclass(frozen=True)
class SignedFixture:
    """Real key pair, message, and valid signature for tamper and verification tests."""

    suite: str
    public_key: bytes
    secret_key: bytes
    message: bytes
    signature: bytes


@pytest.fixture(scope="module")
def kp_128f() -> KeyPair:
    return generate_sig_keypair(SUITE_SLH_DSA_128F)


@pytest.fixture(scope="module")
def signed_128f(kp_128f: KeyPair) -> SignedFixture:
    msg = b'{"purpose":"test.128f","seq":"1"}'
    sig = sign(SUITE_SLH_DSA_128F, kp_128f.secret_key, msg)
    return SignedFixture(
        suite=SUITE_SLH_DSA_128F,
        public_key=kp_128f.public_key,
        secret_key=kp_128f.secret_key,
        message=msg,
        signature=sig,
    )


@pytest.fixture(scope="module")
def kp_128s() -> KeyPair:
    return generate_sig_keypair(SUITE_SLH_DSA_128S)


@pytest.fixture(scope="module")
def signed_128s(kp_128s: KeyPair) -> SignedFixture:
    msg = b'{"purpose":"test.128s","seq":"1"}'
    sig = sign(SUITE_SLH_DSA_128S, kp_128s.secret_key, msg)
    return SignedFixture(
        suite=SUITE_SLH_DSA_128S,
        public_key=kp_128s.public_key,
        secret_key=kp_128s.secret_key,
        message=msg,
        signature=sig,
    )


@pytest.fixture(scope="module")
def kem_kp() -> KeyPair:
    return generate_kem_keypair(SUITE_FRODOKEM_640_SHAKE)

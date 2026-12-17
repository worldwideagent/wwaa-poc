"""Round-trip, tamper, pre-check, counter, and meta-tests for SLH-DSA signatures."""

from __future__ import annotations

from collections.abc import Callable
from typing import Protocol

import pytest
from wwaa_core.crypto_pq import (
    MAX_CONTEXT_LENGTH,
    SIG_SUITES,
    SIGNING_CONTEXT,
    SUITE_SLH_DSA_128F,
    SUITE_SLH_DSA_128S,
    InvalidKeyLengthError,
    UnknownSuiteError,
)
from wwaa_core.crypto_pq import public as pq_public
from wwaa_core.crypto_pq.public import _verify_with_context, verify
from wwaa_core.crypto_pq.secret import (
    KeyPair,
    get_sign_count,
    get_sign_counts,
    reset_sign_counts,
    sign,
)


class SignedFixture(Protocol):
    suite: str
    public_key: bytes
    secret_key: bytes
    message: bytes
    signature: bytes


VerifyFn = Callable[[str, bytes, bytes, bytes], bool]
VerifyWithCtxFn = Callable[[str, bytes, bytes, bytes, bytes], bool]


def _flip_bit(data: bytes, index: int, bit: int = 0x01) -> bytes:
    buf = bytearray(data)
    buf[index] ^= bit
    return bytes(buf)


def _tamper_checks(
    fx: SignedFixture,
    verify_fn: VerifyFn,
    verify_ctx_fn: VerifyWithCtxFn,
) -> list[tuple[str, Callable[[], None]]]:
    """Return named assertions covering every verification tamper path.

    Shared between the real tamper tests and the meta-test so the meta-test
    exercises the exact same assertions against a planted always-true verifier.
    """
    other_suite = SUITE_SLH_DSA_128S if fx.suite == SUITE_SLH_DSA_128F else SUITE_SLH_DSA_128F
    spec = SIG_SUITES[fx.suite]

    def _expect_false(label: str, result: bool) -> None:
        assert result is False, f"tamper case {label!r} was unexpectedly accepted"

    return [
        (
            "flipped_sig_first_byte",
            lambda: _expect_false(
                "flipped_sig_first_byte",
                verify_fn(fx.suite, fx.public_key, fx.message, _flip_bit(fx.signature, 0)),
            ),
        ),
        (
            "flipped_sig_mid_byte",
            lambda: _expect_false(
                "flipped_sig_mid_byte",
                verify_fn(
                    fx.suite,
                    fx.public_key,
                    fx.message,
                    _flip_bit(fx.signature, len(fx.signature) // 2),
                ),
            ),
        ),
        (
            "flipped_sig_last_byte",
            lambda: _expect_false(
                "flipped_sig_last_byte",
                verify_fn(fx.suite, fx.public_key, fx.message, _flip_bit(fx.signature, -1)),
            ),
        ),
        (
            "flipped_msg_first_byte",
            lambda: _expect_false(
                "flipped_msg_first_byte",
                verify_fn(fx.suite, fx.public_key, _flip_bit(fx.message, 0), fx.signature),
            ),
        ),
        (
            "flipped_msg_last_byte",
            lambda: _expect_false(
                "flipped_msg_last_byte",
                verify_fn(fx.suite, fx.public_key, _flip_bit(fx.message, -1), fx.signature),
            ),
        ),
        (
            "appended_msg_byte",
            lambda: _expect_false(
                "appended_msg_byte",
                verify_fn(fx.suite, fx.public_key, fx.message + b"\x00", fx.signature),
            ),
        ),
        (
            "flipped_pk_first_byte",
            lambda: _expect_false(
                "flipped_pk_first_byte",
                verify_fn(fx.suite, _flip_bit(fx.public_key, 0), fx.message, fx.signature),
            ),
        ),
        (
            "flipped_pk_last_byte",
            lambda: _expect_false(
                "flipped_pk_last_byte",
                verify_fn(fx.suite, _flip_bit(fx.public_key, -1), fx.message, fx.signature),
            ),
        ),
        (
            "wrong_context_other",
            lambda: _expect_false(
                "wrong_context_other",
                verify_ctx_fn(fx.suite, fx.public_key, fx.message, fx.signature, b"wwaa-poc/v2"),
            ),
        ),
        (
            "wrong_context_empty",
            lambda: _expect_false(
                "wrong_context_empty",
                verify_ctx_fn(fx.suite, fx.public_key, fx.message, fx.signature, b""),
            ),
        ),
        (
            "overlong_context",
            lambda: _expect_false(
                "overlong_context",
                verify_ctx_fn(
                    fx.suite,
                    fx.public_key,
                    fx.message,
                    fx.signature,
                    b"x" * (MAX_CONTEXT_LENGTH + 1),
                ),
            ),
        ),
        (
            "wrong_suite_swapped",
            lambda: _expect_false(
                "wrong_suite_swapped",
                verify_fn(other_suite, fx.public_key, fx.message, fx.signature),
            ),
        ),
        (
            "wrong_suite_liboqs_name",
            lambda: _expect_false(
                "wrong_suite_liboqs_name",
                verify_fn(spec.oqs_mechanism, fx.public_key, fx.message, fx.signature),
            ),
        ),
        (
            "wrong_suite_unknown",
            lambda: _expect_false(
                "wrong_suite_unknown",
                verify_fn("slh-dsa-shake-256s", fx.public_key, fx.message, fx.signature),
            ),
        ),
        (
            "truncated_signature",
            lambda: _expect_false(
                "truncated_signature",
                verify_fn(fx.suite, fx.public_key, fx.message, fx.signature[:-1]),
            ),
        ),
        (
            "empty_signature",
            lambda: _expect_false(
                "empty_signature",
                verify_fn(fx.suite, fx.public_key, fx.message, b""),
            ),
        ),
        (
            "overlong_signature",
            lambda: _expect_false(
                "overlong_signature",
                verify_fn(fx.suite, fx.public_key, fx.message, fx.signature + b"\x00"),
            ),
        ),
        (
            "truncated_public_key",
            lambda: _expect_false(
                "truncated_public_key",
                verify_fn(fx.suite, fx.public_key[:-1], fx.message, fx.signature),
            ),
        ),
        (
            "overlong_public_key",
            lambda: _expect_false(
                "overlong_public_key",
                verify_fn(fx.suite, fx.public_key + b"\x00", fx.message, fx.signature),
            ),
        ),
    ]


@pytest.mark.crypto
def test_roundtrip_128f(kp_128f: KeyPair) -> None:
    spec = SIG_SUITES[SUITE_SLH_DSA_128F]
    assert len(kp_128f.public_key) == spec.public_key_len == 32
    assert len(kp_128f.secret_key) == spec.secret_key_len == 64

    for msg in (b"", b"short", b"x" * 4096):
        sig = sign(SUITE_SLH_DSA_128F, kp_128f.secret_key, msg)
        assert len(sig) == spec.signature_len == 17088
        assert verify(SUITE_SLH_DSA_128F, kp_128f.public_key, msg, sig) is True


@pytest.mark.crypto
@pytest.mark.slow
def test_roundtrip_128s(signed_128s: SignedFixture) -> None:
    spec = SIG_SUITES[SUITE_SLH_DSA_128S]
    assert len(signed_128s.public_key) == spec.public_key_len == 32
    assert len(signed_128s.secret_key) == spec.secret_key_len == 64
    assert len(signed_128s.signature) == spec.signature_len == 7856
    assert (
        verify(
            SUITE_SLH_DSA_128S,
            signed_128s.public_key,
            signed_128s.message,
            signed_128s.signature,
        )
        is True
    )
    assert (
        _verify_with_context(
            SUITE_SLH_DSA_128S,
            signed_128s.public_key,
            signed_128s.message,
            signed_128s.signature,
            SIGNING_CONTEXT,
        )
        is True
    )


@pytest.mark.crypto
def test_hedged_signing_is_randomized_128f(kp_128f: KeyPair) -> None:
    msg = b"identical-message-hedged"
    sig1 = sign(SUITE_SLH_DSA_128F, kp_128f.secret_key, msg)
    sig2 = sign(SUITE_SLH_DSA_128F, kp_128f.secret_key, msg)
    assert sig1 != sig2
    assert verify(SUITE_SLH_DSA_128F, kp_128f.public_key, msg, sig1) is True
    assert verify(SUITE_SLH_DSA_128F, kp_128f.public_key, msg, sig2) is True


@pytest.mark.crypto
def test_tamper_all_paths_128f(signed_128f: SignedFixture) -> None:
    assert verify(
        signed_128f.suite,
        signed_128f.public_key,
        signed_128f.message,
        signed_128f.signature,
    )
    for _name, check in _tamper_checks(signed_128f, verify, _verify_with_context):
        check()


@pytest.mark.crypto
@pytest.mark.slow
def test_tamper_all_paths_128s(signed_128s: SignedFixture) -> None:
    assert verify(
        signed_128s.suite,
        signed_128s.public_key,
        signed_128s.message,
        signed_128s.signature,
    )
    for _name, check in _tamper_checks(signed_128s, verify, _verify_with_context):
        check()


@pytest.mark.crypto
def test_meta_tamper_tests_fail_against_planted_always_true_verifier(
    signed_128f: SignedFixture,
) -> None:
    """Prove every single tamper check has teeth against an always-true verifier."""

    def always_true_verify(
        _suite: str,
        _pk: bytes,
        _msg: bytes,
        _sig: bytes,
    ) -> bool:
        return True

    def always_true_verify_ctx(
        _suite: str,
        _pk: bytes,
        _msg: bytes,
        _sig: bytes,
        _ctx: bytes,
    ) -> bool:
        return True

    checks = _tamper_checks(signed_128f, always_true_verify, always_true_verify_ctx)
    assert len(checks) >= 15
    for name, check in checks:
        with pytest.raises(AssertionError, match="unexpectedly accepted"):
            check()
        # Sanity check: name is non-empty for diagnostics.
        assert name


@pytest.mark.unit
def test_malformed_and_wrong_length_rejected_before_liboqs(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Truncated, over-long, unknown-suite, and non-bytes inputs must never reach liboqs."""

    def forbid_oqs(*_args: object, **_kwargs: object) -> object:
        raise AssertionError("liboqs.Signature must not be called for invalid inputs")

    monkeypatch.setattr(pq_public.oqs, "Signature", forbid_oqs)

    for suite_id, spec in SIG_SUITES.items():
        good_pk = b"\x01" * spec.public_key_len
        good_sig = b"\x02" * spec.signature_len
        good_msg = b"payload"

        # Truncated and over-long signatures
        assert verify(suite_id, good_pk, good_msg, good_sig[:-1]) is False
        assert verify(suite_id, good_pk, good_msg, b"") is False
        assert verify(suite_id, good_pk, good_msg, good_sig + b"\x00") is False

        # Truncated and over-long public keys
        assert verify(suite_id, good_pk[:-1], good_msg, good_sig) is False
        assert verify(suite_id, b"", good_msg, good_sig) is False
        assert verify(suite_id, good_pk + b"\x00", good_msg, good_sig) is False

        # Over-long context (> 255 bytes per FIPS 205)
        assert (
            _verify_with_context(
                suite_id,
                good_pk,
                good_msg,
                good_sig,
                b"c" * (MAX_CONTEXT_LENGTH + 1),
            )
            is False
        )

        # Malformed non-bytes types must return False and never raise
        assert verify(suite_id, None, good_msg, good_sig) is False  # type: ignore[arg-type]
        assert verify(suite_id, good_pk, "not-bytes", good_sig) is False  # type: ignore[arg-type]
        assert verify(suite_id, good_pk, good_msg, bytearray(good_sig)) is False  # type: ignore[arg-type]
        assert _verify_with_context(suite_id, good_pk, good_msg, good_sig, "str-ctx") is False  # type: ignore[arg-type]

    # Unknown and non-str suites
    assert verify("unknown-suite", b"\x01" * 32, b"m", b"\x02" * 7856) is False
    assert verify("SLH_DSA_PURE_SHAKE_128F", b"\x01" * 32, b"m", b"\x02" * 17088) is False
    assert verify(123, b"\x01" * 32, b"m", b"\x02" * 7856) is False  # type: ignore[arg-type]


@pytest.mark.crypto
def test_signature_counter_tracks_128f_independently(kp_128f: KeyPair) -> None:
    before_all = get_sign_counts()
    before_128f = get_sign_count(SUITE_SLH_DSA_128F)
    before_128s = get_sign_count(SUITE_SLH_DSA_128S)
    assert before_all[SUITE_SLH_DSA_128F] == before_128f
    assert before_all[SUITE_SLH_DSA_128S] == before_128s

    sign(SUITE_SLH_DSA_128F, kp_128f.secret_key, b"count-me")

    assert get_sign_count(SUITE_SLH_DSA_128F) == before_128f + 1
    assert get_sign_count(SUITE_SLH_DSA_128S) == before_128s

    # Reset works cleanly and returns a defensive copy on read.
    reset_sign_counts()
    snapshot = get_sign_counts()
    assert snapshot == {SUITE_SLH_DSA_128S: 0, SUITE_SLH_DSA_128F: 0}
    snapshot[SUITE_SLH_DSA_128F] = 999
    assert get_sign_count(SUITE_SLH_DSA_128F) == 0


@pytest.mark.crypto
@pytest.mark.slow
def test_signature_counter_tracks_128s(kp_128s: KeyPair) -> None:
    before_128s = get_sign_count(SUITE_SLH_DSA_128S)
    before_128f = get_sign_count(SUITE_SLH_DSA_128F)
    sig = sign(SUITE_SLH_DSA_128S, kp_128s.secret_key, b"count-128s")
    assert verify(SUITE_SLH_DSA_128S, kp_128s.public_key, b"count-128s", sig) is True
    assert get_sign_count(SUITE_SLH_DSA_128S) == before_128s + 1
    assert get_sign_count(SUITE_SLH_DSA_128F) == before_128f


@pytest.mark.unit
def test_sign_rejects_invalid_inputs() -> None:
    with pytest.raises(UnknownSuiteError):
        sign("bogus-suite", b"\x00" * 64, b"msg")
    with pytest.raises(InvalidKeyLengthError):
        sign(SUITE_SLH_DSA_128F, b"\x00" * 63, b"msg")
    with pytest.raises(InvalidKeyLengthError):
        sign(SUITE_SLH_DSA_128F, b"\x00" * 65, b"msg")
    with pytest.raises(TypeError):
        sign(SUITE_SLH_DSA_128F, b"\x00" * 64, "not-bytes")  # type: ignore[arg-type]
    with pytest.raises(UnknownSuiteError):
        get_sign_count("bogus-suite")

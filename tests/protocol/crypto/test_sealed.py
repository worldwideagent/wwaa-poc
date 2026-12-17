"""Round-trip, tamper, pre-check, and meta-tests for FrodoKEM and sealed delivery boxes."""

from __future__ import annotations

from collections.abc import Callable

import pytest
from wwaa_core.crypto_pq import (
    KEM_SUITES,
    SUITE_FRODOKEM_640_SHAKE,
    InvalidInputLengthError,
    InvalidKeyLengthError,
    SealedBoxError,
    UnknownSuiteError,
)
from wwaa_core.crypto_pq import public as pq_public
from wwaa_core.crypto_pq.public import kem_encapsulate
from wwaa_core.crypto_pq.sealed import (
    MAX_DOMAIN_TAG_LEN,
    SealedBox,
    open_with_shared_secret,
    seal,
)
from wwaa_core.crypto_pq.secret import KeyPair, kem_decapsulate

TAG = b"wwaa-poc/v1/sealed.kdf"
BINDING = b'{"operation_id":"op-1","policy_epoch":"1","term_cid":"s512:00"}'


def _flip_bit(data: bytes, index: int, bit: int = 0x01) -> bytes:
    buf = bytearray(data)
    buf[index] ^= bit
    return bytes(buf)


OpenFn = Callable[[SealedBox, bytes, bytes, bytes], bytes]


def _sealed_tamper_checks(
    box: SealedBox,
    valid_ss: bytes,
    kem_sk: bytes,
    open_fn: OpenFn,
) -> list[tuple[str, Callable[[], None]]]:
    """Named assertions covering ciphertext, tag, binding, and KEM-ciphertext tampering."""
    tampered_kem_ct = _flip_bit(box.kem_ciphertext, len(box.kem_ciphertext) // 2)
    tampered_kem_box = SealedBox(
        suite=box.suite,
        kem_ciphertext=tampered_kem_ct,
        aead_ciphertext=box.aead_ciphertext,
    )
    # FrodoKEM implicit rejection produces a pseudorandom secret for tampered_kem_ct.
    implicit_reject_ss = kem_decapsulate(SUITE_FRODOKEM_640_SHAKE, kem_sk, tampered_kem_ct)

    def _expect_fail(label: str, fn: Callable[[], bytes]) -> None:
        try:
            fn()
        except SealedBoxError as exc:
            assert "sealed box authentication failed" in str(exc)
            return
        raise AssertionError(f"sealed tamper case {label!r} was unexpectedly accepted")

    return [
        (
            "tampered_aead_body",
            lambda: _expect_fail(
                "tampered_aead_body",
                lambda: open_fn(
                    SealedBox(box.suite, box.kem_ciphertext, _flip_bit(box.aead_ciphertext, 0)),
                    valid_ss,
                    TAG,
                    BINDING,
                ),
            ),
        ),
        (
            "tampered_aead_tag_tail",
            lambda: _expect_fail(
                "tampered_aead_tag_tail",
                lambda: open_fn(
                    SealedBox(box.suite, box.kem_ciphertext, _flip_bit(box.aead_ciphertext, -1)),
                    valid_ss,
                    TAG,
                    BINDING,
                ),
            ),
        ),
        (
            "truncated_aead_ciphertext",
            lambda: _expect_fail(
                "truncated_aead_ciphertext",
                lambda: open_fn(
                    SealedBox(box.suite, box.kem_ciphertext, box.aead_ciphertext[:-1]),
                    valid_ss,
                    TAG,
                    BINDING,
                ),
            ),
        ),
        (
            "short_aead_ciphertext",
            lambda: _expect_fail(
                "short_aead_ciphertext",
                lambda: open_fn(
                    SealedBox(box.suite, box.kem_ciphertext, b"\x00" * 15),
                    valid_ss,
                    TAG,
                    BINDING,
                ),
            ),
        ),
        (
            "extended_aead_ciphertext",
            lambda: _expect_fail(
                "extended_aead_ciphertext",
                lambda: open_fn(
                    SealedBox(box.suite, box.kem_ciphertext, box.aead_ciphertext + b"\x00"),
                    valid_ss,
                    TAG,
                    BINDING,
                ),
            ),
        ),
        (
            "wrong_tag",
            lambda: _expect_fail(
                "wrong_tag",
                lambda: open_fn(box, valid_ss, b"wwaa-poc/v1/other.kdf", BINDING),
            ),
        ),
        (
            "empty_tag",
            lambda: _expect_fail(
                "empty_tag",
                lambda: open_fn(box, valid_ss, b"", BINDING),
            ),
        ),
        (
            "overlong_tag",
            lambda: _expect_fail(
                "overlong_tag",
                lambda: open_fn(box, valid_ss, b"t" * (MAX_DOMAIN_TAG_LEN + 1), BINDING),
            ),
        ),
        (
            "wrong_binding_flipped",
            lambda: _expect_fail(
                "wrong_binding_flipped",
                lambda: open_fn(box, valid_ss, TAG, _flip_bit(BINDING, 0)),
            ),
        ),
        (
            "wrong_binding_empty",
            lambda: _expect_fail(
                "wrong_binding_empty",
                lambda: open_fn(box, valid_ss, TAG, b""),
            ),
        ),
        (
            "tampered_kem_ct_with_redecapsulated_ss",
            lambda: _expect_fail(
                "tampered_kem_ct_with_redecapsulated_ss",
                lambda: open_fn(tampered_kem_box, implicit_reject_ss, TAG, BINDING),
            ),
        ),
        (
            "tampered_kem_ct_even_with_original_ss",
            lambda: _expect_fail(
                "tampered_kem_ct_even_with_original_ss",
                lambda: open_fn(tampered_kem_box, valid_ss, TAG, BINDING),
            ),
        ),
        (
            "truncated_kem_ct",
            lambda: _expect_fail(
                "truncated_kem_ct",
                lambda: open_fn(
                    SealedBox(box.suite, box.kem_ciphertext[:-1], box.aead_ciphertext),
                    valid_ss,
                    TAG,
                    BINDING,
                ),
            ),
        ),
        (
            "wrong_shared_secret",
            lambda: _expect_fail(
                "wrong_shared_secret",
                lambda: open_fn(box, _flip_bit(valid_ss, 0), TAG, BINDING),
            ),
        ),
        (
            "wrong_shared_secret_length",
            lambda: _expect_fail(
                "wrong_shared_secret_length",
                lambda: open_fn(box, valid_ss[:-1], TAG, BINDING),
            ),
        ),
        (
            "wrong_box_suite",
            lambda: _expect_fail(
                "wrong_box_suite",
                lambda: open_fn(
                    SealedBox("unknown-kem", box.kem_ciphertext, box.aead_ciphertext),
                    valid_ss,
                    TAG,
                    BINDING,
                ),
            ),
        ),
    ]


@pytest.mark.crypto
def test_frodokem_roundtrip_and_exact_sizes(kem_kp: KeyPair) -> None:
    spec = KEM_SUITES[SUITE_FRODOKEM_640_SHAKE]
    assert len(kem_kp.public_key) == spec.public_key_len == 9616
    assert len(kem_kp.secret_key) == spec.secret_key_len == 19888

    ct1, ss1_sender = kem_encapsulate(SUITE_FRODOKEM_640_SHAKE, kem_kp.public_key)
    ct2, ss2_sender = kem_encapsulate(SUITE_FRODOKEM_640_SHAKE, kem_kp.public_key)

    assert len(ct1) == spec.ciphertext_len == 9752
    assert len(ss1_sender) == spec.shared_secret_len == 16
    assert ct1 != ct2
    assert ss1_sender != ss2_sender

    ss1_receiver = kem_decapsulate(SUITE_FRODOKEM_640_SHAKE, kem_kp.secret_key, ct1)
    ss2_receiver = kem_decapsulate(SUITE_FRODOKEM_640_SHAKE, kem_kp.secret_key, ct2)
    assert ss1_receiver == ss1_sender
    assert ss2_receiver == ss2_sender


@pytest.mark.crypto
def test_sealed_box_roundtrip_and_fresh_encapsulation(kem_kp: KeyPair) -> None:
    for plaintext, binding in (
        (b"secret-code-4821", BINDING),
        (b"", BINDING),
        (b"payload-with-empty-binding", b""),
        (bytes(range(256)), BINDING),
    ):
        box = seal(kem_kp.public_key, plaintext, TAG, binding)
        assert box.suite == SUITE_FRODOKEM_640_SHAKE
        assert len(box.kem_ciphertext) == 9752
        assert len(box.aead_ciphertext) == len(plaintext) + 16

        ss = kem_decapsulate(box.suite, kem_kp.secret_key, box.kem_ciphertext)
        opened = open_with_shared_secret(box, ss, TAG, binding)
        assert opened == plaintext

    # Two seal calls with identical inputs produce distinct KEM & AEAD ciphertexts.
    box_a = seal(kem_kp.public_key, b"same", TAG, BINDING)
    box_b = seal(kem_kp.public_key, b"same", TAG, BINDING)
    assert box_a.kem_ciphertext != box_b.kem_ciphertext
    assert box_a.aead_ciphertext != box_b.aead_ciphertext


@pytest.mark.crypto
def test_sealed_box_tamper_all_paths(kem_kp: KeyPair) -> None:
    plaintext = b"confidential-payload-bytes"
    box = seal(kem_kp.public_key, plaintext, TAG, BINDING)
    valid_ss = kem_decapsulate(box.suite, kem_kp.secret_key, box.kem_ciphertext)
    assert open_with_shared_secret(box, valid_ss, TAG, BINDING) == plaintext

    for _name, check in _sealed_tamper_checks(
        box,
        valid_ss,
        kem_kp.secret_key,
        open_with_shared_secret,
    ):
        check()


@pytest.mark.crypto
def test_meta_sealed_tamper_tests_fail_against_planted_always_ok_opener(
    kem_kp: KeyPair,
) -> None:
    """Prove every sealed-box tamper assertion fails against a planted broken opener."""
    plaintext = b"confidential-payload-bytes"
    box = seal(kem_kp.public_key, plaintext, TAG, BINDING)
    valid_ss = kem_decapsulate(box.suite, kem_kp.secret_key, box.kem_ciphertext)

    def broken_open(
        _box: SealedBox,
        _ss: bytes,
        _tag: bytes,
        _binding: bytes,
    ) -> bytes:
        return plaintext

    checks = _sealed_tamper_checks(box, valid_ss, kem_kp.secret_key, broken_open)
    assert len(checks) >= 12
    for _name, check in checks:
        with pytest.raises(AssertionError, match="unexpectedly accepted"):
            check()


@pytest.mark.unit
def test_kem_invalid_lengths_rejected_before_liboqs(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def forbid_kem(*_args: object, **_kwargs: object) -> object:
        raise AssertionError("liboqs.KeyEncapsulation must not be called for invalid inputs")

    monkeypatch.setattr(pq_public.oqs, "KeyEncapsulation", forbid_kem)

    spec = KEM_SUITES[SUITE_FRODOKEM_640_SHAKE]
    with pytest.raises(UnknownSuiteError):
        kem_encapsulate("eFrodoKEM-640-SHAKE", b"\x00" * spec.public_key_len)
    with pytest.raises(InvalidKeyLengthError):
        kem_encapsulate(SUITE_FRODOKEM_640_SHAKE, b"\x00" * (spec.public_key_len - 1))
    with pytest.raises(InvalidKeyLengthError):
        kem_encapsulate(SUITE_FRODOKEM_640_SHAKE, b"\x00" * (spec.public_key_len + 1))

    with pytest.raises(UnknownSuiteError):
        kem_decapsulate("bogus", b"\x00" * spec.secret_key_len, b"\x00" * spec.ciphertext_len)
    with pytest.raises(InvalidKeyLengthError):
        kem_decapsulate(SUITE_FRODOKEM_640_SHAKE, b"\x00" * 10, b"\x00" * spec.ciphertext_len)
    with pytest.raises(InvalidInputLengthError):
        kem_decapsulate(SUITE_FRODOKEM_640_SHAKE, b"\x00" * spec.secret_key_len, b"\x00" * 9720)

    with pytest.raises(InvalidInputLengthError):
        seal(b"\x00" * spec.public_key_len, b"x", b"", BINDING)
    with pytest.raises(InvalidInputLengthError):
        seal(b"\x00" * spec.public_key_len, b"x", b"t" * (MAX_DOMAIN_TAG_LEN + 1), BINDING)

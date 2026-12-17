"""Tests for wwaa_verify2.digest (SHAKE256-512 tagged digests and s512 encoding)."""

from __future__ import annotations

from typing import Any

import pytest
from wwaa_verify2 import digest


@pytest.mark.kat
def test_shake256_fips202_vectors(digest_vectors: dict[str, Any]) -> None:
    assert digest_vectors["format"] == "wwaa-poc.digest-vectors/1"
    cases = digest_vectors["shake256_cases"]
    assert any(c["origin"] == "fips202" for c in cases)

    for case in cases:
        got = digest.shake256(bytes.fromhex(case["input_hex"]), case["output_len"])
        assert got.hex() == case["expected_hex"], f"mismatch in {case['id']}"


@pytest.mark.kat
def test_tagged_digest_vectors(digest_vectors: dict[str, Any]) -> None:
    seen: dict[str, bytes] = {}
    for case in digest_vectors["tagged_cases"]:
        raw = digest.H(case["tag"], bytes.fromhex(case["input_hex"]))
        assert len(raw) == digest.DIGEST_LEN
        assert raw.hex() == case["expected_hex"], f"mismatch in {case['id']}"

        text = digest.format_digest(raw)
        assert text == case["expected_text"]
        assert digest.tagged_digest_text(case["tag"], bytes.fromhex(case["input_hex"])) == text
        assert digest.parse_digest(text) == raw
        assert digest.digest_equal(raw, text)
        seen[case["id"]] = raw

    # Length-prefixed tag framing prevents concatenation ambiguity.
    assert seen["tag-domain-sep-a"] != seen["tag-domain-sep-b"]


@pytest.mark.kat
def test_invalid_s512_text_vectors(digest_vectors: dict[str, Any]) -> None:
    for case in digest_vectors["invalid_text_cases"]:
        with pytest.raises(digest.DigestError):
            digest.parse_digest(case["text"])


@pytest.mark.unit
def test_digest_tag_and_input_validation() -> None:
    # Tags shorter than 2 bytes could collide with Merkle 0x00 / 0x01 prefixes.
    with pytest.raises(digest.DigestError):
        digest.tagged_digest("", b"payload")
    with pytest.raises(digest.DigestError):
        digest.tagged_digest("x", b"payload")
    with pytest.raises(digest.DigestError):
        digest.tagged_digest("a" * 256, b"payload")
    with pytest.raises(digest.DigestError):
        digest.tagged_digest("non-ascii-\u00e9", b"payload")

    # Max valid tag length (255 bytes) works.
    d255 = digest.tagged_digest("t" * 255, b"ok")
    assert len(d255) == 64

    # Bytes tag produces the same digest as str tag.
    assert digest.tagged_digest(b"wwaa-poc/v1/terms", b"abc") == digest.tagged_digest(
        "wwaa-poc/v1/terms", b"abc"
    )

    # Wrong raw length rejected by format_digest / digest_equal.
    with pytest.raises(digest.DigestError):
        digest.format_digest(b"\x00" * 32)
    with pytest.raises(digest.DigestError):
        digest.digest_equal(b"\x00" * 32, b"\x00" * 32)

    # Distinct digests are not equal.
    a = digest.tagged_digest("wwaa-poc/v1/terms", b"a")
    b = digest.tagged_digest("wwaa-poc/v1/terms", b"b")
    assert not digest.digest_equal(a, b)

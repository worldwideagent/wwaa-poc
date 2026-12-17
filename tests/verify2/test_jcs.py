"""Tests for wwaa_verify2.jcs (RFC 8785 integer-only canonical JSON)."""

from __future__ import annotations

import json
from typing import Any

import pytest
from wwaa_verify2 import jcs


@pytest.mark.kat
def test_jcs_valid_vectors(jcs_vectors: dict[str, Any]) -> None:
    assert jcs_vectors["format"] == "wwaa-poc.jcs-vectors/1"
    valid_cases = jcs_vectors["valid_cases"]
    assert len(valid_cases) >= 5
    assert any(c["origin"] == "rfc8785" for c in valid_cases)

    for case in valid_cases:
        parsed = jcs.loads_strict(case["input_json"])
        canon = jcs.canonicalize(parsed)
        expected = bytes.fromhex(case["expected_canonical_hex"])
        assert canon == expected, f"mismatch in {case['id']}"
        assert canon.decode("utf-8") == case["expected_canonical_utf8"]
        assert jcs.is_canonical(canon)
        assert jcs.verify_canonical(canon) == parsed


@pytest.mark.kat
def test_jcs_invalid_vectors(jcs_vectors: dict[str, Any]) -> None:
    invalid_cases = jcs_vectors["invalid_cases"]
    assert len(invalid_cases) >= 10

    for case in invalid_cases:
        raw = bytes.fromhex(case["input_hex"])
        with pytest.raises(jcs.JCSError):
            jcs.loads_strict(raw, require_canonical=case["require_canonical"])
        if case["require_canonical"]:
            assert not jcs.is_canonical(raw)


@pytest.mark.unit
def test_utf16_key_order_differs_from_codepoint_order() -> None:
    # RFC 8785 §3.2.3: U+1F600 encodes as surrogate pair 0xD83D 0xDE00 in UTF-16,
    # which sorts BEFORE U+FB33 (0xFB33), opposite to Python str / code-point order.
    obj = {"\ufb33": "bmp-high", "\U0001f600": "astral-emoji"}
    canon = jcs.canonicalize(obj)
    assert canon == '{"\U0001f600":"astral-emoji","\ufb33":"bmp-high"}'.encode()

    # Confirm naive json.dumps(sort_keys=True) gets this wrong, proving the test has teeth.
    naive = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    assert naive != canon
    assert not jcs.is_canonical(naive)


@pytest.mark.unit
def test_serializer_rejects_floats_bad_ints_surrogates_and_types() -> None:
    with pytest.raises(jcs.JCSFloatError):
        jcs.canonicalize({"x": 1.5})
    with pytest.raises(jcs.JCSFloatError):
        jcs.canonicalize({"x": 0.0})
    with pytest.raises(jcs.JCSError):
        jcs.canonicalize({"x": jcs.MAX_SAFE_INT + 1})
    with pytest.raises(jcs.JCSError):
        jcs.canonicalize({"x": jcs.MIN_SAFE_INT - 1})
    with pytest.raises(jcs.JCSError):
        jcs.canonicalize({"s": "\ud800"})
    with pytest.raises(jcs.JCSError):
        jcs.canonicalize({"\udc00": 1})
    with pytest.raises(jcs.JCSError):
        jcs.canonicalize((1, 2))
    with pytest.raises(jcs.JCSError):
        jcs.canonicalize({1: "non-str-key"})
    with pytest.raises(jcs.JCSError):
        jcs.canonicalize(b"raw-bytes")


@pytest.mark.unit
def test_parser_depth_size_nfc_and_edge_cases() -> None:
    # Depth limit enforcement.
    deep = "[" * 70 + "]" * 70
    with pytest.raises(jcs.JCSParseError):
        jcs.loads_strict(deep, max_depth=64)

    # Size limit enforcement.
    with pytest.raises(jcs.JCSParseError):
        jcs.loads_strict(b'{"a":"0123456789"}', max_bytes=8)

    # Trailing tokens, trailing commas, NaN/Infinity, empty input.
    for bad in (
        b"",
        b"   ",
        b'{"a":1,}',
        b"[1,]",
        b'{"a":1}{"b":2}',
        b"NaN",
        b"Infinity",
        b"-Infinity",
        b"+1",
        b"-",
        b'"unterminated',
        b'{"a":"\\x20"}',
        b'{"a":"\\ud800\\u0041"}',
    ):
        with pytest.raises(jcs.JCSParseError):
            jcs.loads_strict(bad)

    # Optional NFC check rejects decomposed NFD string when enabled.
    nfd_e_acute = "e\u0301"
    nfc_e_acute = "\u00e9"
    assert jcs.loads_strict(f'"{nfd_e_acute}"') == nfd_e_acute
    with pytest.raises(jcs.JCSParseError):
        jcs.loads_strict(f'"{nfd_e_acute}"', require_nfc=True)
    assert jcs.loads_strict(f'"{nfc_e_acute}"', require_nfc=True) == nfc_e_acute

    # Non-bytes rejected by verify_canonical; is_canonical returns False.
    with pytest.raises(TypeError):
        jcs.verify_canonical('{"a":1}')  # type: ignore[arg-type]
    assert not jcs.is_canonical('{"a":1}')  # type: ignore[arg-type]

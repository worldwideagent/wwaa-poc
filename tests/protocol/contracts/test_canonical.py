"""Strict canonical JSON: integer numbers, untouched strings, canonical bytes on demand."""

from __future__ import annotations

import pytest
from wwaa_core.canonical import (
    MAX_FRAME_BODY,
    CanonicalError,
    FrameError,
    decode_frame,
    dumps,
    encode_frame,
    format_amount,
    format_hex,
    format_index,
    loads_strict,
    parse_amount,
    parse_hex,
    parse_index,
)

pytestmark = pytest.mark.unit


def test_dumps_sorts_and_rejects_floats() -> None:
    assert dumps({"b": 1, "a": 2}) == b'{"a":2,"b":1}'
    with pytest.raises(CanonicalError):
        dumps({"n": 1.0})
    with pytest.raises(CanonicalError):
        dumps({"n": 1.5})
    with pytest.raises(CanonicalError):
        dumps(2**53)
    assert dumps(2**53 - 1) == b"9007199254740991"


def test_loads_rejects_non_integers_and_duplicates() -> None:
    assert loads_strict(b'{"a":1,"b":2}') == {"a": 1, "b": 2}
    for raw in (b"1.0", b"1e2", b"01", b"-01", b"NaN", b"Infinity", b'{"a":NaN}'):
        with pytest.raises(CanonicalError):
            loads_strict(raw)
    with pytest.raises(CanonicalError):
        loads_strict(b'{"a":1,"a":2}')


def test_loads_rejects_bad_text() -> None:
    with pytest.raises(CanonicalError):
        loads_strict(b"\xff")
    with pytest.raises(CanonicalError):
        loads_strict(b'"\\uD800"')
    assert loads_strict(b'"\\uD83D\\uDE00"') == "\U0001f600"
    # A combining mark is not rewritten to a precomposed character.
    assert loads_strict(b'"e\\u0301"') == "e\u0301"
    assert dumps("e\u0301") == b'"' + "e\u0301".encode() + b'"'
    assert loads_strict(b'"\\ufb33"') == "\ufb33"
    assert dumps("\ufb33") == b'"' + "\ufb33".encode() + b'"'
    with pytest.raises(CanonicalError):
        loads_strict(b"\xef\xbb\xbf{}")
    with pytest.raises(CanonicalError):
        loads_strict(b'"\x01"')


def test_lenient_negative_zero_becomes_zero() -> None:
    assert loads_strict(b"-0") == 0
    assert dumps(loads_strict(b"-0")) == b"0"
    assert loads_strict(b'{"neg_zero":-0}') == {"neg_zero": 0}
    assert dumps(loads_strict(b'{"neg_zero":-0}')) == b'{"neg_zero":0}'


def test_strict_rejects_negative_zero() -> None:
    with pytest.raises(CanonicalError):
        loads_strict(b"-0", reject_noncanonical=True)
    with pytest.raises(CanonicalError):
        loads_strict(b'{"a":-0}', reject_noncanonical=True)
    assert loads_strict(b"0", reject_noncanonical=True) == 0
    assert loads_strict(b'{"a":0}', reject_noncanonical=True) == {"a": 0}


def test_rfc8785_section_3_2_3_sorting_example() -> None:
    # RFC 8785 section 3.2.3. U+1F600 sorts before U+FB33 by UTF-16 code unit.
    raw = (
        b"{\n"
        b'  "\\u20ac": "Euro Sign",\n'
        b'  "\\r": "Carriage Return",\n'
        b'  "1": "One",\n'
        b'  "\\u0080": "Control",\n'
        b'  "\\ufb33": "Hebrew Letter Dalet With Dagesh",\n'
        b'  "\\ud83d\\ude00": "Emoji: Grinning Face"\n'
        b"}"
    )
    parsed = loads_strict(raw)
    assert parsed["\ufb33"] == "Hebrew Letter Dalet With Dagesh"
    assert parsed["\U0001f600"] == "Emoji: Grinning Face"
    expected = bytes.fromhex(
        "7b225c72223a2243617272696167652052657475726e222c2231223a224f6e65222c"
        "22c280223a22436f6e74726f6c222c22e282ac223a224575726f205369676e222c"
        "22f09f9880223a22456d6f6a693a204772696e6e696e672046616365222c"
        "22efacb3223a22486562726577204c65747465722044616c6574205769746820446167657368227d"
    )
    assert dumps(parsed) == expected
    assert loads_strict(expected, reject_noncanonical=True) == parsed


def test_reject_noncanonical_compares_bytes() -> None:
    raw = b'{"b":1,"a":2}'
    assert loads_strict(raw) == {"a": 2, "b": 1}
    with pytest.raises(CanonicalError):
        loads_strict(raw, reject_noncanonical=True)
    with pytest.raises(CanonicalError):
        loads_strict(b'{"a": 1}', reject_noncanonical=True)
    canonical = dumps({"a": 1})
    assert loads_strict(canonical, reject_noncanonical=True) == {"a": 1}


def test_amounts_indices_and_hex() -> None:
    assert parse_amount("0") == 0
    assert parse_amount("10") == 10
    assert format_amount(10) == "10"
    assert format_index(0) == "0"
    for bad in ("01", "-1", "1.0", "", "00", "1" * 21):
        with pytest.raises(CanonicalError):
            parse_amount(bad)
        with pytest.raises(CanonicalError):
            parse_index(bad)
    assert parse_hex("00ff") == b"\x00\xff"
    assert format_hex(b"\x00\xff") == "00ff"
    for bad in ("", "0", "AA", "abc"):
        with pytest.raises(CanonicalError):
            parse_hex(bad)


def test_frames_are_length_prefixed_canonical_json() -> None:
    frame = encode_frame({"b": 1, "a": 2})
    value, consumed = decode_frame(frame + b"tail")
    assert value == {"a": 2, "b": 1}
    assert consumed == len(frame)
    with pytest.raises(FrameError):
        decode_frame((MAX_FRAME_BODY + 1).to_bytes(4, "big"))
    with pytest.raises(FrameError):
        decode_frame(b"\x00\x00\x00\x0a{}")
    body = b'{"b":1,"a":2}'
    with pytest.raises(CanonicalError):
        decode_frame(len(body).to_bytes(4, "big") + body)
    with pytest.raises(FrameError):
        encode_frame({"k": "a" * MAX_FRAME_BODY})

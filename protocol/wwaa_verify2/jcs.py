"""RFC 8785 JSON Canonicalization Scheme (JCS) serializer and strict integer-only parser.

Implements the integer-only JCS profile used by wwaa-poc:
- Serialisation follows RFC 8785 §3.2 (UTF-8, minimal escaping with lowercase
  \\u00xx for control characters, object keys sorted by UTF-16 code units).
- Numbers are restricted to exact IEEE-754 safe integers in [-(2^53 - 1), 2^53 - 1];
  floats and exponents are rejected on both input and output (large integers such
  as monetary micro-units and Q64.64 indices travel as base-10 integer strings).
- Strict parsing rejects duplicate object keys, invalid UTF-8, UTF-8 BOM, lone
  surrogates, unescaped control characters, floats/exponents, trailing tokens,
  and excessive input size or nesting depth.

Spec reference: RFC 8785 (2020-06), RFC 8259 (2017-12); WWAA v5.3 p. 93 notes
that canonical JSON must follow RFC 8785 rather than default Python json.dumps.
PoC simplification: only integer numbers are accepted (no ES6 float formatting).
"""

from __future__ import annotations

import unicodedata
from typing import Any

MAX_SAFE_INT: int = (1 << 53) - 1
MIN_SAFE_INT: int = -MAX_SAFE_INT
DEFAULT_MAX_BYTES: int = 16 * 1024 * 1024  # 16 MiB
DEFAULT_MAX_DEPTH: int = 64

_WHITESPACE = frozenset(" \t\r\n")
_HEX_DIGITS = frozenset("0123456789abcdefABCDEF")
_SIMPLE_ESCAPES: dict[str, str] = {
    '"': '"',
    "\\": "\\",
    "/": "/",
    "b": "\b",
    "f": "\f",
    "n": "\n",
    "r": "\r",
    "t": "\t",
}
_ENCODE_ESCAPES: dict[int, str] = {
    0x08: "\\b",
    0x09: "\\t",
    0x0A: "\\n",
    0x0C: "\\f",
    0x0D: "\\r",
    0x22: '\\"',
    0x5C: "\\\\",
}


class JCSError(ValueError):
    """Base error for JCS serialization and strict parsing failures."""


class JCSParseError(JCSError):
    """Raised when JSON input violates strict RFC 8259 / integer-only rules."""


class JCSFloatError(JCSParseError):
    """Raised when a floating-point or exponent-notation number is encountered."""


class JCSNonCanonicalError(JCSError):
    """Raised when valid input bytes are not already in RFC 8785 canonical form."""


def _check_string_valid(value: str, *, require_nfc: bool = False) -> None:
    """Reject lone UTF-16 surrogates (and optionally non-NFC strings)."""
    for ch in value:
        cp = ord(ch)
        if 0xD800 <= cp <= 0xDFFF:
            raise JCSError(f"lone surrogate U+{cp:04X} is not allowed in JCS")
    if require_nfc and not unicodedata.is_normalized("NFC", value):
        raise JCSError("string is not in Unicode NFC normalization form")


def _encode_string(value: str, *, require_nfc: bool = False) -> str:
    """Serialize a Python str according to RFC 8785 §3.2.2.2."""
    _check_string_valid(value, require_nfc=require_nfc)
    out: list[str] = ['"']
    for ch in value:
        cp = ord(ch)
        esc = _ENCODE_ESCAPES.get(cp)
        if esc is not None:
            out.append(esc)
        elif cp < 0x20:
            # RFC 8785 §3.2.2.2 requires lowercase hex in \u00xx escapes.
            out.append(f"\\u{cp:04x}")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def _utf16_sort_key(key: str) -> bytes:
    """Return the UTF-16BE byte representation for RFC 8785 §3.2.3 key ordering.

    Unsigned byte comparison of UTF-16BE equals lexicographical ordering of
    unsigned 16-bit UTF-16 code units, matching RFC 8785 §3.2.3.
    """
    _check_string_valid(key)
    return key.encode("utf-16-be")


def _encode_value(
    value: Any,
    *,
    depth: int,
    max_depth: int,
    require_nfc: bool,
) -> str:
    if depth > max_depth:
        raise JCSError(f"maximum nesting depth ({max_depth}) exceeded")

    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        if value < MIN_SAFE_INT or value > MAX_SAFE_INT:
            raise JCSError(
                f"integer {value} outside IEEE-754 safe range [{MIN_SAFE_INT}, {MAX_SAFE_INT}]"
            )
        return str(value)
    if isinstance(value, float):
        raise JCSFloatError("floating-point numbers are forbidden in this integer-only JCS profile")
    if isinstance(value, str):
        return _encode_string(value, require_nfc=require_nfc)
    if isinstance(value, list):
        items = [
            _encode_value(item, depth=depth + 1, max_depth=max_depth, require_nfc=require_nfc)
            for item in value
        ]
        return "[" + ",".join(items) + "]"
    if isinstance(value, dict):
        keys: list[str] = []
        for k in value:
            if not isinstance(k, str):
                raise JCSError(f"object key must be str, got {type(k).__name__}")
            keys.append(k)
        # RFC 8785 §3.2.3: sort object properties by UTF-16 code units.
        keys.sort(key=_utf16_sort_key)
        members = [
            _encode_string(k, require_nfc=require_nfc)
            + ":"
            + _encode_value(value[k], depth=depth + 1, max_depth=max_depth, require_nfc=require_nfc)
            for k in keys
        ]
        return "{" + ",".join(members) + "}"

    raise JCSError(f"unsupported value type for JCS: {type(value).__name__}")


def canonicalize_str(
    value: Any,
    *,
    max_depth: int = DEFAULT_MAX_DEPTH,
    require_nfc: bool = False,
) -> str:
    """Serialize a JSON data structure into an RFC 8785 canonical string."""
    return _encode_value(value, depth=0, max_depth=max_depth, require_nfc=require_nfc)


def canonicalize(
    value: Any,
    *,
    max_depth: int = DEFAULT_MAX_DEPTH,
    require_nfc: bool = False,
) -> bytes:
    """Serialize a JSON data structure into RFC 8785 canonical UTF-8 bytes."""
    return canonicalize_str(value, max_depth=max_depth, require_nfc=require_nfc).encode("utf-8")


class _StrictParser:
    """Recursive-descent RFC 8259 parser enforcing integer-only and strict rules."""

    def __init__(self, text: str, *, max_depth: int, require_nfc: bool) -> None:
        self._text = text
        self._len = len(text)
        self._pos = 0
        self._max_depth = max_depth
        self._require_nfc = require_nfc

    def parse(self) -> Any:
        self._skip_ws()
        if self._pos >= self._len:
            raise JCSParseError("empty JSON input")
        value = self._parse_value(0)
        self._skip_ws()
        if self._pos != self._len:
            raise JCSParseError(f"unexpected trailing data at offset {self._pos}")
        return value

    def _skip_ws(self) -> None:
        text = self._text
        n = self._len
        pos = self._pos
        while pos < n and text[pos] in _WHITESPACE:
            pos += 1
        self._pos = pos

    def _parse_value(self, depth: int) -> Any:
        if depth > self._max_depth:
            raise JCSParseError(f"maximum nesting depth ({self._max_depth}) exceeded")
        if self._pos >= self._len:
            raise JCSParseError("unexpected end of input")

        ch = self._text[self._pos]
        if ch == "{":
            return self._parse_object(depth + 1)
        if ch == "[":
            return self._parse_array(depth + 1)
        if ch == '"':
            return self._parse_string()
        if ch == "t":
            return self._parse_literal("true", True)
        if ch == "f":
            return self._parse_literal("false", False)
        if ch == "n":
            return self._parse_literal("null", None)
        if ch == "-" or ("0" <= ch <= "9"):
            return self._parse_integer()
        raise JCSParseError(f"unexpected character {ch!r} at offset {self._pos}")

    def _parse_literal(self, literal: str, value: Any) -> Any:
        end = self._pos + len(literal)
        if self._text[self._pos : end] != literal:
            raise JCSParseError(f"invalid token at offset {self._pos}")
        self._pos = end
        return value

    def _parse_object(self, depth: int) -> dict[str, Any]:
        self._pos += 1  # consume '{'
        self._skip_ws()
        result: dict[str, Any] = {}
        if self._pos < self._len and self._text[self._pos] == "}":
            self._pos += 1
            return result

        while True:
            if self._pos >= self._len or self._text[self._pos] != '"':
                raise JCSParseError(f"expected object key string at offset {self._pos}")
            key = self._parse_string()
            if key in result:
                raise JCSParseError(f"duplicate object key: {key!r}")
            self._skip_ws()
            if self._pos >= self._len or self._text[self._pos] != ":":
                raise JCSParseError(f"expected ':' after object key at offset {self._pos}")
            self._pos += 1
            self._skip_ws()
            result[key] = self._parse_value(depth)
            self._skip_ws()
            if self._pos >= self._len:
                raise JCSParseError("unterminated object")
            ch = self._text[self._pos]
            if ch == "}":
                self._pos += 1
                return result
            if ch != ",":
                raise JCSParseError(f"expected ',' or '}}' in object at offset {self._pos}")
            self._pos += 1
            self._skip_ws()

    def _parse_array(self, depth: int) -> list[Any]:
        self._pos += 1  # consume '['
        self._skip_ws()
        result: list[Any] = []
        if self._pos < self._len and self._text[self._pos] == "]":
            self._pos += 1
            return result

        while True:
            result.append(self._parse_value(depth))
            self._skip_ws()
            if self._pos >= self._len:
                raise JCSParseError("unterminated array")
            ch = self._text[self._pos]
            if ch == "]":
                self._pos += 1
                return result
            if ch != ",":
                raise JCSParseError(f"expected ',' or ']' in array at offset {self._pos}")
            self._pos += 1
            self._skip_ws()

    def _read_hex4(self) -> int:
        if self._pos + 4 > self._len:
            raise JCSParseError("incomplete \\uXXXX escape")
        hex_part = self._text[self._pos : self._pos + 4]
        for ch in hex_part:
            if ch not in _HEX_DIGITS:
                raise JCSParseError(f"invalid hex digit {ch!r} in \\uXXXX escape")
        self._pos += 4
        return int(hex_part, 16)

    def _parse_string(self) -> str:
        self._pos += 1  # consume opening '"'
        out: list[str] = []
        text = self._text
        n = self._len
        while self._pos < n:
            ch = text[self._pos]
            if ch == '"':
                self._pos += 1
                result = "".join(out)
                if self._require_nfc and not unicodedata.is_normalized("NFC", result):
                    raise JCSParseError("string is not in Unicode NFC normalization form")
                return result
            if ch == "\\":
                self._pos += 1
                if self._pos >= n:
                    raise JCSParseError("unterminated escape sequence")
                esc = text[self._pos]
                self._pos += 1
                simple = _SIMPLE_ESCAPES.get(esc)
                if simple is not None:
                    out.append(simple)
                elif esc == "u":
                    code_unit = self._read_hex4()
                    if 0xD800 <= code_unit <= 0xDBFF:
                        # High surrogate: must be immediately followed by \uXXXX low surrogate.
                        if text[self._pos : self._pos + 2] != "\\u":
                            raise JCSParseError(
                                f"lone high surrogate \\u{code_unit:04x} without trailing low surrogate"
                            )
                        self._pos += 2
                        low = self._read_hex4()
                        if not (0xDC00 <= low <= 0xDFFF):
                            raise JCSParseError(
                                f"high surrogate \\u{code_unit:04x} followed by non-low surrogate \\u{low:04x}"
                            )
                        scalar = 0x10000 + ((code_unit - 0xD800) << 10) + (low - 0xDC00)
                        out.append(chr(scalar))
                    elif 0xDC00 <= code_unit <= 0xDFFF:
                        raise JCSParseError(f"lone low surrogate \\u{code_unit:04x}")
                    else:
                        out.append(chr(code_unit))
                else:
                    raise JCSParseError(f"invalid escape character {esc!r}")
            else:
                cp = ord(ch)
                if cp < 0x20:
                    raise JCSParseError(f"unescaped control character U+{cp:04X} in string")
                if 0xD800 <= cp <= 0xDFFF:
                    raise JCSParseError(f"raw lone surrogate U+{cp:04X} in string")
                out.append(ch)
                self._pos += 1

        raise JCSParseError("unterminated string")

    def _parse_integer(self) -> int:
        start = self._pos
        text = self._text
        n = self._len
        if text[self._pos] == "-":
            self._pos += 1
            if self._pos >= n or not ("0" <= text[self._pos] <= "9"):
                raise JCSParseError(f"invalid number at offset {start}")

        if text[self._pos] == "0":
            self._pos += 1
            if self._pos < n and "0" <= text[self._pos] <= "9":
                raise JCSParseError(f"leading zeros are forbidden in JSON at offset {start}")
        else:
            while self._pos < n and "0" <= text[self._pos] <= "9":
                self._pos += 1

        if self._pos < n and text[self._pos] in (".", "e", "E"):
            raise JCSFloatError(
                f"floats and exponents are forbidden in this integer-only profile (offset {start})"
            )

        token = text[start : self._pos]
        # Avoid quadratic decimal parsing on absurdly long digit sequences.
        if len(token) > 20:
            raise JCSParseError(
                f"integer literal out of safe range [{MIN_SAFE_INT}, {MAX_SAFE_INT}]"
            )
        value = int(token, 10)
        if value < MIN_SAFE_INT or value > MAX_SAFE_INT:
            raise JCSParseError(
                f"integer {value} outside IEEE-754 safe range [{MIN_SAFE_INT}, {MAX_SAFE_INT}]"
            )
        return value


def loads_strict(
    data: bytes | str,
    *,
    require_canonical: bool = False,
    max_bytes: int = DEFAULT_MAX_BYTES,
    max_depth: int = DEFAULT_MAX_DEPTH,
    require_nfc: bool = False,
) -> Any:
    """Strictly parse JSON bytes or text under the integer-only JCS profile.

    Rejects invalid UTF-8, UTF-8 BOM, lone surrogates, duplicate keys, floats,
    exponents, out-of-range integers, and excessive size or depth.
    When ``require_canonical=True``, also verifies that the exact input bytes
    equal the RFC 8785 canonical serialization of the parsed value.
    """
    if isinstance(data, bytes):
        raw_bytes = data
        if len(raw_bytes) > max_bytes:
            raise JCSParseError(f"input size {len(raw_bytes)} exceeds limit {max_bytes}")
        if raw_bytes.startswith(b"\xef\xbb\xbf"):
            raise JCSParseError("UTF-8 BOM is forbidden in JSON")
        try:
            text = raw_bytes.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise JCSParseError(f"invalid UTF-8: {exc}") from exc
    elif isinstance(data, str):
        for ch in data:
            cp = ord(ch)
            if 0xD800 <= cp <= 0xDFFF:
                raise JCSParseError(f"lone surrogate U+{cp:04X} in input string")
        raw_bytes = data.encode("utf-8")
        if len(raw_bytes) > max_bytes:
            raise JCSParseError(f"input size {len(raw_bytes)} exceeds limit {max_bytes}")
        if data.startswith("\ufeff"):
            raise JCSParseError("UTF-8 BOM is forbidden in JSON")
        text = data
    else:
        raise TypeError(f"expected bytes or str, got {type(data).__name__}")

    parsed = _StrictParser(text, max_depth=max_depth, require_nfc=require_nfc).parse()

    if require_canonical:
        canonical_bytes = canonicalize(parsed, max_depth=max_depth, require_nfc=require_nfc)
        if canonical_bytes != raw_bytes:
            raise JCSNonCanonicalError("input bytes are not in RFC 8785 canonical form")

    return parsed


def verify_canonical(
    data: bytes,
    *,
    max_bytes: int = DEFAULT_MAX_BYTES,
    max_depth: int = DEFAULT_MAX_DEPTH,
    require_nfc: bool = False,
) -> Any:
    """Parse ``data`` strictly and assert that its exact bytes are canonical JCS."""
    if not isinstance(data, bytes):
        raise TypeError(f"verify_canonical requires bytes, got {type(data).__name__}")
    return loads_strict(
        data,
        require_canonical=True,
        max_bytes=max_bytes,
        max_depth=max_depth,
        require_nfc=require_nfc,
    )


def is_canonical(
    data: bytes,
    *,
    max_bytes: int = DEFAULT_MAX_BYTES,
    max_depth: int = DEFAULT_MAX_DEPTH,
    require_nfc: bool = False,
) -> bool:
    """Return True iff ``data`` is valid strict JSON already in RFC 8785 canonical form."""
    if not isinstance(data, bytes):
        return False
    try:
        verify_canonical(data, max_bytes=max_bytes, max_depth=max_depth, require_nfc=require_nfc)
    except JCSError:
        return False
    return True

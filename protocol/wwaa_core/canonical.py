"""Canonical JSON for the protocol plane.

Output is RFC 8785 via the ``rfc8785`` 0.1.4 library (the library the public
draft's sample uses). Input is stricter than ``json.loads``: duplicate keys,
non-integer numbers, NaN/Infinity, invalid UTF-8, a byte-order mark, unescaped
controls and lone surrogates are rejected. Strings are not normalised and pass
through untouched.

Amounts and indices are base-10 integer strings with no sign and no leading
zeros, capped at 20 digits (enough for a Q64.64 index of 2**64 and for
micro-unit amounts). They are strings because RFC 8785 cannot carry integers
outside ±(2**53−1). A display string is separate. ``format_display`` writes
the same integer with every decimal place of the asset's exponent, one space,
and that asset's display label. ``parse_display`` accepts only that rendering.

``reject_noncanonical`` compares the raw bytes with ``dumps`` of the parsed
value. A lenient parse accepts ``-0`` and yields the integer 0, so ``dumps``
writes ``0``. The strict parse rejects ``-0`` as a non-canonical byte string.
Canonical bytes are whatever ``rfc8785`` 0.1.4 emits. That library does
not escape U+2028 or U+2029, which the RFC text says to escape. This PoC
follows the pinned library and records the gap; it does not silently
"correct" the bytes.
"""

from __future__ import annotations

import json
import re
from typing import Any

import rfc8785

MAX_SAFE_INTEGER = 2**53 - 1
MAX_DECIMAL_DIGITS = 20
DEFAULT_MAX_BYTES = 8 * 1024 * 1024
DEFAULT_MAX_DEPTH = 32
MAX_FRAME_BODY = 256 * 1024

_AMOUNT_RE = re.compile(r"^(0|[1-9][0-9]{0,19})$")
_DISPLAY_LABEL_RE = re.compile(r"^[A-Z][A-Z0-9]{1,15}$")
_HEX_RE = re.compile(r"^(?:[0-9a-f]{2})+$")
_HEX_DIGITS = frozenset("0123456789abcdefABCDEF")


class CanonicalError(ValueError):
    """The value cannot be strict canonical JSON for this PoC."""


class FrameError(CanonicalError):
    """A length-prefixed canonical frame is truncated, oversized or not canonical."""


def dumps(obj: Any) -> bytes:
    """Serialise ``obj`` to RFC 8785 bytes.

    Rejects floats (including integer-valued floats), integers outside the
    RFC 8785 safe range, non-string keys and lone surrogates. Strings pass
    through untouched.
    """
    _reject_types(obj, 0, DEFAULT_MAX_DEPTH)
    try:
        return rfc8785.dumps(obj)
    except rfc8785.CanonicalizationError as exc:
        raise CanonicalError(str(exc)) from exc


def loads_strict(
    data: bytes,
    *,
    reject_noncanonical: bool = False,
    max_bytes: int = DEFAULT_MAX_BYTES,
    max_depth: int = DEFAULT_MAX_DEPTH,
) -> Any:
    """Parse ``data`` as strict JSON.

    Always rejects duplicate keys, floats, exponents, NaN/Infinity, invalid
    UTF-8, a byte-order mark, unescaped controls, lone surrogates and integers
    outside ±(2**53−1). Strings are not normalised. ``-0`` parses as the
    integer 0. When ``reject_noncanonical`` is set, also rejects any byte
    string that is not exactly ``dumps`` of the parsed value (key order,
    whitespace, escapes, ``-0``).
    """
    if not isinstance(data, bytes):
        raise CanonicalError("JSON input must be bytes")
    if len(data) > max_bytes:
        raise CanonicalError("JSON input exceeds the byte cap")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise CanonicalError("JSON input is not valid UTF-8") from exc
    _scan_tokens(text)
    try:
        value = json.loads(
            text,
            object_pairs_hook=_reject_duplicate_keys,
            parse_float=_reject_float,
            parse_constant=_reject_constant,
        )
    except CanonicalError:
        raise
    except json.JSONDecodeError as exc:
        raise CanonicalError("JSON input is not valid JSON") from exc
    _reject_types(value, 0, max_depth)
    if reject_noncanonical and dumps(value) != data:
        raise CanonicalError("JSON input is not canonical")
    return value


def parse_amount(text: str) -> int:
    """Parse a base-10 amount string: no sign, no leading zeros, at most 20 digits."""
    return _parse_decimal(text, "amount")


def format_amount(value: int) -> str:
    """Format a non-negative integer as an amount string."""
    return _format_decimal(value, "amount")


def format_display(amount: int, asset_id: str) -> str:
    """Format ``amount`` as the exact display string for ``asset_id``.

    Every decimal place of the asset's exponent is written, then one space,
    then the asset's display label. There is no rounding and no thousands
    separator. A negative, a non-integer, more than 20 digits, or an unknown
    asset id is refused.
    """
    exponent, label = _asset_display(asset_id)
    return _render_decimal(format_amount(amount), exponent) + " " + label


def parse_display(text: str, asset_id: str) -> int:
    """Parse the exact string ``format_display`` emits for ``asset_id``.

    Any other text is refused, including a different label, a sign, a
    thousands separator, or a different number of decimal places.
    """
    if not isinstance(text, str):
        raise CanonicalError("display amount must be a string")
    exponent, label = _asset_display(asset_id)
    amount = _split_display(text, exponent, label)
    if format_display(amount, asset_id) != text:
        raise CanonicalError("display amount is not canonical")
    return amount


def parse_index(text: str) -> int:
    """Parse an index or epoch string. Same grammar as an amount."""
    return _parse_decimal(text, "index")


def format_index(value: int) -> str:
    """Format a non-negative integer as an index string."""
    return _format_decimal(value, "index")


def parse_hex(text: str) -> bytes:
    """Parse lower-case, even-length hex. Empty input is rejected."""
    if not isinstance(text, str) or _HEX_RE.fullmatch(text) is None:
        raise CanonicalError("expected lower-case even-length hex")
    return bytes.fromhex(text)


def format_hex(data: bytes) -> str:
    """Format bytes as lower-case hex."""
    if not isinstance(data, bytes):
        raise CanonicalError("hex input must be bytes")
    return data.hex()


def encode_frame(obj: Any) -> bytes:
    """4-byte big-endian length plus canonical JSON, body capped at 256 KiB.

    This is the framing for the signer and cold-device sockets.
    """
    body = dumps(obj)
    if len(body) > MAX_FRAME_BODY:
        raise FrameError("frame body exceeds 256 KiB")
    return len(body).to_bytes(4, "big") + body


def decode_frame(buf: bytes) -> tuple[Any, int]:
    """Decode one frame from the front of ``buf``.

    Returns the parsed object and the number of bytes consumed. The body must
    be canonical. A declared length above 256 KiB is rejected before the body
    is read.
    """
    if not isinstance(buf, bytes):
        raise FrameError("frame input must be bytes")
    if len(buf) < 4:
        raise FrameError("short length prefix")
    declared = int.from_bytes(buf[:4], "big")
    if declared > MAX_FRAME_BODY:
        raise FrameError("declared length exceeds 256 KiB")
    end = 4 + declared
    if len(buf) < end:
        raise FrameError("truncated frame")
    value = loads_strict(buf[4:end], reject_noncanonical=True, max_bytes=MAX_FRAME_BODY)
    return value, end


def _parse_decimal(text: str, kind: str) -> int:
    if not isinstance(text, str) or _AMOUNT_RE.fullmatch(text) is None:
        raise CanonicalError(
            f"{kind} must be a base-10 integer string with no sign and no leading zeros"
        )
    return int(text)


def _format_decimal(value: int, kind: str) -> str:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise CanonicalError(f"{kind} must be a non-negative integer")
    text = str(value)
    if len(text) > MAX_DECIMAL_DIGITS:
        raise CanonicalError(f"{kind} exceeds {MAX_DECIMAL_DIGITS} digits")
    return text


def _asset_display(asset_id: str) -> tuple[int, str]:
    """Return the exponent and display label of a registered asset.

    The import is local because ``wwaa_core.dst`` imports this module at load.
    """
    if not isinstance(asset_id, str):
        raise CanonicalError("unknown asset id")
    from wwaa_core.dst import ASSETS

    entry = ASSETS.get(asset_id)
    if not isinstance(entry, dict):
        raise CanonicalError("unknown asset id")
    exponent = entry.get("exponent")
    label = entry.get("display_label")
    if isinstance(exponent, bool) or not isinstance(exponent, int) or exponent < 0:
        raise CanonicalError("asset exponent must be a non-negative integer")
    if exponent > MAX_DECIMAL_DIGITS:
        raise CanonicalError(f"asset exponent exceeds {MAX_DECIMAL_DIGITS} digits")
    if not isinstance(label, str) or _DISPLAY_LABEL_RE.fullmatch(label) is None:
        raise CanonicalError("asset display label is not canonical")
    return exponent, label


def _render_decimal(digits: str, exponent: int) -> str:
    if exponent == 0:
        return digits
    if len(digits) <= exponent:
        return "0." + digits.zfill(exponent)
    return digits[:-exponent] + "." + digits[-exponent:]


def _split_display(text: str, exponent: int, label: str) -> int:
    suffix = " " + label
    if len(text) <= len(suffix) or not text.endswith(suffix) or text.count(" ") != 1:
        raise CanonicalError("display amount is not canonical")
    body = text[:-len(suffix)]
    if exponent == 0:
        if _AMOUNT_RE.fullmatch(body) is None:
            raise CanonicalError("display amount is not canonical")
        return int(body)
    whole, separator, frac = body.partition(".")
    if (
        separator != "."
        or _AMOUNT_RE.fullmatch(whole) is None
        or len(frac) != exponent
        or not frac.isdigit()
    ):
        raise CanonicalError("display amount is not canonical")
    if whole == "0":
        return int(frac)
    return int(whole + frac)


def _reject_float(_value: str) -> Any:
    raise CanonicalError("JSON numbers must be integers")


def _reject_constant(name: str) -> Any:
    raise CanonicalError(f"JSON constant {name} is not allowed")


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise CanonicalError(f"duplicate key {key!r}")
        obj[key] = value
    return obj


def _reject_types(value: Any, depth: int, max_depth: int) -> None:
    if depth > max_depth:
        raise CanonicalError("JSON exceeds the depth cap")
    if value is None or isinstance(value, bool):
        return
    if isinstance(value, int):
        if value > MAX_SAFE_INTEGER or value < -MAX_SAFE_INTEGER:
            raise CanonicalError("JSON integer is outside the RFC 8785 safe range")
        return
    if isinstance(value, str):
        _check_text(value)
        return
    if isinstance(value, list):
        for item in value:
            _reject_types(item, depth + 1, max_depth)
        return
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                raise CanonicalError("JSON object keys must be strings")
            _check_text(key)
            _reject_types(item, depth + 1, max_depth)
        return
    raise CanonicalError(f"type {type(value).__name__} is not canonical JSON")


def _check_text(text: str) -> None:
    for char in text:
        code = ord(char)
        if 0xD800 <= code <= 0xDFFF:
            raise CanonicalError("lone surrogate in string")


def _scan_tokens(text: str) -> None:
    """Reject float, exponent and leading-zero number tokens, and lone surrogates.

    Runs before ``json.loads`` so a token such as ``1e2`` or ``01`` cannot be
    collapsed into a value we would otherwise accept. ``-0`` is left for
    ``json.loads``, which yields 0; only the strict parse rejects those bytes.
    """
    index = 0
    length = len(text)
    while index < length:
        char = text[index]
        if char == '"':
            index = _skip_string(text, index)
        elif char == "-" or char.isdigit():
            index = _scan_number(text, index)
        else:
            index += 1


def _scan_number(text: str, index: int) -> int:
    if text[index] == "-":
        index += 1
        if index >= len(text) or not text[index].isdigit():
            raise CanonicalError("bad JSON number")
    if text[index] == "0":
        index += 1
        if index < len(text) and text[index].isdigit():
            raise CanonicalError("leading zero in JSON number")
    else:
        if index >= len(text) or not text[index].isdigit():
            raise CanonicalError("bad JSON number")
        while index < len(text) and text[index].isdigit():
            index += 1
    if index < len(text) and text[index] in ".eE":
        raise CanonicalError("JSON numbers must be integers")
    return index


def _skip_string(text: str, index: int) -> int:
    index += 1
    length = len(text)
    while index < length:
        char = text[index]
        if char == '"':
            return index + 1
        if char == "\\":
            if index + 1 >= length:
                raise CanonicalError("truncated string escape")
            escaped = text[index + 1]
            if escaped in '"\\/bfnrt':
                index += 2
                continue
            if escaped == "u":
                index = _skip_u_escape(text, index + 2)
                continue
            raise CanonicalError("bad string escape")
        if ord(char) < 0x20:
            raise CanonicalError("raw control character in string")
        index += 1
    raise CanonicalError("unterminated string")


def _skip_u_escape(text: str, index: int) -> int:
    code, index = _read_hex4(text, index)
    if 0xD800 <= code <= 0xDBFF:
        if not text.startswith("\\u", index):
            raise CanonicalError("lone surrogate")
        low, index = _read_hex4(text, index + 2)
        if not 0xDC00 <= low <= 0xDFFF:
            raise CanonicalError("lone surrogate")
        return index
    if 0xDC00 <= code <= 0xDFFF:
        raise CanonicalError("lone surrogate")
    return index


def _read_hex4(text: str, index: int) -> tuple[int, int]:
    digits = text[index : index + 4]
    if len(digits) != 4 or any(char not in _HEX_DIGITS for char in digits):
        raise CanonicalError("bad unicode escape")
    return int(digits, 16), index + 4

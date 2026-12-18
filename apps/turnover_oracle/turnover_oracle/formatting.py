"""Display formatting utilities for non-monetary telemetry readings and labels.

Boundary rules 4 & 15 and Ruling 17:
- This module contains NO amount formatting, parsing, or arithmetic helpers.
  Every monetary amount shown by the app is a verbatim `<field>_display` string
  written by the owner's node.
- Physical telemetry measurements are stored as exact integers in fixed hundredth
  units (`*_x100`) and formatted for human display by string slicing only (never
  by floating-point division).
"""

from __future__ import annotations

_BP_EXPONENT = 2
_READING_SCALE_PLACES = 2

# Unicode bidirectional control characters stripped from untrusted counterparty strings
# (CLI-010 / Appendix G.4 adaptation so external text cannot visually spoof UI labels).
_BIDI_CONTROL_CHARS = frozenset(
    {
        "\u061c",
        "\u200e",
        "\u200f",
        "\u202a",
        "\u202b",
        "\u202c",
        "\u202d",
        "\u202e",
        "\u2066",
        "\u2067",
        "\u2068",
        "\u2069",
    }
)


def format_bp_percent(basis_points: str) -> str:
    """Format a basis-points integer string (e.g. '6000') as a percentage string ('60%').

    Uses pure string slicing only (no numeric division).
    """
    if not isinstance(basis_points, str):
        raise TypeError("basis_points must be a base-10 integer string")
    raw = basis_points.strip()
    if not raw or not raw.isascii() or not raw.isdigit():
        raise ValueError(f"basis_points must be a non-negative integer string, got {basis_points!r}")
    digits = raw.lstrip("0") or "0"
    padded = digits.zfill(_BP_EXPONENT + 1)
    whole = padded[:-_BP_EXPONENT]
    frac = padded[-_BP_EXPONENT:]
    if frac == "00":
        return f"{whole}%"
    return f"{whole}.{frac}%"


def format_scaled_reading(scaled_value: int, *, scale_places: int = _READING_SCALE_PLACES) -> str:
    """Format a fixed-unit integer measurement (e.g. hundredths) as a decimal string.

    Uses pure string slicing only: never divides and never uses binary floats.
    Variable names avoid money tokens because these values are physical readings.
    """
    if isinstance(scaled_value, bool) or not isinstance(scaled_value, int):
        raise TypeError("scaled_value must be an exact integer")
    if isinstance(scale_places, bool) or not isinstance(scale_places, int) or scale_places < 0:
        raise ValueError("scale_places must be a non-negative integer")

    raw_digits = str(scaled_value)
    sign = ""
    if raw_digits.startswith("-"):
        sign = "-"
        raw_digits = raw_digits[1:]

    if scale_places == 0:
        return "0" if raw_digits == "0" else f"{sign}{raw_digits}"

    padded = raw_digits.zfill(scale_places + 1)
    whole_part = padded[:-scale_places]
    frac_part = padded[-scale_places:]
    if whole_part == "0" and frac_part == "0" * scale_places:
        sign = ""
    return f"{sign}{whole_part}.{frac_part}"


def sanitize_untrusted_text(text: str, max_length: int = 280) -> str:
    """Bound and strip control/bidi characters from counterparty text without HTML-unescaping.

    Visible characters (including angle brackets and prompt-injection sentences)
    are kept intact so Jinja2 autoescaping renders them visibly escaped and inert.
    """
    if not isinstance(text, str):
        return ""
    cleaned_chars: list[str] = []
    for ch in text:
        if ch in _BIDI_CONTROL_CHARS:
            continue
        code = ord(ch)
        if ch in ("\r", "\n", "\t"):
            cleaned_chars.append(" ")
        elif code < 0x20 or code == 0x7F:
            continue
        else:
            cleaned_chars.append(ch)
    cleaned = "".join(cleaned_chars).strip()
    if len(cleaned) > max_length:
        return cleaned[: max_length - 1] + "…"
    return cleaned

"""Display formatting utilities with strictly zero arithmetic on money amounts.

Boundary rule 4 (PLAN.md) forbids application code from performing arithmetic on
money amounts. Amounts arrive from the owner's node as base-10 integer strings
in micro-units (exponent 6; draft WWAA v5.3 p.463 / PoC frozen convention) and
are formatted exclusively through string validation, padding and slicing.
"""

from __future__ import annotations

_MICRO_EXPONENT = 6
_BP_EXPONENT = 2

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


def format_micro_knc(micro_amount: str, exponent: int = _MICRO_EXPONENT) -> str:
    """Format a base-10 micro-unit integer string as a decimal KNC string.

    Uses string handling only: never converts the amount to int or float and
    never applies numeric operators to the amount.
    """
    if not isinstance(micro_amount, str):
        raise TypeError("micro_amount must be a base-10 integer string from the node")
    raw = micro_amount.strip()
    if not raw:
        raise ValueError("micro_amount must not be empty")

    sign = ""
    if raw.startswith("-"):
        sign = "-"
        raw = raw[1:]
    elif raw.startswith("+"):
        raw = raw[1:]

    if not raw or not raw.isascii() or not raw.isdigit():
        raise ValueError(f"micro_amount must be a base-10 integer string, got {micro_amount!r}")

    if not isinstance(exponent, int) or isinstance(exponent, bool) or exponent < 0:
        raise ValueError(f"exponent must be a non-negative integer, got {exponent!r}")

    digits = raw.lstrip("0") or "0"
    if exponent == 0:
        return "0" if digits == "0" else f"{sign}{digits}"

    padded = digits.zfill(exponent + 1)
    whole = padded[:-exponent]
    frac = padded[-exponent:]
    if whole == "0" and frac == "0" * exponent:
        sign = ""
    return f"{sign}{whole}.{frac}"


def format_knc_display(micro_amount: str, exponent: int = _MICRO_EXPONENT) -> str:
    """Format a micro-unit string with the valueless test-credit label."""
    return f"{format_micro_knc(micro_amount, exponent=exponent)} KNC"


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

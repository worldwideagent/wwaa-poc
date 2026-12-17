"""Pure string-only display formatting helpers for Nomad.

Boundary rule 4 (PLAN.md): application code never performs arithmetic on
monetary amounts, never hashes, and never canonicalises protocol payloads.
Amounts arrive from the owner's node as base-10 integer strings in micro-units
(exponent 6) and are formatted strictly via string slicing and padding.
"""

from __future__ import annotations

DEFAULT_ASSET_LABEL = "KNC (test credit)"
MICRO_EXPONENT = 6


def format_micro_knc(
    micro_amount: str,
    *,
    exponent: int = MICRO_EXPONENT,
    include_unit: bool = True,
    short_unit: bool = False,
) -> str:
    """Format a base-10 integer micro-unit string without integer/float math.

    Examples:
        "400000000" -> "400.000000 KNC (test credit)"
        "50177115"  -> "50.177115 KNC (test credit)"
        "134292"    -> "0.134292 KNC (test credit)"
        "0"         -> "0.000000 KNC (test credit)"
    """
    raw = micro_amount.strip()
    if not raw:
        raise ValueError("micro_amount must be a non-empty base-10 integer string")

    sign = ""
    digits = raw
    if digits[0] == "-":
        sign = "-"
        digits = digits[1:]
    elif digits[0] == "+":
        digits = digits[1:]

    if not digits or not digits.isascii() or not digits.isdigit():
        raise ValueError(f"invalid base-10 integer string for amount: {micro_amount!r}")

    if exponent < 0:
        raise ValueError("exponent must be non-negative")

    if exponent == 0:
        whole = digits.lstrip("0") or "0"
        formatted = f"{sign}{whole}"
    else:
        padded = digits.zfill(exponent + 1)
        split_at = len(padded) - exponent
        whole = padded[:split_at].lstrip("0") or "0"
        frac = padded[split_at:]
        formatted = f"{sign}{whole}.{frac}"

    if not include_unit:
        return formatted
    unit = "KNC" if short_unit else DEFAULT_ASSET_LABEL
    return f"{formatted} {unit}"


def shorten_digest(digest: str, *, head: int = 16, tail: int = 8) -> str:
    """Shorten a long digest string for compact phone badges while preserving prefix."""
    text = digest.strip()
    if len(text) <= head + tail + 3:
        return text
    return f"{text[:head]}...{text[-tail:]}"


def cap_untrusted_text(text: str, *, max_chars: int = 400) -> str:
    """Bound counterparty-authored text length and strip raw control characters.

    HTML escaping is performed by Jinja2 autoescape; this function only enforces
    length bounds and removes ASCII control bytes (except newline/tab) per
    Appendix G.6.
    """
    cleaned_chars: list[str] = []
    for ch in text:
        code = ord(ch)
        if ch in ("\n", "\t") or (code >= 0x20 and code != 0x7F):
            cleaned_chars.append(ch)
    cleaned = "".join(cleaned_chars).strip()
    if len(cleaned) > max_chars:
        return cleaned[: max_chars - 1].rstrip() + "…"
    return cleaned

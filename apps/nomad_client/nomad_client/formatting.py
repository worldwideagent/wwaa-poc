"""Text-only display helpers for identifiers and untrusted counterparty text.

Amounts are rendered only from the node-written display strings carried by
``AmountView``; this module deliberately has no amount parser or formatter.
"""

from __future__ import annotations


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

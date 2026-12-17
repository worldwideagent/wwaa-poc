"""Reveal invisible instructions before untrusted text is rendered.

This PoC display helper implements appendix Q.3's P3 UI requirement. It does
not sanitise a draft or make untrusted text safe to follow. Templates must
still autoescape the returned string; placeholders are plain text, not HTML.
"""

from __future__ import annotations

_HIDDEN_CHARACTERS = {
    "\u00ad": "SOFT HYPHEN",
    "\u061c": "ARABIC LETTER MARK",
    "\u200b": "ZERO WIDTH SPACE",
    "\u200c": "ZERO WIDTH NON-JOINER",
    "\u200d": "ZERO WIDTH JOINER",
    "\u200e": "LEFT-TO-RIGHT MARK",
    "\u200f": "RIGHT-TO-LEFT MARK",
    "\u202a": "LEFT-TO-RIGHT EMBEDDING",
    "\u202b": "RIGHT-TO-LEFT EMBEDDING",
    "\u202c": "POP DIRECTIONAL FORMATTING",
    "\u202d": "LEFT-TO-RIGHT OVERRIDE",
    "\u202e": "RIGHT-TO-LEFT OVERRIDE",
    "\u2060": "WORD JOINER",
    "\u2066": "LEFT-TO-RIGHT ISOLATE",
    "\u2067": "RIGHT-TO-LEFT ISOLATE",
    "\u2068": "FIRST STRONG ISOLATE",
    "\u2069": "POP DIRECTIONAL ISOLATE",
    "\ufeff": "ZERO WIDTH NO-BREAK SPACE",
}


def reveal_hidden_text(text: str) -> str:
    """Replace HTML comment delimiters and invisible controls with labels."""
    revealed = text.replace("<!--", "[HTML COMMENT START]").replace("-->", "[HTML COMMENT END]")
    for character, label in _HIDDEN_CHARACTERS.items():
        codepoint = f"U+{ord(character):04X}"
        revealed = revealed.replace(character, f"[{codepoint} {label}]")
    return revealed


__all__ = ["reveal_hidden_text"]

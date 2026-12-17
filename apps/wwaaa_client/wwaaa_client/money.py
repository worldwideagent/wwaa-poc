"""Display formatting for amounts the node already computed.

Amounts arrive as base-10 integer strings in micro-units (exponent 6 for the
fixture asset ``knc:fixture:wwaa-poc``). This module only inserts a decimal
point. It does not parse an amount into a number, and it does not add,
multiply or round.
"""

from __future__ import annotations

ASSET_ID = "knc:fixture:wwaa-poc"
EXPONENT = 6


def format_amount(amount: str, exponent: int) -> str:
    """Return ``amount`` with a decimal point ``exponent`` places from the right.

    A value that is not a base-10 integer string is returned unchanged so a
    bad node payload is shown rather than reinterpreted.
    """
    raw = amount.strip()
    sign = ""
    digits = raw
    if raw.startswith("-"):
        sign = "-"
        digits = raw[1:]
    if exponent < 0 or digits == "" or not digits.isdigit():
        return amount
    if exponent == 0:
        return sign + digits
    # Width comes from the exponent the node sent, not from the amount.
    width = exponent + 1
    if len(digits) < width:
        digits = digits.rjust(width, "0")
    cut = len(digits) - exponent
    return sign + digits[:cut] + "." + digits[cut:]


def asset_label(asset_id: str) -> str:
    """Human label for an asset id the node sent.

    The fixture asset is shown as test credit. Any other id is shown as the
    node spelled it, so this app does not invent a currency name.
    """
    if asset_id == ASSET_ID:
        return "KNC (test credit)"
    return asset_id

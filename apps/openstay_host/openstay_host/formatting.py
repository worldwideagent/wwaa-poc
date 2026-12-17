"""String-only presentation of node-issued micro-unit amounts."""

import re

from .models import Amount

_INTEGER_STRING = re.compile(r"-?(?:0|[1-9][0-9]*)\Z")


def format_money(value: Amount) -> str:
    """Insert a six-place decimal point without converting the amount to a number."""
    if value.exponent != 6 or not _INTEGER_STRING.fullmatch(value.amount):
        raise ValueError("expected a six-decimal integer amount from the node")
    negative = value.amount.startswith("-")
    digits = value.amount[1:] if negative else value.amount
    padded = digits.rjust(7, "0")
    whole = padded[:-6]
    fraction = padded[-6:]
    sign = "-" if negative else ""
    return f"{sign}{whole}.{fraction} KNC"


def operation_key() -> str:
    """Return an idempotency key for one rendered form submission."""
    from secrets import token_urlsafe

    return token_urlsafe(18)

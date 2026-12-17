"""Small wire helpers shared inside this package. Not a second contract."""

from __future__ import annotations

from wwaa_core.canonical import format_amount, format_index, parse_amount, parse_index


def schema(type_id: str) -> str:
    """Schema constant every frozen record starts with."""
    return f"wwaa-poc/{type_id}/1"


def as_index(value: int | str) -> str:
    """Accept an int or a canonical index string and return the string form."""
    if isinstance(value, bool) or not isinstance(value, (int, str)):
        raise TypeError("index must be an int or a decimal string")
    if isinstance(value, int):
        return format_index(value)
    parse_index(value)
    return value


def as_amount(value: int | str) -> str:
    """Accept an int or a canonical amount string and return the string form."""
    if isinstance(value, bool) or not isinstance(value, (int, str)):
        raise TypeError("amount must be an int or a decimal string")
    if isinstance(value, int):
        return format_amount(value)
    parse_amount(value)
    return value

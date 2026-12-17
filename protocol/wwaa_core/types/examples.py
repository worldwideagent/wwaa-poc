"""Shared example builders. Digests here are well-formed and not hashes of anything."""

from __future__ import annotations

from typing import Any


def D(number: int) -> str:
    """A well-formed digest text. ``number`` only selects distinct values."""
    return "s512:" + f"{number:0128x}"


def H(byte: int, count: int) -> str:
    """``count`` bytes of a repeated lower-case hex value."""
    return f"{byte:02x}" * count


def ex(type_id: str, **fields: Any) -> dict[str, Any]:
    """An example object with its schema constant filled in."""
    return {"schema": f"wwaa-poc/{type_id}/1", **fields}

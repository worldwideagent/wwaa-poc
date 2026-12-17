"""Cross-field checks shared by records. These are structural, not money arithmetic."""

from __future__ import annotations

from wwaa_core.canonical import parse_amount, parse_index
from wwaa_core.types.model import SchemaError


def require_sum(path: str, total: str, parts: list[str]) -> None:
    """Reject unless ``total`` equals the sum of ``parts`` (integer strings)."""
    if parse_amount(total) != sum(parse_amount(part) for part in parts):
        raise SchemaError(path, "amounts do not balance")


def require_successor(path: str, expected: str, successor: str) -> None:
    """Reject unless ``successor`` is ``expected + 1``."""
    if parse_index(successor) != parse_index(expected) + 1:
        raise SchemaError(path, "epoch is not the successor of the expected epoch")


def require_order(path: str, start: str, end: str) -> None:
    """Reject unless ``start`` <= ``end`` as integer strings."""
    if parse_index(start) > parse_index(end):
        raise SchemaError(path, "interval ends before it starts")

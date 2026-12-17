"""Protocol files do not use the rental vocabulary named in RULINGS."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

_BANNED = (
    "stay",
    "stays",
    "night",
    "nights",
    "guest",
    "guests",
    "host",
    "hosts",
    "listing",
    "listings",
    "booking",
    "bookings",
    "checkout",
    "checkouts",
    "rental",
    "rentals",
    "damage",
    "damages",
    "cleaning",
    "door",
    "doors",
    "turnover",
)
_PATTERN = re.compile(r"\b(" + "|".join(_BANNED) + r")\b", re.IGNORECASE)
_ROOTS = (Path("protocol"), Path("tests/protocol/contracts"))
_SUFFIXES = {".py", ".json", ".md"}


def test_owned_protocol_files_avoid_the_rental_vocabulary() -> None:
    hits: list[str] = []
    for root in _ROOTS:
        for path in root.rglob("*"):
            if not path.is_file() or path.suffix not in _SUFFIXES:
                continue
            if path.name == "test_vocabulary.py":
                continue
            text = path.read_text(encoding="utf-8")
            for number, line in enumerate(text.splitlines(), 1):
                if _PATTERN.search(line):
                    hits.append(f"{path.as_posix()}:{number}")
    assert hits == []

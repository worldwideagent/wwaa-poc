"""Committed schema bytes match the exporter. Python is the authority."""

from __future__ import annotations

from pathlib import Path

import pytest
from wwaa_core.types.export import file_map

pytestmark = pytest.mark.unit


def test_schema_files_match_the_exporter() -> None:
    root = Path(".")
    expected = file_map()
    assert expected
    for rel, raw in expected.items():
        assert (root / rel).read_bytes() == raw
    for folder in ("wire", "registry"):
        for path in (root / "protocol" / "schemas" / folder).iterdir():
            rel = path.relative_to(root).as_posix()
            assert rel in expected

"""Keep the human rule table synchronized with the executable plane map."""

import re
from pathlib import Path

from tools.plane_map import TOP_LEVEL_PLANES

REPOSITORY = Path(__file__).parents[3]
DOCUMENT = (REPOSITORY / "BOUNDARIES.md").read_text(encoding="utf-8")


def test_every_mapped_top_level_path_has_a_documented_row() -> None:
    for path in TOP_LEVEL_PLANES:
        assert f"`{path}" in DOCUMENT, path


def test_all_fifteen_rules_have_a_row_and_exact_command() -> None:
    rows = [line for line in DOCUMENT.splitlines() if re.match(r"^\| \d+ \|", line)]
    assert len(rows) == 15
    assert [int(row.split("|")[1]) for row in rows] == list(range(1, 16))
    for row in rows:
        assert "`" in row
        assert "Current" in row or "(planned;" in row


def test_static_entry_point_and_canary_suite_are_documented() -> None:
    assert "make boundaries-static" in DOCUMENT
    assert "make wp WP=0C" in DOCUMENT
    assert "--write-importlinter" in DOCUMENT
    assert "12 contracts pass and 12 planted violations fail" in DOCUMENT

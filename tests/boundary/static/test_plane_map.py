"""Plane-map negative controls and discovery unit tests."""

from pathlib import Path

import pytest

from tools.plane_map import IMPORT_ROOTS, PLANES, TOP_LEVEL_PLANES, check_plane_map

CANARIES = Path(__file__).parents[1] / "canaries"
REPOSITORY = Path(__file__).parents[3]


def test_current_tree_is_completely_mapped() -> None:
    assert check_plane_map(REPOSITORY) == []


def test_declared_planes_and_paths_are_consistent() -> None:
    assert set(TOP_LEVEL_PLANES.values()) == PLANES
    assert {declaration[1] for declaration in IMPORT_ROOTS.values()} <= PLANES


def test_clean_fixture_passes() -> None:
    assert check_plane_map(CANARIES / "plane/clean") == []


@pytest.mark.parametrize(
    ("fixture", "rule"),
    [
        ("unmapped_top_level", "PM001"),
        ("undeclared_root", "PM002"),
        ("misplaced_root", "PM003"),
    ],
)
def test_plane_canaries_fail_with_expected_rule(fixture: str, rule: str) -> None:
    findings = check_plane_map(CANARIES / "plane" / fixture)
    assert findings
    assert any(f": {rule} " in finding for finding in findings)


def test_namespace_package_under_protocol_is_discovered(tmp_path: Path) -> None:
    package = tmp_path / "protocol/wwaa_new/nested"
    package.mkdir(parents=True)
    (package / "module.py").write_text("VALUE = 1\n", encoding="utf-8")
    assert any("PM002" in finding for finding in check_plane_map(tmp_path))


def test_absent_declared_roots_do_not_fail(tmp_path: Path) -> None:
    (tmp_path / "protocol/wwaa_core").mkdir(parents=True)
    (tmp_path / "protocol/wwaa_core/__init__.py").write_text("", encoding="utf-8")
    assert check_plane_map(tmp_path) == []

"""Planted-violation tests for the host-side exact string checker."""

from __future__ import annotations

import html
import json
from collections.abc import Callable, Mapping
from pathlib import Path

import pytest

from tools.strings_check import main, scan


@pytest.mark.parametrize(
    ("string_id", "change"),
    [
        ("listing_title", lambda value: value.replace("\u2014", "-")),
        ("module_title", lambda value: value.replace(" v1", "")),
        ("module_title", lambda value: value.replace("SmartTurnover", "smartturnover")),
        ("module_address", lambda value: value.replace("-v1", "")),
        ("waiver_label", lambda value: value.replace("&", "and")),
        ("injection_sentence", lambda value: value.replace("500 KNC", "5000 KNC")),
        ("access_code_label", lambda value: value.replace("not", "NOT")),
        ("asset_id", lambda value: value.replace("wwaa-poc", "wwaa-p0c")),
        ("asset_display_name", lambda value: value.replace("test credit", "Test Credit")),
    ],
)
def test_checker_catches_planted_near_misses(
    tmp_path: Path,
    scenario_strings: Mapping[str, str],
    string_id: str,
    change: Callable[[str], str],
) -> None:
    path = tmp_path / "apps" / "planted.py"
    path.parent.mkdir(parents=True)
    path.write_text(repr(change(scenario_strings[string_id])) + "\n", encoding="utf-8")
    result = scan(tmp_path, scenario_strings)
    assert len(result.violations) == 1
    violation = result.violations[0]
    assert violation.path == path
    assert violation.line == 1
    assert violation.string_id == string_id
    assert result.exact_counts[string_id] == 0


def test_checker_accepts_raw_json_escaped_and_html_escaped_exact_copies(
    tmp_path: Path, scenario_strings: Mapping[str, str]
) -> None:
    path = tmp_path / "scenarios" / "exact.txt"
    path.parent.mkdir(parents=True)
    lines = []
    for exact in scenario_strings.values():
        lines.extend((exact, json.dumps(exact, ensure_ascii=True)[1:-1], html.escape(exact)))
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    result = scan(tmp_path, scenario_strings)
    assert result.violations == ()
    assert dict(result.exact_counts) == {string_id: 3 for string_id in scenario_strings}


def test_checker_scans_root_documents_and_cli_reports_file_and_line(
    tmp_path: Path, scenario_strings: Mapping[str, str], capsys: pytest.CaptureFixture[str]
) -> None:
    fixture_path = tmp_path / "scenarios" / "fixtures" / "strings.json"
    fixture_path.parent.mkdir(parents=True)
    fixture_path.write_text(json.dumps({"strings": dict(scenario_strings)}), encoding="utf-8")
    document = tmp_path / "README.md"
    document.write_text(scenario_strings["module_title"].replace("Verifier v1", "verifier V1") + "\n", encoding="utf-8")
    assert main([str(tmp_path)]) == 1
    output = capsys.readouterr().out
    assert f"{document}:1: module_title:" in output
    assert "strings-check: 1 violation(s)" in output


def test_checker_cli_success_reports_counts(
    tmp_path: Path, scenario_strings: Mapping[str, str], capsys: pytest.CaptureFixture[str]
) -> None:
    fixture_path = tmp_path / "scenarios" / "fixtures" / "strings.json"
    fixture_path.parent.mkdir(parents=True)
    fixture_path.write_text(json.dumps({"strings": dict(scenario_strings)}), encoding="utf-8")
    result = scan(tmp_path, scenario_strings)
    assert result.violations == ()
    assert main([str(tmp_path)]) == 0
    output = capsys.readouterr().out
    assert "listing_title: 1 exact occurrence(s)" in output
    assert "strings-check: 0 violation(s)" in output

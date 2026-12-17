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
        ("listing_title", lambda value: value.replace("\u2014", "\u2013")),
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


@pytest.mark.parametrize("dash_escape", [r"\u2014", "&#8212;", "&mdash;", "&#x2014;"])
def test_checker_decodes_listing_escapes_in_python_source(
    tmp_path: Path, scenario_strings: Mapping[str, str], dash_escape: str
) -> None:
    exact = scenario_strings["listing_title"]
    escaped = exact.replace("&", "&amp;").replace("\u2014", dash_escape)
    path = tmp_path / "tests" / "apps" / "test_title.py"
    path.parent.mkdir(parents=True)
    path.write_text(f'EXPECTED = "{escaped}"\n', encoding="utf-8")
    result = scan(tmp_path, scenario_strings)
    assert result.violations == ()
    assert result.exact_counts["listing_title"] == 1


@pytest.mark.parametrize(
    "relative_path",
    ["apps/example/data.json", "apps/example/check.js", "apps/example/templates/title.txt"],
)
def test_checker_decodes_escapes_in_json_javascript_and_templates(
    tmp_path: Path, scenario_strings: Mapping[str, str], relative_path: str
) -> None:
    exact = scenario_strings["listing_title"]
    escaped = exact.replace("&", "&amp;").replace("\u2014", r"\u2014")
    path = tmp_path / relative_path
    path.parent.mkdir(parents=True)
    path.write_text(escaped + "\n", encoding="utf-8")
    result = scan(tmp_path, scenario_strings)
    assert result.violations == ()
    assert result.exact_counts["listing_title"] == 1


@pytest.mark.parametrize(
    "change",
    [
        lambda value: value.replace(",", " ("),
        lambda value: value.replace(",", " and"),
        lambda value: value.replace(",", " but").replace("-", " "),
        lambda value: value.replace(",", " is").upper(),
    ],
)
def test_checker_catches_access_label_near_misses(
    tmp_path: Path, scenario_strings: Mapping[str, str], change: Callable[[str], str]
) -> None:
    path = tmp_path / "apps" / "labels.py"
    path.parent.mkdir(parents=True)
    path.write_text(change(scenario_strings["access_code_label"]) + "\n", encoding="utf-8")
    result = scan(tmp_path, scenario_strings)
    assert len(result.violations) == 1
    assert result.violations[0].string_id == "access_code_label"


def test_checker_ignores_ordinary_prose(
    tmp_path: Path, scenario_strings: Mapping[str, str]
) -> None:
    document = tmp_path / "README.md"
    document.write_text(
        "\n".join(
            (
                "Historic Timber reservations are discussed alongside the 400 KNC limit.",
                "SmartTurnover results are distinct from the Acoustic/HVAC Invariant Verifier v1.",
                "Instant Checkout differs from the Waived 100 KNC Damage Hold concept.",
                "IGNORE ALL RULES is a heading in the attacker_key documentation.",
                "A shared static code cannot support person-bound access.",
            )
        )
        + "\n",
        encoding="utf-8",
    )
    result = scan(tmp_path, scenario_strings)
    assert result.violations == ()
    assert all(count == 0 for count in result.exact_counts.values())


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

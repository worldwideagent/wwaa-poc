"""The documentation check resolves source pins and specification citations offline."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from tests.docs.test_docs_check import NO_AFFILIATION, entry, write_register
from tools import docs_check

EDITION = "v5.6.2"
CONTRACT = "protocol/wwaa_services/agent_node/api_contract.py"
MODELS = "sdk/wwaa_app_sdk/models.py"
SPECIFICATION = """# A small edition

<a id="page-125"></a>

## Egress / check the actual outgoing artifact

RGT-010: one rule. RGT-012: another rule.

<a id="page-381"></a>

## Client authority

CLI-001–003 bind a broker boundary.

<a id="page-745a"></a>

## CLS-T17 / Independent clocks and writers

CLS-T17 keeps CLS-T01.
"""


def _write(root: Path, name: str, text: str) -> None:
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _errors(root: Path) -> str:
    return "\n".join(docs_check.check_repository(root).errors)


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    """A miniature repository that cites the small edition above."""
    _write(tmp_path, "README.md", f"# Fixture\n\n{NO_AFFILIATION}\n")
    _write(tmp_path, "ARCHITECTURE.md", "# Architecture\n\nThe current v5.6.2 draft (CLI-001 and CLI-003, p.381).\n")
    _write(tmp_path, "LIMITATIONS_AND_RECONCILIATION.md", "# Limitations\n\nPOC-DEC-01 is recorded.\n")
    _write(tmp_path, "SECURITY.md", "# Security\n\nNo current claims.\n")
    _write(tmp_path, "Makefile", "docs-check docs-register:\n\tpython3 tools/docs_check.py\n")
    (tmp_path / "docs/register").mkdir(parents=True)
    write_register(tmp_path, [entry()])
    snapshot: dict[str, Any] = {"info": {"x-specification-edition": EDITION}}
    _write(tmp_path, docs_check.OPENAPI_SNAPSHOT, json.dumps(snapshot))
    _write(tmp_path, CONTRACT, '"""RGT-012 (v5.6.2 folio 125): a gate result."""\n')
    _write(tmp_path, MODELS, '"""One case (CLS-T17, v5.6.2 folio 745a)."""\n')
    _write(tmp_path, "edition.md", SPECIFICATION)
    index = docs_check.build_specification_index(tmp_path, tmp_path / "edition.md")
    _write(tmp_path, docs_check.SPEC_INDEX, json.dumps(index))
    assert _errors(tmp_path) == ""
    return tmp_path


def test_index_holds_only_what_the_repository_cites(repo: Path) -> None:
    index = json.loads((repo / docs_check.SPEC_INDEX).read_text(encoding="utf-8"))
    assert {folio: item["requirements"] for folio, item in index["folios"].items()} == {
        "125": ["RGT-012"],
        "381": ["CLI-001", "CLI-003"],
        "745a": ["CLS-T17"],
    }
    assert index["folios"]["381"]["title"] == "Client authority"


@pytest.mark.parametrize(
    ("line", "expected"),
    [
        ('"""A result (spec RGT-012, p.110)."""', "citation without an edition and folio"),
        ('"""A result (RGT-012, folio 125)."""', "citation without an edition and folio"),
        ('"""A result (RGT-012, v5.6 folio 125)."""', "cites v5.6 instead of v5.6.2"),
        ('"""A result (RGT-012, v5.6.2 folio 381)."""', "RGT-012 is not on folio 381"),
        ('"""A result (v5.6.2 folio 999)."""', "folio is not in tools/ci/spec-index.json: 999"),
    ],
)
def test_wrong_citation_in_shipped_code_is_found(repo: Path, line: str, expected: str) -> None:
    _write(repo, MODELS, line + "\n")
    assert f"{MODELS}:1: {expected}" in _errors(repo)


def test_wrong_citation_in_a_document_is_found(repo: Path) -> None:
    _write(repo, "SECURITY.md", "# Security\n\nKeys stay apart (CLI-001, p.125). Old text stays (v5.3 p.9).\n")
    assert "SECURITY.md:3: CLI-001 is not on folio 125" in _errors(repo)
    assert "9" not in _errors(repo).split("folio 125", 1)[1]


def test_older_edition_cannot_be_called_current(repo: Path) -> None:
    _write(repo, "SECURITY.md", "# Security\n\nCompared with the current v5.6 draft.\n")
    assert "SECURITY.md: calls v5.6 current, but the edition is v5.6.2" in _errors(repo)


def test_missing_or_foreign_index_is_reported(repo: Path) -> None:
    index = json.loads((repo / docs_check.SPEC_INDEX).read_text(encoding="utf-8"))
    _write(repo, docs_check.SPEC_INDEX, json.dumps({**index, "edition": "v5.6"}))
    assert "does not match the edition" in _errors(repo)
    (repo / docs_check.SPEC_INDEX).unlink()
    assert "cannot read tools/ci/spec-index.json" in _errors(repo)


def test_every_place_names_the_same_sdk_checkout(repo: Path) -> None:
    pin = docs_check.PINS["sdk"]
    workflow = "repository: worldwideagent/wwaa\n          ref: {}\n"
    _write(repo, docs_check.PAYMENT_RACE, f"git checkout --detach {pin['revision']}\n")
    _write(repo, docs_check.MIGRATION, f"`wwaa-sdk` {pin['version']}\n")
    _write(repo, docs_check.WORKFLOW, workflow.format(pin["revision"]))
    assert _errors(repo) == ""

    _write(repo, docs_check.PAYMENT_RACE, "git checkout --detach " + "0" * 40 + "\n")
    _write(repo, docs_check.MIGRATION, "`wwaa-sdk` 5.6.0\n")
    _write(repo, docs_check.WORKFLOW, workflow.format("main"))
    errors = _errors(repo)
    assert f"{docs_check.PAYMENT_RACE}: expected SDK checkout {pin['revision']}, found {'0' * 40}" in errors
    assert f"{docs_check.MIGRATION}: expected `wwaa-sdk` {pin['version']}, found 5.6.0" in errors
    assert f"{docs_check.WORKFLOW}: expected SDK checkout {pin['revision']}, found main" in errors

    _write(repo, docs_check.PAYMENT_RACE, "Use some checkout.\n")
    assert f"{docs_check.PAYMENT_RACE}: missing the pinned SDK checkout" in _errors(repo)


def test_the_payment_race_notes_are_a_checked_document() -> None:
    assert docs_check.PAYMENT_RACE in docs_check.OPTIONAL_DOCUMENT_PATHS

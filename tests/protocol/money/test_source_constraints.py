"""Static checks for integer-only, standard-library, domain-neutral sources."""

import ast
import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[3]
PROTOCOL_FILES = [
    ROOT / "protocol/wwaa_core/demurrage_q64.py",
    ROOT / "protocol/wwaa_core/accrual_spec.py",
    *sorted((ROOT / "protocol/wwaa_core/vouch").glob("*.py")),
]
FORBIDDEN_WORDS = (
    "stay",
    "night",
    "guest",
    "host",
    "listing",
    "booking",
    "checkout",
    "rental",
    "damage",
    "cleaning",
    "door",
    "turnover",
)


def imported_roots(tree: ast.AST) -> set[str]:
    roots: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            roots.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            roots.add(node.module.split(".")[0])
    return roots


@pytest.mark.parametrize("path", PROTOCOL_FILES, ids=lambda path: path.name)
def test_protocol_source_uses_only_integer_stdlib_code(path: Path) -> None:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    for node in ast.walk(tree):
        assert not isinstance(node, ast.Constant) or not isinstance(node.value, float)
        assert not isinstance(node.op, ast.Div) if isinstance(node, ast.BinOp) else True
    allowed = set(sys.stdlib_module_names) | {"wwaa_core"}
    assert imported_roots(tree) <= allowed


@pytest.mark.parametrize("path", PROTOCOL_FILES, ids=lambda path: path.name)
def test_protocol_vocabulary_is_domain_neutral(path: Path) -> None:
    text = path.read_text(encoding="utf-8").lower()
    for word in FORBIDDEN_WORDS:
        assert word not in text, f"{path.name} contains forbidden word {word}"


def test_golden_tool_is_independent_and_stdlib_only() -> None:
    path = ROOT / "tools/golden_numbers.py"
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    assert imported_roots(tree) <= set(sys.stdlib_module_names)
    probe = "import importlib.util; raise SystemExit(importlib.util.find_spec('golden_numbers') is None)"
    subprocess.run([sys.executable, "-c", probe], cwd=ROOT / "tools", check=True)
    fixture = json.loads((ROOT / "tests/fixtures/contract/golden_numbers.json").read_text(encoding="utf-8"))
    assert fixture["format"] == "wwaa-poc/money-golden/v1"

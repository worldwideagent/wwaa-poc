"""Static checks for integer-only, standard-library, domain-neutral sources."""

import ast
import json
import re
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
GOLDEN_TOOL = ROOT / "tools/golden_numbers.py"
GOLDEN_FIXTURE = ROOT / "tests/fixtures/contract/golden_numbers.json"

# The arithmetic needs nothing that reads a clock, a file, the network or a random source,
# so the modules it may import are listed, not merely required to be in the standard library.
PURE_IMPORTS = frozenset({
    "__future__",
    "collections.abc",
    "dataclasses",
    "functools",
    "typing",
    "wwaa_core.demurrage_q64",
    "wwaa_core.vouch",
    "wwaa_core.vouch.holds",
})
TOOL_IMPORTS = frozenset({"argparse", "json", "pathlib"})

# Whole words, with their common inflections; names of the story's people and products included.
FORBIDDEN_WORDS = frozenset({
    "stay", "stays", "stayed", "staying",
    "night", "nights", "nightly",
    "guest", "guests",
    "host", "hosts", "hosted", "hosting",
    "listing", "listings",
    "booking", "bookings",
    "checkout", "checkin",
    "rental", "rentals",
    "damage", "damages", "damaged",
    "cleaning",
    "door", "doors",
    "turnover",
    "alex", "maya", "sam", "nomad", "openstay",
})
WORD = re.compile(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])")
SPLIT_CHECK = re.compile(r"check[\s_-](in|out)\b", re.IGNORECASE)


def imported_modules(tree: ast.AST) -> set[str]:
    """Absolute module names a file imports; relative imports stay inside the package."""
    modules: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            modules.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            modules.add(node.module)
    return modules


def arithmetic_violations(tree: ast.AST) -> list[str]:
    """Every place a float could enter: literals, true division, and the float constructors."""
    found: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, float | complex):
            found.append(f"line {node.lineno}: non-integer literal {node.value!r}")
        elif isinstance(node, ast.BinOp | ast.AugAssign) and isinstance(node.op, ast.Div):
            found.append(f"line {node.lineno}: true division")
        elif isinstance(node, ast.Name) and node.id in {"float", "complex"}:
            found.append(f"line {node.lineno}: use of {node.id}")
    return found


def source_violations(source: str, allowed_imports: frozenset[str]) -> list[str]:
    """All findings for one source text: arithmetic first, then imports outside the allowed list."""
    tree = ast.parse(source)
    outside = sorted(imported_modules(tree) - allowed_imports)
    return arithmetic_violations(tree) + [f"import of {module}" for module in outside]


def vocabulary_violations(text: str) -> list[str]:
    """Banned words as whole words: snake_case and camelCase names are split first."""
    words = {word.lower() for word in WORD.findall(text)}
    found = sorted(FORBIDDEN_WORDS & words)
    return found + [match.group(0).lower() for match in SPLIT_CHECK.finditer(text)]


@pytest.mark.parametrize("path", PROTOCOL_FILES, ids=lambda path: path.name)
def test_protocol_source_uses_only_integer_stdlib_code(path: Path) -> None:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    assert source_violations(path.read_text(encoding="utf-8"), PURE_IMPORTS) == []
    # The listed modules are themselves either this package or the standard library.
    roots = {module.split(".")[0] for module in imported_modules(tree)}
    assert roots <= set(sys.stdlib_module_names) | {"wwaa_core"}


@pytest.mark.parametrize("path", PROTOCOL_FILES, ids=lambda path: path.name)
def test_protocol_vocabulary_is_domain_neutral(path: Path) -> None:
    assert vocabulary_violations(path.read_text(encoding="utf-8")) == [], path.name


def test_golden_tool_is_independent_and_stdlib_only() -> None:
    source = GOLDEN_TOOL.read_text(encoding="utf-8")
    assert source_violations(source, TOOL_IMPORTS) == []
    probe = "import importlib.util; raise SystemExit(importlib.util.find_spec('golden_numbers') is None)"
    subprocess.run([sys.executable, "-c", probe], cwd=ROOT / "tools", check=True)
    fixture = json.loads(GOLDEN_FIXTURE.read_text(encoding="utf-8"))
    assert fixture["format"] == "wwaa-poc/money-golden/v1"


def test_checks_catch_planted_violations() -> None:
    """A check that cannot fail proves nothing: each rule must flag a source that breaks it."""
    planted = {
        "rate = 0.04": "non-integer literal",
        "share = total / 3": "true division",
        "total /= 3": "true division",
        "value = float(total)": "use of float",
        "import time": "import of time",
        "import os.path": "import of os.path",
        "from decimal import Decimal": "import of decimal",
        "import requests": "import of requests",
        "from wwaa_core.crypto_pq import sign": "import of wwaa_core.crypto_pq",
    }
    for source, finding in planted.items():
        found = source_violations(source, PURE_IMPORTS)
        assert len(found) == 1 and finding in found[0], (source, found)
    clean = "from dataclasses import dataclass\nfrom . import Leg\nshare = total // 3\nhalf = -(-total // 2)\n"
    assert source_violations(clean, PURE_IMPORTS) == []

    neutral = "payer, payee, hold, fee, slice, bond, lien; checking the same sample in a ghostly outcome"
    assert vocabulary_violations(neutral) == []
    assert vocabulary_violations("the guest's booking") == ["booking", "guest"]
    assert vocabulary_violations("Sam pays Alex") == ["alex", "sam"]
    assert vocabulary_violations("guest_account = hostBond + nightly_fee") == ["guest", "host", "nightly"]
    assert vocabulary_violations("after check-out or check_in") == ["check-out", "check_in"]

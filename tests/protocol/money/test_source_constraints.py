"""Static checks for integer-only, standard-library, domain-neutral sources."""

import ast
import json
import re
import subprocess
import sys
from itertools import pairwise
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
    "wwaa_core.vouch.royalty",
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
# Long enough to be recognised inside a joined name such as guestaccount, without catching ghostly or checking.
JOINED_WORDS = ("booking", "checkout", "damage", "guest", "nightly", "nomad", "openstay", "turnover")
WORD = re.compile(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])")
WORD_GAP = re.compile(r"[\s_-]?")
# Ways to make a float, to reach a file, or to run text that the other checks cannot see.
FORBIDDEN_NAMES = frozenset({
    "float", "complex", "pow", "open", "input", "print", "eval", "exec", "compile", "__import__",
})


def imported_modules(tree: ast.AST, package: str = "") -> set[str]:
    """Every module a file imports; relative imports are resolved against the file's package."""
    modules: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            modules.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            parents = package.split(".")
            base = parents[: len(parents) - node.level + 1] if node.level else []
            modules.add(".".join([*base, *([node.module] if node.module else [])]))
    return modules


def arithmetic_violations(tree: ast.AST) -> list[str]:
    """Float literals, true division, powers that can be fractions, and the forbidden built-ins."""
    found: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, float | complex):
            found.append(f"line {node.lineno}: non-integer literal {node.value!r}")
        elif isinstance(node, ast.BinOp | ast.AugAssign) and isinstance(node.op, ast.Div):
            found.append(f"line {node.lineno}: true division")
        elif isinstance(node, ast.BinOp) and isinstance(node.op, ast.Pow) and not isinstance(node.right, ast.Constant):
            found.append(f"line {node.lineno}: power without a literal exponent")
        elif isinstance(node, ast.Name) and node.id in FORBIDDEN_NAMES:
            found.append(f"line {node.lineno}: use of {node.id}")
    return found


def source_violations(source: str, allowed_imports: frozenset[str], package: str = "") -> list[str]:
    """All findings for one source text: arithmetic first, then imports outside the allowed list."""
    tree = ast.parse(source)
    outside = sorted(imported_modules(tree, package) - allowed_imports)
    return arithmetic_violations(tree) + [f"import of {module}" for module in outside]


def vocabulary_violations(text: str) -> list[str]:
    """Banned words after splitting snake_case and camelCase names, and check + in/out in any spelling."""
    words = {word.lower() for word in WORD.findall(text)}
    found = sorted(word for word in words if word in FORBIDDEN_WORDS or any(part in word for part in JOINED_WORDS))
    spans = list(WORD.finditer(text))
    for first, second in pairwise(spans):
        pair = (first.group().lower(), second.group().lower())
        if pair in {("check", "in"), ("check", "out")} and WORD_GAP.fullmatch(text, first.end(), second.start()):
            found.append(text[first.start() : second.end()].lower())
    return found


@pytest.mark.parametrize("path", PROTOCOL_FILES, ids=lambda path: path.name)
def test_protocol_source_uses_only_integer_stdlib_code(path: Path) -> None:
    source = path.read_text(encoding="utf-8")
    package = ".".join(path.relative_to(ROOT / "protocol").parent.parts)
    assert source_violations(source, PURE_IMPORTS, package) == []
    # The listed modules are themselves either this package or the standard library.
    roots = {module.split(".")[0] for module in imported_modules(ast.parse(source), package)}
    assert roots <= set(sys.stdlib_module_names) | {"wwaa_core"}


@pytest.mark.parametrize("path", PROTOCOL_FILES, ids=lambda path: path.name)
def test_protocol_vocabulary_is_domain_neutral(path: Path) -> None:
    assert vocabulary_violations(path.read_text(encoding="utf-8")) == [], path.name


def test_golden_tool_is_independent_and_stdlib_only(tmp_path: Path) -> None:
    source = GOLDEN_TOOL.read_text(encoding="utf-8")
    assert source_violations(source, TOOL_IMPORTS) == []
    # Isolated mode without site-packages: neither wwaa_core nor any installed package can be imported.
    output = tmp_path / "golden.json"
    command = [sys.executable, "-I", "-S", str(GOLDEN_TOOL), "--output", str(output)]
    subprocess.run(command, cwd=tmp_path, check=True)
    assert output.read_bytes() == GOLDEN_FIXTURE.read_bytes()
    fixture = json.loads(GOLDEN_FIXTURE.read_text(encoding="utf-8"))
    assert fixture["format"] == "wwaa-poc/money-golden/v1"


def test_checks_catch_planted_violations() -> None:
    """A check that cannot fail proves nothing: each rule must flag a source that breaks it."""
    planted = {
        "rate = 0.04": "non-integer literal",
        "share = total / 3": "true division",
        "total /= 3": "true division",
        "value = float(total)": "use of float",
        "rate = 2 ** -1": "power without a literal exponent",
        "rate = pow(2, -1)": "use of pow",
        "data = open(name)": "use of open",
        "half = eval(text)": "use of eval",
        "clock = __import__(name)": "use of __import__",
        "import time": "import of time",
        "import os.path": "import of os.path",
        "from decimal import Decimal": "import of decimal",
        "import requests": "import of requests",
        "from wwaa_core.crypto_pq import sign": "import of wwaa_core.crypto_pq",
        "from ..broker.effects import run": "import of wwaa_core.broker.effects",
        "from .. import crypto_pq": "import of wwaa_core",
    }
    for source, finding in planted.items():
        found = source_violations(source, PURE_IMPORTS, "wwaa_core.vouch")
        assert len(found) == 1 and finding in found[0], (source, found)
    clean = "from dataclasses import dataclass\nfrom . import Leg\nfrom .holds import Hold\n"
    clean += "share = total // 3\nhalf = -(-total // 2)\nsquare = total ** 2\n"
    assert source_violations(clean, PURE_IMPORTS, "wwaa_core.vouch") == []

    neutral = "payer, payee, hold, fee, slice, bond, lien; checking the same sample in a ghostly outcome"
    assert vocabulary_violations(neutral) == []
    assert vocabulary_violations("the guest's booking") == ["booking", "guest"]
    assert vocabulary_violations("Sam pays Alex") == ["alex", "sam"]
    assert vocabulary_violations("guest_account = hostBond + nightly_fee") == ["guest", "host", "nightly"]
    assert vocabulary_violations("after check-out or check_in") == ["check-out", "check_in"]
    assert vocabulary_violations("CheckOutEpoch, check_out_epoch, checkIn") == ["checkout", "check_out", "checkin"]
    assert vocabulary_violations("guestaccount, damageclaim") == ["damageclaim", "guestaccount"]

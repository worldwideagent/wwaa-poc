"""AST boundary test ensuring wwaa_verify2 imports only the Python standard library."""

from __future__ import annotations

import ast
import sys
from pathlib import Path

import pytest
import wwaa_verify2
from wwaa_verify2 import slhdsa

FORBIDDEN_CALLS: frozenset[str] = frozenset({"__import__", "import_module", "exec", "eval"})


def find_non_stdlib_imports(source: str, filename: str = "<memory>") -> list[str]:
    """Walk a Python AST and return any imports outside sys.stdlib_module_names."""
    tree = ast.parse(source, filename=filename)
    allowed = sys.stdlib_module_names | {"wwaa_verify2"}
    violations: list[str] = []

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                top = alias.name.split(".")[0]
                if top not in allowed:
                    violations.append(f"{filename}:{node.lineno}: non-stdlib import {alias.name!r}")
        elif isinstance(node, ast.ImportFrom):
            # Relative imports inside wwaa_verify2 are allowed.
            if node.level > 0:
                continue
            if node.module is None:
                continue
            top = node.module.split(".")[0]
            if top not in allowed:
                violations.append(
                    f"{filename}:{node.lineno}: non-stdlib from-import {node.module!r}"
                )
        elif isinstance(node, ast.Call):
            func = node.func
            if isinstance(func, ast.Name) and func.id in FORBIDDEN_CALLS:
                violations.append(f"{filename}:{node.lineno}: forbidden dynamic call {func.id!r}")
            elif isinstance(func, ast.Attribute) and func.attr in FORBIDDEN_CALLS:
                violations.append(
                    f"{filename}:{node.lineno}: forbidden dynamic call .{func.attr!r}"
                )

    return violations


@pytest.mark.boundary
@pytest.mark.unit
def test_wwaa_verify2_stdlib_only_ast() -> None:
    """Every module in protocol/wwaa_verify2/ may import only Python stdlib modules."""
    pkg_dir = Path(wwaa_verify2.__file__).resolve().parent
    py_files = sorted(pkg_dir.rglob("*.py"))
    assert len(py_files) >= 6, f"expected at least 6 package files, found {py_files}"

    all_violations: list[str] = []
    for path in py_files:
        source = path.read_text(encoding="utf-8")
        all_violations.extend(find_non_stdlib_imports(source, filename=str(path)))

    assert not all_violations, "wwaa_verify2 stdlib-only violation(s):\n" + "\n".join(all_violations)


@pytest.mark.boundary
@pytest.mark.unit
def test_ast_checker_catches_planted_non_stdlib_imports() -> None:
    """Canary self-check: confirm the AST walker fails on forbidden imports."""
    for bad_snippet in (
        "import oqs\n",
        "from rfc8785 import dumps\n",
        "from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305\n",
        "import wwaa_core.canonical\n",
        "from wwaa_ledger import txtypes\n",
        "import importlib\nimportlib.import_module('oqs')\n",
        "__import__('oqs')\n",
    ):
        found = find_non_stdlib_imports(bad_snippet)
        assert found, f"AST checker failed to catch planted violation: {bad_snippet!r}"


@pytest.mark.boundary
@pytest.mark.unit
def test_slhdsa_is_verify_only() -> None:
    """wwaa_verify2.slhdsa exposes verification only: no signing or key generation."""
    public_names = [name for name in dir(slhdsa) if not name.startswith("_")]
    for name in public_names:
        lower = name.lower()
        assert "sign" not in lower, f"unexpected signing symbol in verify-only module: {name}"
        assert "keygen" not in lower, f"unexpected keygen symbol in verify-only module: {name}"
        assert "generate" not in lower, f"unexpected keygen symbol in verify-only module: {name}"

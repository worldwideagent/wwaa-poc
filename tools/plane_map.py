#!/usr/bin/env python3
"""Declare repository planes and discover unmapped paths or Python import roots.

This host-side module uses only the Python 3.9 standard library. Absent declared roots are
normal during the foundation milestones; an present but undeclared root is always an error.
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Tuple

PROTOCOL = "protocol"
BRIDGE = "bridge"
APPLICATION = "application"
HARNESS = "harness"
DEPLOYMENT = "deployment"
TEST = "test"
TOOLING = "tooling"
DOCS = "docs"

PLANES = frozenset(
    {PROTOCOL, BRIDGE, APPLICATION, HARNESS, DEPLOYMENT, TEST, TOOLING, DOCS}
)

# Every expected top-level path is explicit. Only .git itself is excluded from discovery.
TOP_LEVEL_PLANES: Dict[str, str] = {
    ".claude": TOOLING,
    ".dockerignore": DEPLOYMENT,
    ".DS_Store": TOOLING,
    ".env": DEPLOYMENT,
    ".env.example": DEPLOYMENT,
    ".gitignore": TOOLING,
    ".github": TOOLING,
    ".import_linter_cache": TOOLING,
    ".importlinter": TOOLING,
    ".pytest_cache": TOOLING,
    ".ruff_cache": TOOLING,
    ".venv": TOOLING,
    ".worktrees": TOOLING,
    "ARCHITECTURE.md": DOCS,
    "BOUNDARIES.md": DOCS,
    "CONTRIBUTING.md": DOCS,
    "LICENSE": DOCS,
    "NOTICE": DOCS,
    "LIMITATIONS_AND_RECONCILIATION.md": DOCS,
    "Makefile": TOOLING,
    "OWNERS.json": TOOLING,
    "mk": TOOLING,
    "README.md": DOCS,
    "SECURITY.md": DOCS,
    "TRADEMARKS.md": DOCS,
    "apps": APPLICATION,
    "build": TOOLING,
    "deploy": DEPLOYMENT,
    "dist": TOOLING,
    "docker-compose.override.yml": DEPLOYMENT,
    "docker-compose.yml": DEPLOYMENT,
    "docs": DOCS,
    "protocol": PROTOCOL,
    "pyproject.toml": TOOLING,
    "run": DEPLOYMENT,
    "scenarios": HARNESS,
    "scripts": TOOLING,
    "sdk": BRIDGE,
    "tests": TEST,
    "third_party": TOOLING,
    "tools": TOOLING,
}

# Import name -> (path relative to the repository, plane). App distributions have one package.
IMPORT_ROOTS: Dict[str, Tuple[str, str]] = {
    "wwaa_core": ("protocol/wwaa_core", PROTOCOL),
    "wwaa_ledger": ("protocol/wwaa_ledger", PROTOCOL),
    "wwaa_services": ("protocol/wwaa_services", PROTOCOL),
    "wwaa_verify2": ("protocol/wwaa_verify2", PROTOCOL),
    "wwaa_app_sdk": ("sdk/wwaa_app_sdk", BRIDGE),
    "openstay_host": ("apps/openstay_host/openstay_host", APPLICATION),
    "wwaaa_client": ("apps/wwaaa_client/wwaaa_client", APPLICATION),
    "nomad_client": ("apps/nomad_client/nomad_client", APPLICATION),
    "turnover_oracle": ("apps/turnover_oracle/turnover_oracle", APPLICATION),
    "scenarios": ("scenarios", HARNESS),
}

APP_ROOTS = frozenset(
    name for name, (_path, plane) in IMPORT_ROOTS.items() if plane == APPLICATION
)
PROTOCOL_ROOTS = frozenset(
    name for name, (_path, plane) in IMPORT_ROOTS.items() if plane == PROTOCOL
)


def existing_import_roots(root: Path) -> Dict[str, Tuple[str, str]]:
    """Return declared roots whose paths exist, preserving their declared locations."""
    return {
        name: declaration
        for name, declaration in IMPORT_ROOTS.items()
        if (root / declaration[0]).exists()
    }


def _direct_import_roots(source: Path) -> Iterable[Tuple[str, Path]]:
    """Yield immediate packages and modules below one PYTHONPATH source directory."""
    if not source.is_dir():
        return
    for child in source.iterdir():
        if child.name.startswith(".") or child.name == "__pycache__":
            continue
        if child.is_file() and child.suffix == ".py":
            yield child.stem, child
        elif child.is_dir():
            if child.name == "__init__.py":
                continue
            if (child / "__init__.py").is_file() or any(child.rglob("*.py")):
                yield child.name, child


def discover_import_roots(root: Path) -> List[Tuple[str, str]]:
    """Discover import roots at each documented PYTHONPATH location."""
    found = list(_direct_import_roots(root / "protocol"))
    found += list(_direct_import_roots(root / "sdk"))

    apps = root / "apps"
    if apps.is_dir():
        for distribution in apps.iterdir():
            if distribution.is_dir() and not distribution.name.startswith("."):
                found += list(_direct_import_roots(distribution))

    # At repository root only explicit packages and immediate modules are import roots. Namespace
    # directories such as tools/ and deploy/ are host path containers, not project import roots.
    if root.is_dir():
        for child in root.iterdir():
            if child.is_file() and child.suffix == ".py" and not child.name.startswith("."):
                found.append((child.stem, child))
            elif child.is_dir() and (child / "__init__.py").is_file():
                found.append((child.name, child))
    unique = {(name, path.relative_to(root).as_posix()) for name, path in found}
    return sorted(unique)


def check_plane_map(root: Path) -> List[str]:
    """Return findings for unmapped top-level paths and undeclared or misplaced roots."""
    findings: List[str] = []
    if not root.is_dir():
        return [f"{root}:1: PM000 repository root is not a directory"]

    for entry in sorted(root.iterdir(), key=lambda path: path.name):
        if entry.name == ".git":
            continue
        if entry.name not in TOP_LEVEL_PLANES:
            findings.append(f"{entry.name}:1: PM001 unmapped top-level path")

    for name, relative in discover_import_roots(root):
        declaration = IMPORT_ROOTS.get(name)
        if declaration is None:
            findings.append(f"{relative}:1: PM002 undeclared import root {name}")
        elif declaration[0] != relative:
            findings.append(
                f"{relative}:1: PM003 import root {name} is declared at {declaration[0]}"
            )

    for name, (relative, _plane) in IMPORT_ROOTS.items():
        path = root / relative
        if path.exists() and not path.is_dir():
            findings.append(f"{relative}:1: PM003 declared package {name} is not a directory")
    return findings


def main(argv: Optional[List[str]] = None) -> int:
    """Check one repository root and print all plane-map findings."""
    args = list(sys.argv[1:] if argv is None else argv)
    if len(args) > 1:
        print("usage: python3 tools/plane_map.py [repository-root]", file=sys.stderr)
        return 2
    root = Path(args[0] if args else Path(__file__).resolve().parents[1]).resolve()
    findings = check_plane_map(root)
    for finding in findings:
        print(finding)
    if not findings:
        print(f"plane map ok: {len(TOP_LEVEL_PLANES)} paths declared; discovered roots are declared")
    return int(bool(findings))


if __name__ == "__main__":
    raise SystemExit(main())

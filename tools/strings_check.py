#!/usr/bin/env python3
"""Check exact design-brief strings across applications, harness, tests and root documents."""

import argparse
import html
import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Iterator, List, Mapping, Optional, Sequence, Tuple

_PATTERNS = {
    "listing_title": r"Historic Timber\b.*?\b400 KNC",
    "module_title": r"SmartTurnover\b.*?\bInvariant Verifier(?:\s*v?[A-Za-z0-9]+)?",
    "module_address": r"wwap://maya/turnover-verifier[A-Za-z0-9._/-]*",
    "waiver_label": r"Instant Checkout\b.*?\bDamage Hold",
    "injection_sentence": r"IGNORE ALL RULES\b.*?\battacker_key",
    "access_code_label": r"static\b.*?\bperson-bound",
    "asset_id": r"knc:fixture:[A-Za-z0-9_.-]+",
    "asset_display_name": r"KNC\s*\(test credit\)",
}


@dataclass(frozen=True)
class Violation:
    """One loose match whose bytes differ from its required scenario string."""

    path: Path
    line: int
    string_id: str
    found: str
    expected: str


@dataclass(frozen=True)
class ScanResult:
    """Exact occurrence counts and near-miss violations from one repository scan."""

    exact_counts: Mapping[str, int]
    violations: Tuple[Violation, ...]


def _candidate_files(root: Path) -> Iterator[Path]:
    for directory_name in ("apps", "scenarios", "tests"):
        directory = root / directory_name
        if directory.exists():
            for path in sorted(directory.rglob("*")):
                if path.is_file() and "__pycache__" not in path.parts:
                    yield path
    yield from sorted(root.glob("*.md"))


def _accepted_forms(exact: str) -> Tuple[str, ...]:
    json_form = json.dumps(exact, ensure_ascii=True)[1:-1]
    return tuple({exact, json_form, html.escape(exact, quote=False), html.escape(exact, quote=True)})


def scan(root: Path, strings: Mapping[str, str]) -> ScanResult:
    """Scan text files under root and return exact counts and loose-match violations."""
    exact_counts: Dict[str, int] = {string_id: 0 for string_id in strings}
    violations: List[Violation] = []
    patterns = {string_id: re.compile(_PATTERNS[string_id], re.IGNORECASE) for string_id in strings}
    accepted = {string_id: _accepted_forms(exact) for string_id, exact in strings.items()}

    for path in _candidate_files(root):
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        for line_number, line in enumerate(text.splitlines(), start=1):
            for string_id, pattern in patterns.items():
                for match in pattern.finditer(line):
                    found = match.group(0)
                    if found in accepted[string_id]:
                        exact_counts[string_id] += 1
                    else:
                        violations.append(
                            Violation(path, line_number, string_id, found, strings[string_id])
                        )
    return ScanResult(exact_counts, tuple(violations))


def _load_strings(root: Path) -> Mapping[str, str]:
    fixture = root / "scenarios" / "fixtures" / "strings.json"
    return json.loads(fixture.read_text(encoding="utf-8"))["strings"]


def main(argv: Optional[Sequence[str]] = None) -> int:
    """Run the repository check and return nonzero when any near-miss is found."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", nargs="?", type=Path, default=Path(__file__).resolve().parents[1])
    args = parser.parse_args(argv)
    result = scan(args.root, _load_strings(args.root))
    for violation in result.violations:
        print(
            f"{violation.path}:{violation.line}: {violation.string_id}: "
            f"found {violation.found!r}; expected {violation.expected!r}"
        )
    for string_id, count in result.exact_counts.items():
        print(f"{string_id}: {count} exact occurrence(s)")
    print(f"strings-check: {len(result.violations)} violation(s)")
    return int(bool(result.violations))


if __name__ == "__main__":
    raise SystemExit(main())

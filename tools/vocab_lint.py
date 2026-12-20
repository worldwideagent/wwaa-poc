#!/usr/bin/env python3
"""Rule 5 token lint keeping application-domain vocabulary out of protocol/.

The design brief invented this lexical PoC check. It scans Python (including identifiers, strings
and comments), JSON, SQL, templates and every other UTF-8 file below protocol/. Python tokens are
separate units, so adjacent identifiers such as ``check`` and ``in`` never form a banned word.
Matching uses whole snake_case/camelCase tokens, common inflections, and joined forms such as
check_out. Text files also match check-in/check-out phrases. An allowlist entry is scoped by path
glob and requires a written reason; stale entries are errors.
The lint cannot prove that generic-looking data has no application meaning, so schema review is
still required.
"""

from __future__ import annotations

import fnmatch
import io
import re
import sys
import tokenize
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, List, Optional, Set, Tuple

BANNED_TOKENS = frozenset(
    {
        "alex",
        "booking",
        "bookings",
        "checkin",
        "checkout",
        "cleaning",
        "damage",
        "damages",
        "door",
        "doors",
        "guest",
        "guests",
        "host",
        "hosted",
        "hosting",
        "hosts",
        "listing",
        "listings",
        "maya",
        "night",
        "nightly",
        "nights",
        "nomad",
        "openstay",
        "rental",
        "rentals",
        "sam",
        "stay",
        "stayed",
        "staying",
        "stays",
        "turnover",
    }
)
DEFAULT_ALLOWLIST = "tests/boundary/static/protocol_vocab_allowlist.txt"


@dataclass(frozen=True)
class VocabFinding:
    """One vocabulary or allowlist finding."""

    path: str
    line: int
    rule: str
    message: str

    def __str__(self) -> str:
        return f"{self.path}:{self.line}: {self.rule} {self.message}"


@dataclass(frozen=True)
class AllowlistEntry:
    """A path-scoped token exemption and its mandatory human justification."""

    pattern: str
    token: str
    justification: str
    line: int


def _camel_parts(identifier: str) -> Set[str]:
    parts: Set[str] = set()
    for underscore_part in identifier.split("_"):
        matches = re.findall(
            r"[A-Z]+(?=[A-Z][a-z]|\d|$)|[A-Z]?[a-z]+|\d+", underscore_part
        )
        parts.update(match.lower() for match in matches)
    return parts


def _candidate_tokens(identifier: str) -> Set[str]:
    candidates = _camel_parts(identifier) & BANNED_TOKENS
    joined = identifier.replace("_", "").lower()
    if joined in BANNED_TOKENS:
        candidates.add(joined)
    return candidates


def load_allowlist(path: Path) -> Tuple[List[AllowlistEntry], List[VocabFinding]]:
    """Load TAB-separated path glob, token and justification entries."""
    entries: List[AllowlistEntry] = []
    findings: List[VocabFinding] = []
    if not path.is_file():
        return entries, [VocabFinding(str(path), 1, "R5-ALLOWLIST", "allowlist file is missing")]
    for line_number, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        fields = raw.split("\t")
        if len(fields) != 3 or not all(field.strip() for field in fields):
            findings.append(
                VocabFinding(
                    str(path),
                    line_number,
                    "R5-ALLOWLIST",
                    "expected: path-glob<TAB>token<TAB>written justification",
                )
            )
            continue
        pattern, token, justification = (field.strip() for field in fields)
        if token not in BANNED_TOKENS:
            findings.append(
                VocabFinding(
                    str(path), line_number, "R5-ALLOWLIST", f"token {token!r} is not banned"
                )
            )
        if len(justification.split()) < 3:
            findings.append(
                VocabFinding(
                    str(path),
                    line_number,
                    "R5-ALLOWLIST",
                    "justification must explain the non-domain sense in at least three words",
                )
            )
        entries.append(AllowlistEntry(pattern, token, justification, line_number))
    return entries, findings


def _line_occurrences(line: str) -> Iterable[Tuple[int, str]]:
    for match in re.finditer(r"[A-Za-z_][A-Za-z0-9_]*", line):
        for token in sorted(_candidate_tokens(match.group(0))):
            yield match.start(), token
    for match in re.finditer(r"\bcheck[\s-]+out\b|\bcheck[\s-]+in\b", line, re.IGNORECASE):
        yield match.start(), "checkout" if "out" in match.group(0).lower() else "checkin"


def _python_occurrences(
    text: str, path: str
) -> Tuple[List[Tuple[int, int, str]], List[VocabFinding]]:
    occurrences: List[Tuple[int, int, str]] = []
    findings: List[VocabFinding] = []
    try:
        tokens = tokenize.generate_tokens(io.StringIO(text).readline)
        for token in tokens:
            token_kind = tokenize.tok_name.get(token.type, "")
            if token.type == tokenize.NAME:
                for candidate in sorted(_candidate_tokens(token.string)):
                    occurrences.append((token.start[0], token.start[1], candidate))
            elif token.type in {tokenize.STRING, tokenize.COMMENT} or token_kind == "FSTRING_MIDDLE":
                for offset, line in enumerate(token.string.splitlines()):
                    for column, candidate in _line_occurrences(line):
                        leading = token.start[1] if offset == 0 else 0
                        occurrences.append((token.start[0] + offset, leading + column, candidate))
    except (tokenize.TokenError, IndentationError) as error:
        line = error.args[1][0] if len(error.args) > 1 and isinstance(error.args[1], tuple) else 1
        findings.append(VocabFinding(path, line, "R5-SYNTAX", f"cannot tokenize Python: {error}"))
    return occurrences, findings


def lint_vocabulary(root: Path, allowlist_path: Optional[Path] = None) -> List[VocabFinding]:
    """Scan protocol/ and enforce the justified, non-stale vocabulary allowlist."""
    allowlist = allowlist_path or root / DEFAULT_ALLOWLIST
    entries, findings = load_allowlist(allowlist)
    used: Set[int] = set()
    protocol = root / "protocol"
    files = sorted(path for path in protocol.rglob("*") if path.is_file()) if protocol.is_dir() else []
    for path in files:
        if path.name == ".DS_Store" or "__pycache__" in path.parts or path.suffix in {".pyc", ".pyo"}:
            continue
        relative = path.relative_to(root).as_posix()
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError as error:
            findings.append(
                VocabFinding(relative, 1, "R5-ENCODING", f"protocol text is not UTF-8: {error}")
            )
            continue
        if path.suffix == ".py":
            occurrences, syntax_findings = _python_occurrences(text, relative)
            findings += syntax_findings
        else:
            occurrences = [
                (line_number, column, token)
                for line_number, line in enumerate(text.splitlines(), 1)
                for column, token in _line_occurrences(line)
            ]
        for line_number, column, token in occurrences:
            exemption = next(
                (
                    entry
                    for entry in entries
                    if entry.token == token and fnmatch.fnmatchcase(relative, entry.pattern)
                ),
                None,
            )
            if exemption is not None:
                used.add(exemption.line)
                continue
            findings.append(
                VocabFinding(
                    relative,
                    line_number,
                    "R5-VOCAB",
                    f"application-domain token {token!r} at column {column + 1}",
                )
            )
    for entry in entries:
        if entry.line not in used:
            findings.append(
                VocabFinding(
                    str(allowlist),
                    entry.line,
                    "R5-ALLOWLIST-STALE",
                    f"unused exemption {entry.pattern}:{entry.token}",
                )
            )
    return findings


def main(argv: Optional[List[str]] = None) -> int:
    """Lint one repository root, optionally with an explicit allowlist path."""
    args = list(sys.argv[1:] if argv is None else argv)
    if (
        len(args) > 3
        or (args and args[0] == "--allowlist" and len(args) < 2)
        or (len(args) >= 2 and args[0] != "--allowlist")
    ):
        print(
            "usage: python3 tools/vocab_lint.py [repository-root] "
            "or python3 tools/vocab_lint.py --allowlist FILE [repository-root]",
            file=sys.stderr,
        )
        return 2
    allowlist: Optional[Path] = None
    if args and args[0] == "--allowlist":
        allowlist = Path(args[1]).resolve()
        args = args[2:]
    root = Path(args[0] if args else Path(__file__).resolve().parents[1]).resolve()
    findings = lint_vocabulary(root, allowlist)
    for finding in findings:
        print(finding)
    if not findings:
        print("vocabulary lint ok: protocol sources contain no unexempted application-domain tokens")
    return int(bool(findings))


if __name__ == "__main__":
    raise SystemExit(main())

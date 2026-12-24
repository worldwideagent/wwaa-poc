#!/usr/bin/env python3
"""Generate the POC-DEC register and check reviewer documents for stale claims.

Host-side Python 3.9 standard-library tool. With no options it checks the
repository containing this script; ``--write-register`` first regenerates the
Markdown register from its JSON source.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Iterator, List, Mapping, Optional, Sequence, Tuple

DOCUMENT_PATHS = (
    "README.md",
    "ARCHITECTURE.md",
    "LIMITATIONS_AND_RECONCILIATION.md",
    "SECURITY.md",
    "docs/register/POC-DEC.md",
)
MOBILE_REPORT = "docs/design/ACT1-MOBILE.md"
MIGRATION = "docs/design/MIGRATION-5.6.md"
CHECKOUT = "docs/design/CHECKOUT-5.6.md"
PAYMENT_RACE = "docs/design/T17.md"
WORKFLOW = "tools/ci/composition.yml"
# The one place that names the compared sources. The payment race harness reads it too.
PINS = json.loads((Path(__file__).resolve().parent / "ci/pins.json").read_text(encoding="utf-8"))
SPECIFICATION_PINS = PINS["specification"]
SOURCE_PINS = {"wwaa-spec": SPECIFICATION_PINS["v5.6"], "wwaa": PINS["sdk"]["revision"]}
SOURCE_LINK_RE = re.compile(
    r"https://github\.com/worldwideagent/(wwaa-spec|wwaa)/(?:tree|blob)/([^/\s)]+)(?:/docs/(v[0-9.]*[0-9]))?"
)
SDK_VERSION_RE = re.compile(r"`wwaa-sdk`\s+(\d+\.\d+\.\d+)")
SDK_CHECKOUT_RE = re.compile(r"(?:checkout --detach|repository: worldwideagent/wwaa\s+ref:)\s+(\S+)")

# The edition that the API contract cites comes from its OpenAPI snapshot.
OPENAPI_SNAPSHOT = "protocol/schemas/openapi/local_agent_api.v1.openapi.json"
SPEC_INDEX = "tools/ci/spec-index.json"
CITING_SOURCES = (
    "protocol/wwaa_services/agent_node/api_contract.py",
    "protocol/wwaa_core/errors.py",
    "sdk/wwaa_app_sdk/api.py",
    "sdk/wwaa_app_sdk/client.py",
    "sdk/wwaa_app_sdk/closure.py",
    "sdk/wwaa_app_sdk/errors.py",
    "sdk/wwaa_app_sdk/models.py",
    "sdk/wwaa_app_sdk/poller.py",
)
_FOLIO = r"\d+[a-z]?(?:\s?[-\u2013]\s?\d+[a-z]?)?"
FOLIOS_RE = re.compile(r"(?:\bpp?\.\s?|\bfolios?\s)(%s(?:(?:,\s|\sand\s)%s)*)" % (_FOLIO, _FOLIO))
EDITION_FOLIOS_RE = re.compile(r"\b(v\d+(?:\.\d+)+) folios?\s\d")
PAGE_RE = re.compile(r"\bpp?\.\s?\d")
REQUIREMENT_RE = re.compile(r"(?<![A-Za-z-])(?!(?:SHA|AES|RFC|UTF|FIPS|ISO)-)([A-Z]{3,5})-(T?\d{2,3})\b")
REQUIREMENT_RANGE_RE = re.compile(r"\b([A-Z]{3,5})-(T?)(\d{2,3})\s?[-\u2013]\s?(?:\1-)?T?(\d{2,3})\b")
CURRENT_EDITION_RE = re.compile(r"\bcurrent\s+(?:WWAA\s+)?(v\d+(?:\.\d+)+)", re.IGNORECASE)
OPTIONAL_DOCUMENT_PATHS = (
    "LICENSE", "BOUNDARIES.md", "CONTRIBUTING.md", "NOTICE", "TRADEMARKS.md",
    MOBILE_REPORT, "docs/design/DELIVERY.md", MIGRATION, CHECKOUT, PAYMENT_RACE,
)
REGISTER_JSON = "docs/register/poc-dec.v1.json"
REGISTER_MARKDOWN = "docs/register/POC-DEC.md"
REQUIRED_ENTRY_FIELDS = (
    "id",
    "title",
    "brief",
    "specification",
    "poc",
    "why",
    "status",
    "evidence",
)
VALID_STATUSES = frozenset({"decided", "built", "planned"})
OVERCLAIMING_WORDS = (
    "secure",
    "production-ready",
    "conformant",
    "compliant",
    "audited",
    "certified",
    "quantum-safe",
    "endorsed",
    "guarantees",
    "trustless",
    "unhackable",
)

INLINE_CODE_RE = re.compile(r"(?<!`)`([^`\n]+)`(?!`)")
MAKE_RE = re.compile(r"(?<![\w-])make\s+([A-Za-z][A-Za-z0-9_.-]*)")
MAKE_TARGET_RE = re.compile(
    r"^([A-Za-z0-9_.-]+(?:\s+[A-Za-z0-9_.-]+)*)\s*:(?!=)", re.MULTILINE
)
POC_DEC_RE = re.compile(r"\bPOC-DEC-\d{2,}\b")
# A parenthetical planned marker exempts a missing path or make target on that line.
# Forms in the documents: "(planned)", "(still planned)", "(planned; M1)".
PLANNED_RE = re.compile(
    r"\((?:still\s+)?planned(?:\s*[;,:][^)]*)?\s*\)",
    re.IGNORECASE,
)
NOT_IN_REPOSITORY_RE = re.compile(r"\(not in repository\)", re.IGNORECASE)
EMAIL_RE = re.compile(r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b", re.IGNORECASE)
URL_RE = re.compile(r"\bhttps?://[^\s<>]+", re.IGNORECASE)
POSIX_LOCAL_RE = re.compile(
    r"(?<![\w:])/(?:Users|home|private|tmp|var)(?:/[A-Za-z0-9._-]+)*(?![A-Za-z0-9._-])"
)
WINDOWS_LOCAL_RE = re.compile(r"\b[A-Za-z]:[\\/](?:[^/\s\\]+[\\/])*[^/\s\\]+")
QUOTED_RE = re.compile(r'"[^"\n]*"|“[^”\n]*”')
NEGATION_RE = re.compile(
    r"\b(?:not|no|never|without|cannot|can't|unqualified|lacks?)\b", re.IGNORECASE
)
PATH_EXTENSIONS = (
    ".md",
    ".py",
    ".json",
    ".mk",
    ".env",
    ".yml",
    ".yaml",
    ".toml",
    ".lock",
    ".txt",
)
KNOWN_TOP_LEVEL_DIRECTORIES = frozenset(
    {
        ".claude",
        ".import_linter_cache",
        ".pytest_cache",
        ".ruff_cache",
        ".venv",
        ".worktrees",
        "apps",
        "build",
        "deploy",
        "dist",
        "docs",
        "mk",
        "protocol",
        "run",
        "scenarios",
        "scripts",
        "sdk",
        "tests",
        "third_party",
        "tools",
    }
)
KNOWN_ROOT_FILES = frozenset(
    {
        ".DS_Store",
        ".dockerignore",
        ".env",
        ".env.example",
        ".gitignore",
        ".importlinter",
        "ARCHITECTURE.md",
        "BOUNDARIES.md",
        "CONTRIBUTING.md",
        "LICENSE",
        "NOTICE",
        "LIMITATIONS_AND_RECONCILIATION.md",
        "Makefile",
        "OWNERS.json",
        "README.md",
        "SECURITY.md",
        "TRADEMARKS.md",
        "docker-compose.override.yml",
        "docker-compose.yml",
        "pyproject.toml",
    }
)


@dataclass(frozen=True)
class CheckReport:
    """All documentation violations and separate counts for each exemption marker."""

    errors: Tuple[str, ...]
    planned_exemptions: int
    not_in_repository_exemptions: int

    @property
    def ok(self) -> bool:
        """Return whether every rule passed."""
        return not self.errors


def _one_line(value: Any) -> str:
    return " ".join(str(value).split())


def load_register(root: Path) -> Dict[str, Any]:
    """Load the JSON reconciliation register from a repository root."""
    with (root / REGISTER_JSON).open(encoding="utf-8") as handle:
        data = json.load(handle)
    if not isinstance(data, dict):
        raise ValueError("register root must be a JSON object")
    return data


def render_register(register: Mapping[str, Any]) -> str:
    """Render the historical register. Its page citations belong to v5.3 unless they name another edition."""
    entries = register.get("entries")
    if not isinstance(entries, list):
        raise ValueError("register entries must be a list")
    lines = [
        "# POC-DEC reconciliation register",
        "",
        "This file is generated from `docs/register/poc-dec.v1.json` by `make docs-register`. "
        "Edit the JSON source, regenerate this file, and run `make docs-check`.",
        "",
        "Statuses describe this branch: **built** has implementation evidence, **planned** is future "
        "work, and **decided** records a design decision without claiming its implementation. "
        "Specification references are to the public draft WWAA v5.3 by page, unless an entry names a "
        "later edition.",
        "",
    ]
    for entry in entries:
        if not isinstance(entry, dict):
            raise ValueError("each register entry must be an object")
        missing = [field for field in REQUIRED_ENTRY_FIELDS if not _one_line(entry.get(field, ""))]
        if missing:
            raise ValueError("register entry has empty fields: %s" % ", ".join(missing))
        if entry["status"] not in VALID_STATUSES:
            raise ValueError("invalid status for %s: %s" % (entry["id"], entry["status"]))
        lines.extend(
            [
                "## %s — %s" % (entry["id"], _one_line(entry["title"])),
                "",
                "- **Status:** %s" % entry["status"],
                "- **Design brief:** %s" % _one_line(entry["brief"]),
                "- **Specification:** %s" % _one_line(entry["specification"]),
                "- **Proof of concept:** %s" % _one_line(entry["poc"]),
                "- **Why:** %s" % _one_line(entry["why"]),
                "- **Evidence:** %s" % _one_line(entry["evidence"]),
                "",
            ]
        )
    return "\n".join(lines)


def _documents(root: Path, errors: List[str]) -> Dict[str, str]:
    documents: Dict[str, str] = {}
    for name in DOCUMENT_PATHS:
        path = root / name
        if not path.is_file():
            errors.append("required document is missing: %s" % name)
            continue
        documents[name] = path.read_text(encoding="utf-8")
    for name in OPTIONAL_DOCUMENT_PATHS:
        path = root / name
        if path.is_file():
            documents[name] = path.read_text(encoding="utf-8")
    return documents


def _is_repository_path(value: str, root: Path, planned: bool) -> bool:
    if not value or any(character.isspace() for character in value):
        return False
    if "<" in value or ">" in value:
        return False
    if value.startswith(("/", "./", "../")) or "://" in value or ":" in value:
        return False
    if "/" in value:
        return value.split("/", 1)[0] in KNOWN_TOP_LEVEL_DIRECTORIES
    if value in KNOWN_ROOT_FILES or (root / value).is_file():
        return True
    return planned and value.endswith(PATH_EXTENSIONS)


def _check_paths(documents: Mapping[str, str], root: Path, errors: List[str]) -> Tuple[int, int]:
    planned_exemptions = 0
    not_in_repository_exemptions = 0
    for name, text in documents.items():
        for line_number, line in enumerate(text.splitlines(), 1):
            planned = bool(PLANNED_RE.search(line))
            not_in_repository = bool(NOT_IN_REPOSITORY_RE.search(line))
            for match in INLINE_CODE_RE.finditer(line):
                value = match.group(1).strip()
                if not _is_repository_path(value, root, planned):
                    continue
                if (root / value).exists():
                    continue
                if planned:
                    planned_exemptions += 1
                elif not_in_repository:
                    not_in_repository_exemptions += 1
                else:
                    errors.append("%s:%d: repository path does not exist: %s" % (name, line_number, value))
    return planned_exemptions, not_in_repository_exemptions


def _make_targets(root: Path) -> set[str]:
    targets: set[str] = set()
    files = [root / "Makefile"]
    files.extend(sorted((root / "mk").glob("*.mk")))
    for path in files:
        if not path.is_file():
            continue
        text = path.read_text(encoding="utf-8")
        for match in MAKE_TARGET_RE.finditer(text):
            targets.update(match.group(1).split())
    return targets


def _check_make_targets(documents: Mapping[str, str], root: Path, errors: List[str]) -> int:
    targets = _make_targets(root)
    exemptions = 0
    for name, text in documents.items():
        for line_number, line in enumerate(text.splitlines(), 1):
            planned = bool(PLANNED_RE.search(line))
            commands = [match.group(1) for match in INLINE_CODE_RE.finditer(line)]
            if re.match(r"^\s*(?:\$\s*)?make\s", line):
                commands.append(line)
            for command in commands:
                for match in MAKE_RE.finditer(command):
                    target = match.group(1)
                    if target in targets:
                        continue
                    if planned:
                        exemptions += 1
                    else:
                        errors.append("%s:%d: unknown make target: %s" % (name, line_number, target))
    return exemptions


def _entry_ids(register: Mapping[str, Any], errors: List[str]) -> set[str]:
    ids: set[str] = set()
    entries = register.get("entries", [])
    if not isinstance(entries, list):
        errors.append("register entries must be a list")
        return ids
    for entry in entries:
        if not isinstance(entry, dict) or not isinstance(entry.get("id"), str):
            errors.append("register entry has no string id")
            continue
        entry_id = entry["id"]
        if not POC_DEC_RE.fullmatch(entry_id):
            errors.append("invalid register id: %s" % entry_id)
        if entry_id in ids:
            errors.append("duplicate register id: %s" % entry_id)
        ids.add(entry_id)
    return ids


def _check_citations(
    documents: Mapping[str, str], register: Mapping[str, Any], errors: List[str]
) -> None:
    ids = _entry_ids(register, errors)
    cited: set[str] = set()
    for name, text in documents.items():
        for match in POC_DEC_RE.finditer(text):
            entry_id = match.group(0)
            cited.add(entry_id)
            if entry_id not in ids:
                line_number = text.count("\n", 0, match.start()) + 1
                errors.append("%s:%d: unknown register citation: %s" % (name, line_number, entry_id))
    limitations = documents.get("LIMITATIONS_AND_RECONCILIATION.md", "")
    limitations_citations = set(POC_DEC_RE.findall(limitations))
    for entry_id in sorted(ids - limitations_citations):
        errors.append("register entry is not cited in LIMITATIONS_AND_RECONCILIATION.md: %s" % entry_id)


def _check_checkout_references(
    documents: Mapping[str, str], root: Path, errors: List[str]
) -> None:
    """Check the living source links offline, preserving dated decision records."""
    if not (root / "protocol/wwaa_services/agent_node/commerce_close.py").is_file():
        return
    for path in (MIGRATION, CHECKOUT):
        if path not in documents:
            errors.append("required checkout document is missing: %s" % path)
        if f"]({path})" not in documents.get("README.md", ""):
            errors.append("README.md: missing link to %s" % path)

    pinned = set()
    for name in ("README.md", "ARCHITECTURE.md", "BOUNDARIES.md", "SECURITY.md",
                 "LIMITATIONS_AND_RECONCILIATION.md", "docs/design/DELIVERY.md", MIGRATION, CHECKOUT,
                 PAYMENT_RACE):
        for match in SOURCE_LINK_RE.finditer(documents.get(name, "")):
            repo, revision, edition = match.groups()
            expected = SOURCE_PINS[repo]
            if repo == "wwaa-spec" and edition is not None:
                expected = SPECIFICATION_PINS.get(edition, expected)
            if revision != expected:
                errors.append("%s: expected %s revision %s, found %s" % (name, repo, expected, revision))
            elif name == MIGRATION:
                pinned.add(repo)
    for repo in sorted(SOURCE_PINS.keys() - pinned):
        errors.append("%s: missing pinned %s source link" % (MIGRATION, repo))


def _check_sdk_pin(documents: Mapping[str, str], root: Path, errors: List[str]) -> None:
    """Every place that names the public SDK checkout must name the pinned one."""
    pin = PINS["sdk"]
    texts = {name: documents[name] for name in (MIGRATION, PAYMENT_RACE) if name in documents}
    if (root / WORKFLOW).is_file():
        texts[WORKFLOW] = (root / WORKFLOW).read_text(encoding="utf-8")
    for name, text in texts.items():
        checkouts = SDK_CHECKOUT_RE.findall(text)
        if not checkouts and name != MIGRATION:
            errors.append("%s: missing the pinned SDK checkout %s" % (name, pin["revision"]))
        for revision in checkouts:
            if revision != pin["revision"]:
                errors.append("%s: expected SDK checkout %s, found %s" % (name, pin["revision"], revision))
        for version in SDK_VERSION_RE.findall(text):
            if version != pin["version"]:
                errors.append("%s: expected `wwaa-sdk` %s, found %s" % (name, pin["version"], version))


def _folios(text: str) -> List[str]:
    """Expand a list such as ``385-386, 459`` into single folio labels."""
    found: List[str] = []
    for part in re.split(r",\s|\sand\s", text):
        ends = re.split(r"\s?[-\u2013]\s?", part)
        if len(ends) == 2 and ends[0].isdigit() and ends[1].isdigit():
            found.extend(str(number) for number in range(int(ends[0]), int(ends[1]) + 1))
        else:
            found.extend(ends)
    return found


def _specification_citations(
    documents: Mapping[str, str], root: Path
) -> Iterator[Tuple[str, int, List[str], List[str]]]:
    """Yield file, line, requirement ids and folios for each sentence that cites a folio."""
    texts = {name: text for name, text in documents.items() if name != REGISTER_MARKDOWN}
    for name in CITING_SOURCES:
        if (root / name).is_file():
            texts[name] = (root / name).read_text(encoding="utf-8")
    for name, text in texts.items():
        for line_number, line in enumerate(text.splitlines(), 1):
            for sentence in re.split(r"(?<=[a-z0-9)`])\.\s+(?=[A-Z`])|\s\|\s", line):
                cited = [folio for match in FOLIOS_RE.finditer(sentence) for folio in _folios(match.group(1))]
                if cited and "v5.3" not in sentence:
                    ids = ["-".join(parts) for parts in REQUIREMENT_RE.findall(sentence)]
                    yield name, line_number, ids, cited


def _specification_edition(root: Path) -> Optional[str]:
    path = root / OPENAPI_SNAPSHOT
    if not path.is_file():
        return None
    edition = json.loads(path.read_text(encoding="utf-8"))["info"].get("x-specification-edition")
    return edition if isinstance(edition, str) else ""


def _check_specification_citations(documents: Mapping[str, str], root: Path, errors: List[str]) -> None:
    """Resolve requirement ids and folios offline against the committed index of the edition."""
    edition = _specification_edition(root)
    if edition is None:
        return
    try:
        index = json.loads((root / SPEC_INDEX).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        errors.append("cannot read %s: %s" % (SPEC_INDEX, exc))
        return
    if index["edition"] != edition or index["revision"] != SPECIFICATION_PINS.get(edition):
        errors.append("%s: does not match the edition in %s: %s" % (SPEC_INDEX, OPENAPI_SNAPSHOT, edition))
    folios = index["folios"]
    for name, line, ids, cited in _specification_citations(documents, root):
        unknown = [folio for folio in cited if folio not in folios]
        if unknown:
            errors.append("%s:%d: folio is not in %s: %s" % (name, line, SPEC_INDEX, ", ".join(unknown)))
            continue
        for requirement in ids:
            if not any(requirement in folios[folio]["requirements"] for folio in cited):
                errors.append("%s:%d: %s is not on folio %s" % (name, line, requirement, ", ".join(cited)))
    for name in CITING_SOURCES:
        path = root / name
        if path.is_file():
            _check_source_editions(name, path.read_text(encoding="utf-8"), edition, errors)
    for name, text in documents.items():
        for match in CURRENT_EDITION_RE.finditer(text):
            if match.group(1) != edition:
                errors.append("%s: calls %s current, but the edition is %s" % (name, match.group(1), edition))


def _check_source_editions(name: str, text: str, edition: str, errors: List[str]) -> None:
    """Code that ships to SDK users names the edition next to every folio."""
    for line_number, line in enumerate(text.splitlines(), 1):
        named = EDITION_FOLIOS_RE.findall(line)
        if PAGE_RE.search(line) or len(named) != len(FOLIOS_RE.findall(line)):
            errors.append("%s:%d: citation without an edition and folio" % (name, line_number))
        for found in named:
            if found != edition:
                errors.append("%s:%d: cites %s instead of %s" % (name, line_number, found, edition))


def _requirements_on(text: str) -> set[str]:
    found = {"-".join(parts) for parts in REQUIREMENT_RE.findall(text)}
    for prefix, kind, first, last in REQUIREMENT_RANGE_RE.findall(text):
        for value in range(int(first), int(last) + 1):
            found.add("%s-%s%0*d" % (prefix, kind, len(first), value))
    return found


def build_specification_index(root: Path, specification: Path) -> Dict[str, Any]:
    """Look up the folios that this repository cites in the Markdown edition of the specification."""
    raw = specification.read_bytes()
    pages: Dict[str, List[str]] = {}
    folio = ""
    for line in raw.decode("utf-8").splitlines():
        anchor = re.search(r'<a id="page-(\d+[a-z]?)"', line)
        if anchor:
            folio = anchor.group(1)
            pages[folio] = []
        elif folio:
            pages[folio].append(line)
    entries: Dict[str, Dict[str, Any]] = {}
    for name, line_number, ids, cited in _specification_citations(_documents(root, []), root):
        for number in cited:
            if number not in pages:
                raise ValueError("%s:%d: the specification has no folio %s" % (name, line_number, number))
            title = next((row.lstrip("# ") for row in pages[number] if row.startswith("#")), "")
            entry = entries.setdefault(number, {"title": title, "requirements": []})
            present = _requirements_on("\n".join(pages[number])) & set(ids)
            entry["requirements"] = sorted(set(entry["requirements"]) | present)
    edition = _specification_edition(root) or ""
    return {
        "edition": edition,
        "revision": SPECIFICATION_PINS.get(edition),
        "sha256": hashlib.sha256(raw).hexdigest(),
        "folios": entries,
    }


def _without_quoted_requirements(text: str) -> str:
    lines = []
    for line in text.splitlines():
        if line.lstrip().startswith(">"):
            lines.append("")
        else:
            lines.append(QUOTED_RE.sub("", line))
    return "\n".join(lines)


def _clause_is_negated(sentence: str, position: int) -> bool:
    start = 0
    for boundary in re.finditer(r"[,;:]|\bbut\b", sentence, re.IGNORECASE):
        if position < boundary.start():
            return bool(NEGATION_RE.search(sentence[start : boundary.start()]))
        if position >= boundary.end():
            start = boundary.end()
    return bool(NEGATION_RE.search(sentence[start:]))


def _check_overclaiming(documents: Mapping[str, str], errors: List[str]) -> None:
    word_re = re.compile(r"\b(?:%s)\b" % "|".join(map(re.escape, OVERCLAIMING_WORDS)), re.IGNORECASE)
    for name, original in documents.items():
        text = _without_quoted_requirements(original)
        for line_number, line in enumerate(text.splitlines(), 1):
            for sentence in re.split(r"(?<=[.!?])\s+", line):
                for match in word_re.finditer(sentence):
                    if _clause_is_negated(sentence, match.start()):
                        continue
                    errors.append(
                        "%s:%d: overclaiming word needs negation or a quoted requirement: %s"
                        % (name, line_number, match.group(0))
                    )


def _check_affiliation(documents: Mapping[str, str], errors: List[str]) -> None:
    readme = " ".join(documents.get("README.md", "").split())
    required = (
        "not a reference implementation",
        "has no affiliation with Airbnb, Mozilla or NIST",
    )
    for phrase in required:
        if phrase not in readme:
            errors.append("README.md: missing no-affiliation statement fragment: %s" % phrase)


def _check_addresses_and_paths(documents: Mapping[str, str], errors: List[str]) -> None:
    for name, text in documents.items():
        without_urls = URL_RE.sub("", text)
        for line_number, line in enumerate(without_urls.splitlines(), 1):
            email = EMAIL_RE.search(line)
            if email:
                errors.append("%s:%d: e-mail address is not allowed: %s" % (name, line_number, email.group(0)))
            local = POSIX_LOCAL_RE.search(line) or WINDOWS_LOCAL_RE.search(line)
            if local:
                errors.append("%s:%d: absolute local path is not allowed: %s" % (name, line_number, local.group(0)))


def _check_ruling_disclosures(
    documents: Mapping[str, str], root: Path, errors: List[str]
) -> None:
    limitations = " ".join(documents.get("LIMITATIONS_AND_RECONCILIATION.md", "").split()).lower()
    targets = _make_targets(root)
    if "web" in targets:
        if not ("make web" in limitations and "docker inspect" in limitations and "token" in limitations):
            errors.append(
                "LIMITATIONS_AND_RECONCILIATION.md: missing disclosure that `make web` passes a per-run "
                "hooks token as container environment visible to `docker inspect`"
            )
        if not ("make down volumes=1" in limitations and "genesis" in limitations):
            errors.append(
                "LIMITATIONS_AND_RECONCILIATION.md: missing disclosure that resetting the demo or "
                "changing the hooks switch needs `make down VOLUMES=1` because genesis records it"
            )

    has_live_stack = (
        (root / "protocol/wwaa_services/agent_node/runtime/gate_runner.py").is_file()
        and (root / "protocol/wwaa_services/isolated_signer").is_dir()
        and (root / "deploy/compose.apps.yml").is_file()
    )
    if has_live_stack:
        stale_limitations = (
            "not connected to a node",
            "no gate or signer daemon exists",
            "sql journal plus local two-of-three signed checkpoint blocks and issuer finality are planned",
            "discovery, quote, gate, durable recovery, applications, and ledger integration are planned",
        )
        for phrase in stale_limitations:
            if phrase in limitations:
                errors.append(
                    "LIMITATIONS_AND_RECONCILIATION.md: stale claim contradicted by the compose stack: %s"
                    % phrase
                )

    rulings_path = root / "docs/design/RULINGS.md"
    if not rulings_path.is_file():
        return
    rulings = " ".join(rulings_path.read_text(encoding="utf-8").split()).lower()
    if "per-deal recipient" in rulings:
        required = ("per-deal", "one directory recipient", "discover", "separate approval", "zero spending")
        if not all(phrase in limitations for phrase in required):
            errors.append(
                "LIMITATIONS_AND_RECONCILIATION.md: explain per-deal DISCOVER scope and "
                "the verifier's separate zero spending approval"
            )
    if "refusing ids the node did not issue" in rulings:
        needed = (
            "release_rule_digest",
            "completion_predicate_digest",
            "dispute_policy_digest",
            "node-issued",
            "registered roles",
            "signed catalogue",
        )
        if not all(phrase in limitations for phrase in needed):
            errors.append(
                "LIMITATIONS_AND_RECONCILIATION.md: explain node-issued rule, predicate and dispute "
                "digests, registered roles and the signed catalogue"
            )
    if "nine blocks is a target" in rulings:
        if not (
            ("nine-block" in limitations or "nine blocks" in limitations)
            and "target" in limitations
            and ("counted" in limitations or "not an acceptance gate" in limitations or "not a gate" in limitations)
        ):
            errors.append(
                "LIMITATIONS_AND_RECONCILIATION.md: missing ruling 22 disclosure that the nine-block "
                "budget is a target, not a gate (blocks are counted)"
            )
    if "who releases the refundable hold" in rulings:
        if not (
            "payee" in limitations
            and "hold_release" in limitations
            and ("time limit" in limitations or "hold's time limit" in limitations)
        ):
            errors.append(
                "LIMITATIONS_AND_RECONCILIATION.md: missing ruling 23 disclosure that the payee alone "
                "releases the refundable hold before its time limit"
            )


def _check_stack_consistency(
    documents: Mapping[str, str], root: Path, errors: List[str]
) -> None:
    targets = _make_targets(root)
    readme = " ".join(documents.get("README.md", "").split()).lower()
    if {"images", "up", "web"}.issubset(targets) and (root / "deploy/compose.apps.yml").is_file():
        for command in ("make images", "make up", "make web", "make down volumes=1"):
            if command not in readme:
                errors.append("README.md: missing stack command documentation: %s" % command)
        stale_readme = (
            "there is no node-connected application or ledger stack",
            "not yet connected to a node",
            "using `sdk/wwaa_app_sdk` (planned)",
        )
        for phrase in stale_readme:
            if phrase in readme:
                errors.append("README.md: stale claim contradicted by the compose stack: %s" % phrase)

    architecture = " ".join(documents.get("ARCHITECTURE.md", "").split()).lower()
    has_arch_services = (
        (root / "protocol/wwaa_services/agent_node/runtime/gate_runner.py").is_file()
        and (root / "protocol/wwaa_services/owner_console").is_dir()
        and (root / "deploy/compose.protocol.yml").is_file()
        and (root / "sdk/wwaa_app_sdk").is_dir()
    )
    if has_arch_services:
        stale_arch = (
            "have not yet run together as a stack",
            "there is no gate, node api, signer daemon, or owner console on this branch",
            "none of these service containers is defined on this branch",
            "`sdk/wwaa_app_sdk` (planned)",
            "`cold-device` container (planned)",
        )
        for phrase in stale_arch:
            if phrase in architecture:
                errors.append(
                    "ARCHITECTURE.md: stale claim contradicted by defined stack services: %s" % phrase
                )

    security = " ".join(documents.get("SECURITY.md", "").split()).lower()
    if (root / "deploy/images/Dockerfile.app").is_file():
        for phrase in ("no application service image exists", "not yet against a running node"):
            if phrase in security:
                errors.append("SECURITY.md: stale claim contradicted by built app images and node tests: %s" % phrase)
    if "web" in targets:
        if not (
            "make web" in security
            and "bearer token" in security
            and "docker inspect" in security
            and ("advance" in security or "drop" in security)
        ):
            errors.append(
                "SECURITY.md: missing threat-model coverage for the live demo control hooks bearer token under `make web`"
            )

    protocol_dir = root / "protocol"
    if protocol_dir.is_dir():
        readme_raw = documents.get("README.md", "")
        for htmx_file in sorted(protocol_dir.rglob("htmx.min.js")):
            rel_dir = htmx_file.parent.relative_to(root).as_posix() + "/"
            if rel_dir not in readme_raw:
                errors.append("README.md: missing third-party htmx notice for %s" % rel_dir)


# Phrases that deny the verified Act 1 run. The M1 gate staying open is a separate fact.
_STALE_ACT1_CLAIMS = (
    "full act 1 acceptance has not yet passed",
    "act 1 acceptance has not yet passed",
    "act 1 end-to-end acceptance has not yet passed",
    "act 1 stack acceptance has not yet passed",
    "act 1 end-to-end acceptance is still in progress and does not pass",
    "does not pass on the stack yet",
    "act 1 acceptance is still pending",
    "act 1 end-to-end acceptance is still pending",
    "act 1 acceptance pending",
    "being brought to a full act 1 end-to-end",
    "no full act 1 or four-act stack run has passed",
    "no end-to-end timing has been measured",
)
_ACT1_STATUS_REQUIRED = (
    "walk act 1 yourself",
    "act 1 runs end to end on the stack",
    "make act1",
    "by hand",
    "still open",
    "automated stack audit",
    "tests/e2e",
    "make demo",
    "make test-stack",
    "make audit",
    "375",
)
_M1_GATE_DONE_RE = re.compile(
    r"\bm1 (?:acceptance )?gate (?:has passed|is complete|passed)\b"
    r"|\bmilestone m1 (?:has passed|is complete|passed)\b",
    re.IGNORECASE,
)
_LATER_ACT_RE = re.compile(r"\bact(?:s)?\s+[2-4]\b", re.IGNORECASE)
_LATER_ACT_DONE_RE = re.compile(r"\b(?:runs|ran|passed)\b", re.IGNORECASE)
_LATER_ACT_HELD_RE = re.compile(
    r"\b(?:plans?|planned|remain|unmet|open|not|never|without)\b",
    re.IGNORECASE,
)
_BOUNDARY_RESULT_RE = re.compile(r"\b(?:passed|failed|green)\b", re.IGNORECASE)
_BOUNDARY_HELD_RE = re.compile(
    r"\b(?:not|no|never|without|remain|pending|open)\b",
    re.IGNORECASE,
)
_ACT1_REVIEW_DOCS = (
    MOBILE_REPORT,
    "README.md",
    "ARCHITECTURE.md",
    "LIMITATIONS_AND_RECONCILIATION.md",
    "SECURITY.md",
    "docs/register/POC-DEC.md",
)


def _normalized(text: str) -> str:
    return " ".join(text.split()).lower()


def _later_act_overclaim(sentence: str) -> bool:
    """True when a sentence says Act 2, 3, or 4 runs or has passed."""
    if _LATER_ACT_RE.search(sentence) is None or _LATER_ACT_DONE_RE.search(sentence) is None:
        return False
    return _LATER_ACT_HELD_RE.search(sentence) is None


def _boundaries_result_claim(sentence: str) -> bool:
    """True when a sentence reports a pass or fail for the runtime boundary probes."""
    lowered = sentence.lower()
    if "boundaries-stack" not in lowered or _BOUNDARY_RESULT_RE.search(sentence) is None:
        return False
    return _BOUNDARY_HELD_RE.search(sentence) is None


def _check_act1_claims(documents: Mapping[str, str], root: Path, errors: List[str]) -> None:
    """Once the scripted Act 1 exists, forbid denying that run or closing the M1 gate."""
    targets = _make_targets(root)
    if "act1" not in targets or not (root / "scenarios/narrative/act1.json").is_file():
        return
    demo_targets = {"demo", "audit", "test-stack"}
    if demo_targets <= targets:
        if not documents.get(MOBILE_REPORT, "").strip() or MOBILE_REPORT not in documents.get("README.md", ""):
            errors.append("README.md: link to a recorded Act 1 mobile check in %s" % MOBILE_REPORT)
        for line in documents.get("README.md", "").splitlines():
            if PLANNED_RE.search(line) and demo_targets.intersection(MAKE_RE.findall(line)):
                errors.append("README.md: installed Act 1 command described as planned")
    for name in _ACT1_REVIEW_DOCS:
        text = documents.get(name)
        if text is None:
            continue
        normalized = _normalized(text)
        for phrase in _STALE_ACT1_CLAIMS:
            if phrase in normalized:
                errors.append("%s: stale Act 1 claim: %s" % (name, phrase))
        for line in text.splitlines():
            for sentence in re.split(r"(?<=[.!?])\s+", line):
                gate = _M1_GATE_DONE_RE.search(sentence)
                if gate is not None and not _clause_is_negated(sentence, gate.start()):
                    errors.append("%s: overclaim that the M1 gate has passed" % name)
                if _later_act_overclaim(sentence):
                    errors.append("%s: overclaim that a later act runs or has passed" % name)
                if _boundaries_result_claim(sentence):
                    errors.append("%s: overclaim of a make boundaries-stack result" % name)
    readme = _normalized(documents.get("README.md", ""))
    missing = [phrase for phrase in _ACT1_STATUS_REQUIRED if phrase not in readme]
    if missing:
        errors.append("README.md: Act 1 status omits: %s" % ", ".join(missing))


def check_repository(root: Path) -> CheckReport:
    """Check all document rules under root without modifying any files."""
    root = root.resolve()
    errors: List[str] = []
    documents = _documents(root, errors)
    register: Dict[str, Any] = {}
    try:
        register = load_register(root)
        _check_citations(documents, register, errors)
        expected = render_register(register)
        actual_path = root / REGISTER_MARKDOWN
        if actual_path.is_file() and actual_path.read_text(encoding="utf-8") != expected:
            errors.append("docs/register/POC-DEC.md is stale; run make docs-register")
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        errors.append("cannot load or render register: %s" % exc)

    planned_exemptions, not_in_repository_exemptions = _check_paths(documents, root, errors)
    planned_exemptions += _check_make_targets(documents, root, errors)
    _check_overclaiming(documents, errors)
    _check_affiliation(documents, errors)
    _check_addresses_and_paths(documents, errors)
    _check_checkout_references(documents, root, errors)
    _check_sdk_pin(documents, root, errors)
    _check_specification_citations(documents, root, errors)
    _check_ruling_disclosures(documents, root, errors)
    _check_stack_consistency(documents, root, errors)
    _check_act1_claims(documents, root, errors)
    return CheckReport(tuple(errors), planned_exemptions, not_in_repository_exemptions)


def main(argv: Optional[Sequence[str]] = None) -> int:
    """Run the checker or regenerate the register before checking it."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--write-register", action="store_true")
    parser.add_argument(
        "--write-spec-index", type=Path, metavar="MARKDOWN",
        help="rebuild %s from the Markdown edition of the specification" % SPEC_INDEX,
    )
    args = parser.parse_args(argv)
    if args.write_spec_index:
        try:
            index = build_specification_index(args.root, args.write_spec_index)
        except (OSError, ValueError) as exc:
            print("docs-check: %s" % exc, file=sys.stderr)
            return 1
        text = json.dumps(index, indent=2, sort_keys=True) + "\n"
        (args.root / SPEC_INDEX).write_text(text, encoding="utf-8")
    if args.write_register:
        try:
            register = load_register(args.root)
            output = args.root / REGISTER_MARKDOWN
            output.parent.mkdir(parents=True, exist_ok=True)
            output.write_text(render_register(register), encoding="utf-8")
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            print("docs-register: %s" % exc, file=sys.stderr)
            return 1
    report = check_repository(args.root)
    for error in report.errors:
        print("docs-check: %s" % error, file=sys.stderr)
    if not report.ok:
        print(
            "docs-check: FAILED (%d problems, %d planned exemptions, %d not-in-repository exemptions)"
            % (len(report.errors), report.planned_exemptions, report.not_in_repository_exemptions),
            file=sys.stderr,
        )
        return 1
    print(
        "docs-check: OK (%d documents, %d planned exemptions, %d not-in-repository exemptions)"
        % (
            sum(1 for name in DOCUMENT_PATHS + OPTIONAL_DOCUMENT_PATHS if (args.root / name).is_file()),
            report.planned_exemptions,
            report.not_in_repository_exemptions,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

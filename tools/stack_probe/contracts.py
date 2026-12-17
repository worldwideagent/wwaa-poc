# ruff: noqa: UP006, UP031, UP035, UP045
"""Committed OpenAPI snapshots used by runtime probes."""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Dict, Iterable, List, Tuple

SNAPSHOT_FILES = {
    "api": "local_agent_api.v1.openapi.json",
    "inspect": "inspect.v1.openapi.json",
    "owner": "owner.v1.openapi.json",
    "hooks_node": "hooks_node.v1.openapi.json",
    "hooks_sequencer": "hooks_sequencer.v1.openapi.json",
    "ledger": "ledger_sequencer.v1.openapi.json",
    "border": "wwap_border.v1.openapi.json",
    "validator": "ledger_validator.v1.openapi.json",
}


def snapshot_root() -> Path:
    return Path(__file__).resolve().parents[2] / "protocol" / "schemas" / "openapi"


def load_snapshots() -> Dict[str, Dict]:
    loaded = {}
    for name, filename in SNAPSHOT_FILES.items():
        with (snapshot_root() / filename).open("r", encoding="utf-8") as handle:
            loaded[name] = json.load(handle)
    return loaded


def routes(document: Dict, method: str = "get") -> List[str]:
    return [
        path
        for path, operations in (document.get("paths") or {}).items()
        if method.lower() in operations
    ]


def operation_capabilities(document: Dict) -> List[Tuple[str, str, str]]:
    classified = []
    for path, operations in sorted((document.get("paths") or {}).items()):
        for method, operation in sorted(operations.items()):
            if method.lower() not in ("get", "post", "put", "patch", "delete"):
                continue
            classified.append((method.upper(), path, str(operation.get("x-wwaa-capability") or "")))
    return classified


def iter_paths(documents: Iterable[Dict]) -> Iterable[str]:
    for document in documents:
        for path in (document.get("paths") or {}):
            yield path


def concrete_route_exists(document: Dict, concrete: str, method: str = "get") -> bool:
    path = concrete.split("?", 1)[0]
    for template, operations in (document.get("paths") or {}).items():
        if method.lower() not in operations:
            continue
        pattern = "^" + re.sub(r"\{[^/]+\}", "[^/]+", template) + "$"
        if re.match(pattern, path):
            return True
    return False

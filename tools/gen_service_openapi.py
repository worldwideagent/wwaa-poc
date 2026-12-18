#!/usr/bin/env python3
"""Generate and drift-check OpenAPI 3.1 snapshots for all internal protocol services.

Host-side script: Python 3.9 standard library and docker CLI only.
Exports every non-Local-Agent-API service OpenAPI schema inside the existing
``wwaa-poc/protocol-test:local`` container (no network, read-only mount):

- ``protocol/schemas/openapi/wwap_border.v1.openapi.json``
- ``protocol/schemas/openapi/owner.v1.openapi.json``
- ``protocol/schemas/openapi/inspect.v1.openapi.json``
- ``protocol/schemas/openapi/hooks_node.v1.openapi.json``
- ``protocol/schemas/openapi/hooks_sequencer.v1.openapi.json``
- ``protocol/schemas/openapi/ledger_sequencer.v1.openapi.json``
- ``protocol/schemas/openapi/ledger_validator.v1.openapi.json``
- ``protocol/schemas/openapi/inspector_pages.v1.routes.json`` (published HTML/JSON routes of the inspector app)

Use ``--check`` to fail non-zero if any committed snapshot drifts from the
live contract routers or inspector route table.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from typing import Any, Dict, List, Optional, Sequence

IMAGE = "wwaa-poc/protocol-test:local"

SNAPSHOT_DIR_REL = os.path.join("protocol", "schemas", "openapi")

EXPORTER_SNIPPET = """
import contextlib, io, json, sys
with contextlib.redirect_stdout(io.StringIO()):
    from fastapi.routing import APIRoute
    from starlette.routing import Mount
    from wwaa_services.agent_node.border_contract import export_border_openapi
    from wwaa_services.agent_node.hooks_contract import (
        export_node_hooks_openapi,
        export_sequencer_hooks_openapi,
    )
    from wwaa_services.agent_node.mesh_contract import (
        export_inspect_openapi,
        export_owner_openapi,
    )
    from wwaa_services.inspector.anchors import VerificationAnchors
    from wwaa_services.inspector.app import create_app as create_inspector_app
    from wwaa_services.ledger_node.contract import (
        SequencerClient,
        export_sequencer_openapi,
        export_validator_openapi,
    )


def _export_inspector_routes():
    ledger = SequencerClient("http://ledger-sequencer:7200")
    try:
        anchors = VerificationAnchors(
            validator_set={},
            key_records={},
            execution_domain_digest="",
            genesis_digest="",
            validator_set_digest="",
            node_urls={},
            ledger_url="http://ledger-sequencer:7200",
            demo_hooks_enabled=False,
        )
        app = create_inspector_app(ledger=ledger, nodes={}, anchors=anchors)
    finally:
        ledger.close()

    routes = []
    mounts = []
    for route in app.routes:
        if isinstance(route, APIRoute):
            ret = str(route.endpoint.__annotations__.get("return", ""))
            if "dict" in ret:
                content_type = "application/json"
            elif "FileResponse" in ret:
                content_type = "text/javascript" if route.path.endswith(".js") else "application/octet-stream"
            elif "RedirectResponse" in ret:
                content_type = None
            else:
                content_type = "text/html; charset=utf-8"
            for method in sorted(route.methods or ()):
                if method in {"HEAD", "OPTIONS"}:
                    continue
                routes.append(
                    {
                        "content_type": content_type,
                        "method": method,
                        "name": route.name,
                        "path": route.path,
                    }
                )
        elif isinstance(route, Mount):
            mounts.append({"name": route.name, "path": route.path})

    routes.sort(key=lambda item: (item["path"], item["method"]))
    mounts.sort(key=lambda item: item["path"])
    return {
        "docs_disabled": app.docs_url is None and app.redoc_url is None and app.openapi_url is None,
        "mounts": mounts,
        "network": "edge",
        "port": 8080,
        "routes": routes,
        "schema": "wwaa-poc/inspector.routes/1",
        "service": "inspector",
    }


bundle = {
    "wwap_border.v1.openapi.json": export_border_openapi(),
    "owner.v1.openapi.json": export_owner_openapi(),
    "inspect.v1.openapi.json": export_inspect_openapi(),
    "hooks_node.v1.openapi.json": export_node_hooks_openapi(),
    "hooks_sequencer.v1.openapi.json": export_sequencer_hooks_openapi(),
    "ledger_sequencer.v1.openapi.json": export_sequencer_openapi(),
    "ledger_validator.v1.openapi.json": export_validator_openapi(),
    "inspector_pages.v1.routes.json": _export_inspector_routes(),
}
sys.stdout.write(json.dumps(bundle, sort_keys=True, ensure_ascii=True))
""".strip()


def repo_root() -> str:
    here = os.path.dirname(os.path.abspath(__file__))
    return os.path.dirname(here)


def serialize_json(document: Dict[str, Any]) -> bytes:
    """Byte-stable ASCII JSON matching ``tools/gen_schemas.py``."""
    text = json.dumps(document, indent=2, sort_keys=True, ensure_ascii=True) + "\n"
    return text.encode("ascii")


def export_bundle_via_docker(root: str) -> Dict[str, Dict[str, Any]]:
    """Run the inline exporter inside the network-less protocol-test container."""
    protocol = os.path.join(root, "protocol")
    cmd = [
        "docker",
        "run",
        "--rm",
        "--network",
        "none",
        "--read-only",
        "--tmpfs",
        "/tmp",
        "-v",
        protocol + ":/work/protocol:ro",
        "-e",
        "PYTHONPATH=/work/protocol",
        "-e",
        "PYTHONDONTWRITEBYTECODE=1",
        "-w",
        "/work",
        IMAGE,
        "python",
        "-c",
        EXPORTER_SNIPPET,
    ]
    proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if proc.returncode != 0:
        sys.stderr.write(proc.stderr.decode("utf-8", "replace"))
        raise SystemExit(proc.returncode)
    try:
        parsed = json.loads(proc.stdout.decode("utf-8"))
    except ValueError as exc:
        sys.stderr.write(proc.stderr.decode("utf-8", "replace"))
        raise SystemExit("service OpenAPI export did not return valid JSON: %s" % exc) from exc
    return parsed


def files_from_bundle(bundle: Dict[str, Dict[str, Any]]) -> Dict[str, bytes]:
    return {
        os.path.join(SNAPSHOT_DIR_REL, filename): serialize_json(document)
        for filename, document in sorted(bundle.items())
    }


def write_all(root: str, files: Dict[str, bytes]) -> None:
    for rel, raw in files.items():
        path = os.path.join(root, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as handle:
            handle.write(raw)


def check_all(root: str, files: Dict[str, bytes]) -> List[str]:
    mismatches: List[str] = []
    for rel, expected in sorted(files.items()):
        path = os.path.join(root, rel)
        if not os.path.exists(path):
            mismatches.append(rel + " missing")
            continue
        with open(path, "rb") as handle:
            current = handle.read()
        if current != expected:
            mismatches.append(rel + " differs")
    return mismatches


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Regenerate or drift-check internal service OpenAPI snapshots."
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Fail non-zero if any committed service OpenAPI snapshot differs.",
    )
    args = parser.parse_args(argv)
    root = repo_root()
    files = files_from_bundle(export_bundle_via_docker(root))

    if args.check:
        bad = check_all(root, files)
        if bad:
            sys.stderr.write("Service OpenAPI drift detected:\n")
            for line in bad:
                sys.stderr.write("  " + line + "\n")
            return 1
        print("service-openapi-check ok (%d snapshots in sync)" % len(files))
        return 0

    write_all(root, files)
    print("service-openapi-update wrote %d snapshots" % len(files))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

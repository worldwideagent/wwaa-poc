"""Snapshot drift, route table, docs-off, vocab, GET-only inspect, and env-gated hooks tests."""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi import FastAPI
from wwaa_services.agent_node.border_contract import (
    SyncASGITransport,
    create_border_app,
    export_border_openapi,
    live_route_table,
    serialize_openapi,
)
from wwaa_services.agent_node.hooks_contract import (
    create_node_hooks_app,
    create_sequencer_hooks_app,
    export_node_hooks_openapi,
    export_sequencer_hooks_openapi,
)
from wwaa_services.agent_node.mesh_contract import (
    create_inspect_app,
    create_owner_app,
    export_inspect_openapi,
    export_owner_openapi,
)
from wwaa_services.ledger_node.contract import (
    create_sequencer_app,
    create_validator_app,
    export_sequencer_openapi,
    export_validator_openapi,
)

from tools.vocab_lint import BANNED_TOKENS

REPO_ROOT = Path(__file__).resolve().parents[3]
OPENAPI_DIR = REPO_ROOT / "protocol" / "schemas" / "openapi"
HTTP_METHODS = {"get", "post", "put", "patch", "delete"}

SERVICE_SPECS: list[tuple[str, Callable[[], FastAPI], Callable[[], dict[str, Any]]]] = [
    ("wwap_border.v1.openapi.json", create_border_app, export_border_openapi),
    ("owner.v1.openapi.json", create_owner_app, export_owner_openapi),
    ("inspect.v1.openapi.json", create_inspect_app, export_inspect_openapi),
    (
        "hooks_node.v1.openapi.json",
        lambda: create_node_hooks_app(enabled=True),
        export_node_hooks_openapi,
    ),
    (
        "hooks_sequencer.v1.openapi.json",
        lambda: create_sequencer_hooks_app(enabled=True),
        export_sequencer_hooks_openapi,
    ),
    ("ledger_sequencer.v1.openapi.json", create_sequencer_app, export_sequencer_openapi),
    ("ledger_validator.v1.openapi.json", create_validator_app, export_validator_openapi),
]


def _iter_strings(obj: Any, path: str = "$") -> list[tuple[str, str]]:
    found: list[tuple[str, str]] = []
    if isinstance(obj, str):
        found.append((path, obj))
    elif isinstance(obj, dict):
        for k, v in obj.items():
            found.append((f"{path}.{k}", str(k)))
            found.extend(_iter_strings(v, f"{path}.{k}"))
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            found.extend(_iter_strings(item, f"{path}[{idx}]"))
    return found


def _camel_snake_tokens(text: str) -> set[str]:
    tokens: set[str] = set()
    for ident in re.findall(r"[A-Za-z_][A-Za-z0-9_]*", text):
        tokens.add(ident.replace("_", "").lower())
        for part in ident.split("_"):
            for m in re.findall(r"[A-Z]+(?=[A-Z][a-z]|\d|$)|[A-Z]?[a-z]+|\d+", part):
                tokens.add(m.lower())
    return tokens


@pytest.mark.unit
@pytest.mark.boundary
@pytest.mark.parametrize(("filename", "app_factory", "exporter"), SERVICE_SPECS)
def test_service_snapshot_matches_live_export_and_route_table(
    filename: str,
    app_factory: Callable[[], FastAPI],
    exporter: Callable[[], dict[str, Any]],
) -> None:
    snap_path = OPENAPI_DIR / filename
    assert snap_path.is_file(), f"missing OpenAPI snapshot {filename}"
    committed = snap_path.read_bytes()
    generated = serialize_openapi(exporter())
    assert committed == generated, f"snapshot drift in {filename}; run tools/gen_service_openapi.py"

    app = app_factory()
    live = live_route_table(app)
    doc = json.loads(committed.decode("ascii"))
    snap_routes: dict[tuple[str, str], str] = {}
    for path, path_item in doc["paths"].items():
        for method, op in path_item.items():
            if method.lower() in HTTP_METHODS:
                snap_routes[(method.upper(), path)] = op["operationId"]

    assert live == snap_routes
    assert len(live) > 0
    assert len(set(live.values())) == len(live)


@pytest.mark.unit
@pytest.mark.boundary
@pytest.mark.parametrize(("filename", "app_factory", "_exporter"), SERVICE_SPECS)
def test_service_apps_disable_docs_redoc_and_openapi(
    filename: str,
    app_factory: Callable[[], FastAPI],
    _exporter: Callable[[], dict[str, Any]],
) -> None:
    app = app_factory()
    paths = {path for _m, path in live_route_table(app)}
    for forbidden in ("/docs", "/redoc", "/openapi.json", "/docs/oauth2-redirect"):
        assert forbidden not in paths

    with httpx.Client(base_url="http://service", transport=SyncASGITransport(app)) as client:
        for forbidden in ("/docs", "/redoc", "/openapi.json"):
            resp = client.get(forbidden)
            assert resp.status_code == 404, f"{filename} exposed {forbidden}"
            assert resp.headers["content-type"].startswith("application/problem+json")


@pytest.mark.unit
@pytest.mark.boundary
@pytest.mark.parametrize(("filename", "_app_factory", "_exporter"), SERVICE_SPECS)
def test_service_snapshots_contain_no_rental_vocab_or_floats(
    filename: str,
    _app_factory: Callable[[], FastAPI],
    _exporter: Callable[[], dict[str, Any]],
) -> None:
    doc = json.loads((OPENAPI_DIR / filename).read_text(encoding="utf-8"))
    offenders: list[str] = []
    for loc, text in _iter_strings(doc):
        hits = _camel_snake_tokens(text) & BANNED_TOKENS
        if hits:
            offenders.append(f"{loc}: {sorted(hits)} in {text!r}")
    assert not offenders, f"rental vocab in {filename}:\n" + "\n".join(offenders)

    for name, defn in doc.get("components", {}).get("schemas", {}).items():
        if defn.get("type") == "object" and "properties" in defn:
            assert defn.get("additionalProperties") is False, f"{filename}:{name} missing extra=forbid"
        for loc, text in _iter_strings(defn, name):
            if loc.endswith(".type"):
                assert text != "number", f"float JSON type forbidden at {filename}:{loc}"


@pytest.mark.unit
@pytest.mark.boundary
def test_inspection_routes_are_strictly_get_only() -> None:
    app = create_inspect_app()
    routes = live_route_table(app)
    assert len(routes) >= 4
    for method, path in routes:
        assert method == "GET", f"non-GET inspection route {method} {path}"
        assert path.startswith("/inspect/v1/")

    with httpx.Client(base_url="http://node:7000", transport=SyncASGITransport(app)) as client:
        for method in ("POST", "PUT", "PATCH", "DELETE"):
            resp = client.request(method, "/inspect/v1/flow", json={})
            assert resp.status_code == 405


@pytest.mark.unit
@pytest.mark.boundary
def test_hooks_apps_have_zero_routes_unless_flag_is_set(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("WWAA_DEMO_HOOKS", raising=False)
    node_off = create_node_hooks_app()
    seq_off = create_sequencer_hooks_app()
    assert live_route_table(node_off) == {}
    assert live_route_table(seq_off) == {}

    with httpx.Client(base_url="http://node:7900", transport=SyncASGITransport(node_off)) as client:
        r1 = client.post("/demo/v1/faults", json={"fault": "drop_ack_once"})
        r2 = client.get("/demo/v1/log")
        assert r1.status_code == 404
        assert r1.headers["content-type"].startswith("application/problem+json")
        assert r2.status_code == 404

    with httpx.Client(base_url="http://seq:7900", transport=SyncASGITransport(seq_off)) as client:
        r3 = client.post("/demo/v1/clock/advance", json={"hours": 1})
        assert r3.status_code == 404
        assert r3.headers["content-type"].startswith("application/problem+json")

    monkeypatch.setenv("WWAA_DEMO_HOOKS", "0")
    assert live_route_table(create_node_hooks_app()) == {}
    assert live_route_table(create_sequencer_hooks_app()) == {}

    monkeypatch.setenv("WWAA_DEMO_HOOKS", "1")
    assert len(live_route_table(create_node_hooks_app())) == 2
    assert len(live_route_table(create_sequencer_hooks_app())) == 2

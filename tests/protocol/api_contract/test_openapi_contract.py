"""Contract tests for the Local Agent API v1 OpenAPI snapshot and boundary rules.

Verifies rule 5 (no rental vocabulary), rule 9 (closed capabilities, no signing /
keys / promotion commit / ledger write / webhook routes), and rule 12 (live
route table equals the committed OpenAPI snapshot byte-for-byte, docs off).
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest
from starlette.testclient import TestClient
from wwaa_core.actions import ActionKind
from wwaa_core.errors import ApiErrorCode, Decision, ReasonCode, Stage, SubState
from wwaa_core.types.bundle import CAPABILITIES
from wwaa_services.agent_node.api_contract import (
    ROUTE_CAPABILITIES,
    create_agent_api_app,
    export_openapi_schema,
    live_route_table,
    serialize_openapi_schema,
)

from tools.vocab_lint import BANNED_TOKENS

REPO_ROOT = Path(__file__).resolve().parents[3]
PROTOCOL_SNAPSHOT = REPO_ROOT / "protocol" / "schemas" / "openapi" / "local_agent_api.v1.openapi.json"
SDK_SNAPSHOT = REPO_ROOT / "sdk" / "wwaa_app_sdk" / "openapi" / "local_agent_api.v1.openapi.json"

HTTP_METHODS = {"get", "post", "put", "patch", "delete"}

FORBIDDEN_PATH_FRAGMENTS = (
    "/sign",
    "/keys",
    "/key",
    "/commit",
    "/ledger",
    "/handlers",
    "/webhook",
    "/docs",
    "/redoc",
    "/openapi",
    "/debug",
    "/admin",
    "/slash",
    "/epoch",
)

FORBIDDEN_SCHEMA_TOKENS = frozenset(
    {
        "private_key",
        "secret_key",
        "signing_key",
        "kem_secret",
        "raw_sign",
        "sign_bytes",
        "promotion_commit",
        "ledger_write",
    }
)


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
        joined = ident.replace("_", "").lower()
        tokens.add(joined)
        for part in ident.split("_"):
            for m in re.findall(r"[A-Z]+(?=[A-Z][a-z]|\d|$)|[A-Z]?[a-z]+|\d+", part):
                tokens.add(m.lower())
    return tokens


@pytest.mark.unit
@pytest.mark.boundary
def test_snapshot_matches_live_export_byte_for_byte() -> None:
    assert PROTOCOL_SNAPSHOT.is_file(), "committed OpenAPI snapshot is missing"
    committed = PROTOCOL_SNAPSHOT.read_bytes()
    generated = serialize_openapi_schema()
    assert committed == generated, (
        "OpenAPI snapshot drift: run `python3 tools/gen_sdk.py` to refresh"
    )
    assert SDK_SNAPSHOT.is_file(), "SDK copy of OpenAPI snapshot is missing"
    assert SDK_SNAPSHOT.read_bytes() == committed


@pytest.mark.unit
@pytest.mark.boundary
def test_live_route_table_equals_snapshot_exactly() -> None:
    app = create_agent_api_app()
    live = live_route_table(app)
    snapshot = json.loads(PROTOCOL_SNAPSHOT.read_text(encoding="utf-8"))

    snapshot_routes: dict[tuple[str, str], str] = {}
    for path, path_item in snapshot["paths"].items():
        for method, op in path_item.items():
            if method.lower() in HTTP_METHODS:
                snapshot_routes[(method.upper(), path)] = op["operationId"]

    assert live == snapshot_routes
    assert set(live.keys()) == set(ROUTE_CAPABILITIES.keys())
    assert len(set(live.values())) == len(live), "duplicate operationId detected"


@pytest.mark.unit
@pytest.mark.boundary
def test_fastapi_docs_redoc_and_openapi_routes_are_switched_off() -> None:
    app = create_agent_api_app()
    live_paths = {path for _method, path in live_route_table(app)}
    for forbidden in ("/docs", "/redoc", "/openapi.json", "/docs/oauth2-redirect"):
        assert forbidden not in live_paths

    client = TestClient(app)
    for forbidden in ("/docs", "/redoc", "/openapi.json"):
        resp = client.get(forbidden)
        assert resp.status_code == 404
        assert resp.headers["content-type"].startswith("application/problem+json")


@pytest.mark.unit
@pytest.mark.boundary
def test_live_route_table_catches_hidden_routes() -> None:
    """Negative control: a hidden include_in_schema=False route must appear in live_route_table."""
    app = create_agent_api_app()

    @app.get("/agent/v1/_secret_debug", include_in_schema=False)
    async def _hidden() -> dict[str, str]:
        return {"ok": "no"}

    live = live_route_table(app)
    assert ("GET", "/agent/v1/_secret_debug") in live


@pytest.mark.unit
@pytest.mark.boundary
def test_every_route_declares_closed_capability_and_no_handler_capability() -> None:
    snapshot = json.loads(PROTOCOL_SNAPSHOT.read_text(encoding="utf-8"))
    assert tuple(snapshot["x-wwaa-capabilities"]) == CAPABILITIES
    assert "handler" not in snapshot["x-wwaa-capabilities"]

    for path, path_item in snapshot["paths"].items():
        for method, op in path_item.items():
            if method.lower() not in HTTP_METHODS:
                continue
            assert "x-wwaa-capability" in op, f"{method.upper()} {path} missing x-wwaa-capability"
            cap = op["x-wwaa-capability"]
            assert cap in CAPABILITIES, f"{method.upper()} {path} uses invalid capability {cap!r}"
            assert ROUTE_CAPABILITIES[(method.upper(), path)] == cap


@pytest.mark.unit
@pytest.mark.boundary
def test_no_rental_vocabulary_in_routes_or_schemas() -> None:
    snapshot = json.loads(PROTOCOL_SNAPSHOT.read_text(encoding="utf-8"))
    offenders: list[str] = []
    for loc, text in _iter_strings(snapshot):
        hits = _camel_snake_tokens(text) & BANNED_TOKENS
        if hits:
            offenders.append(f"{loc}: {sorted(hits)} in {text!r}")
    assert not offenders, "rental vocabulary leaked into OpenAPI schema:\n" + "\n".join(offenders)


@pytest.mark.unit
@pytest.mark.boundary
def test_no_secret_keys_signing_commit_ledger_or_webhook_surfaces() -> None:
    snapshot = json.loads(PROTOCOL_SNAPSHOT.read_text(encoding="utf-8"))
    for path in snapshot["paths"]:
        lower = path.lower()
        for fragment in FORBIDDEN_PATH_FRAGMENTS:
            assert fragment not in lower, f"forbidden route fragment {fragment!r} in {path!r}"

    for loc, text in _iter_strings(snapshot):
        lower = text.lower()
        for bad in FORBIDDEN_SCHEMA_TOKENS:
            assert bad not in lower, f"forbidden token {bad!r} at {loc}: {text!r}"

    # No route has HTTP PUT (webhooks / handler registration are forbidden).
    for path, path_item in snapshot["paths"].items():
        assert "put" not in path_item, f"unexpected PUT route {path}"


@pytest.mark.unit
@pytest.mark.boundary
def test_core_registries_and_strict_schema_rules_mirrored() -> None:
    snapshot = export_openapi_schema()
    schemas = snapshot["components"]["schemas"]

    assert set(schemas["ActionKind"]["enum"]) == {k.value for k in ActionKind}
    assert set(schemas["Decision"]["enum"]) == {d.value for d in Decision}
    assert set(schemas["SubState"]["enum"]) == {s.value for s in SubState}
    assert set(schemas["Stage"]["enum"]) == {s.value for s in Stage}
    assert set(schemas["ReasonCode"]["enum"]) == {r.value for r in ReasonCode}

    problem_codes = set(schemas["ProblemDetail"]["properties"]["code"]["enum"])
    assert {e.value for e in ApiErrorCode}.issubset(problem_codes)
    assert {"NOT_FOUND", "NOT_IMPLEMENTED"}.issubset(problem_codes)

    # Every object schema with properties must set additionalProperties: false,
    # and no schema property anywhere may have type "number" (floats are forbidden).
    for name, defn in schemas.items():
        if defn.get("type") == "object" and "properties" in defn:
            assert defn.get("additionalProperties") is False, f"{name} missing additionalProperties: false"
        for loc, text in _iter_strings(defn, name):
            if loc.endswith(".type"):
                assert text != "number", f"float JSON type 'number' forbidden at {loc}"

    # Every POST operation requires Idempotency-Key header.
    for path, path_item in snapshot["paths"].items():
        if "post" not in path_item:
            continue
        params = path_item["post"].get("parameters", [])
        idem = [p for p in params if p.get("in") == "header" and p.get("name") == "Idempotency-Key"]
        assert len(idem) == 1 and idem[0].get("required") is True, (
            f"POST {path} must require Idempotency-Key header"
        )

    # Amendment 5 reason codes must be present in the exported ReasonCode enum.
    assert "OPERATION_ID_MISMATCH" in schemas["ReasonCode"]["enum"]
    assert "APPROVAL_CONSUMED" in schemas["ReasonCode"]["enum"]


_AMOUNT_FIELD_NAMES = frozenset(
    {
        "amount",
        "price",
        "fee",
        "principal_amount",
        "carry_amount",
        "locked_amount",
        "live_amount",
        "max_amount",
        "limit_amount",
        "spent_amount",
        "held_amount",
        "unknown_amount",
        "remaining_amount",
        "booked",
        "live",
        "disputed_amount",
        "gross_amount",
        "payee_amount",
        "demurrage",
        "rebate",
        "returned",
        "payer_net_cost",
        "max_total",
        "carry_buffer_total",
        "seller_lien",
        "refundable_hold_principal",
        "payer_receives_limit",
        "payee_receives_limit",
        "proposed_payer_amount",
        "proposed_payee_amount",
        "per_use_amount",
        "commons_demurrage",
    }
)


def _display_string_schema(schema: dict[str, Any]) -> dict[str, Any]:
    """Unwrap a nullable display field so pattern and description stay visible."""
    if schema.get("type") == "string":
        return schema
    branches = [branch for branch in schema.get("anyOf", ()) if branch.get("type") == "string"]
    if len(branches) == 1:
        merged = dict(branches[0])
        if "description" not in merged and isinstance(schema.get("description"), str):
            merged["description"] = schema["description"]
        return merged
    return schema


def _collect_reachable_schema_names(
    schema: Any,
    all_schemas: dict[str, Any],
    seen: set[str],
) -> None:
    if isinstance(schema, dict):
        ref = schema.get("$ref")
        if isinstance(ref, str) and ref.startswith("#/components/schemas/"):
            name = ref.split("/")[-1]
            if name not in seen:
                seen.add(name)
                if name in all_schemas:
                    _collect_reachable_schema_names(all_schemas[name], all_schemas, seen)
        for val in schema.values():
            _collect_reachable_schema_names(val, all_schemas, seen)
    elif isinstance(schema, list):
        for item in schema:
            _collect_reachable_schema_names(item, all_schemas, seen)


@pytest.mark.unit
@pytest.mark.boundary
def test_every_response_amount_field_has_required_display_twin() -> None:
    """Ruling 17: every amount field on any 2xx response model has a required <f>_display twin."""
    snapshot = export_openapi_schema()
    schemas = snapshot["components"]["schemas"]

    response_schema_names: set[str] = set()
    for path_item in snapshot["paths"].values():
        for method, op in path_item.items():
            if method.lower() not in HTTP_METHODS:
                continue
            for code_str, resp in op.get("responses", {}).items():
                if code_str.isdigit() and 200 <= int(code_str) < 300:
                    _collect_reachable_schema_names(resp, schemas, response_schema_names)

    checked_pairs: list[tuple[str, str]] = []
    for name in sorted(response_schema_names):
        defn = schemas.get(name, {})
        props = defn.get("properties", {})
        required = set(defn.get("required", ()))
        for prop_name in sorted(props):
            if prop_name not in _AMOUNT_FIELD_NAMES:
                continue
            display_name = f"{prop_name}_display"
            assert display_name in props, f"{name}.{prop_name} missing sibling {display_name}"
            if prop_name in required:
                assert display_name in required, f"{name}.{display_name} must be required"
            display_schema = _display_string_schema(props[display_name])
            assert display_schema.get("type") == "string", f"{name}.{display_name} must be string"
            assert "pattern" in display_schema, f"{name}.{display_name} missing display format pattern"
            desc = display_schema.get("description", "")
            assert "KNC" in desc and "six" in desc.lower(), (
                f"{name}.{display_name} description must document six decimal places and KNC label"
            )
            checked_pairs.append((name, display_name))

    assert len(checked_pairs) >= 20

    # Request input models must NOT require callers (apps) to supply _display strings.
    for req_model in (
        "ProtocolTermsInput",
        "TermsFeeLine",
        "TermsHoldLine",
        "TermsRightsDependency",
        "AssetLimitView",
        "ActionLimitView",
    ):
        req_props = schemas[req_model].get("properties", {})
        assert not any(k.endswith("_display") for k in req_props), (
            f"request input model {req_model} must not carry _display fields"
        )

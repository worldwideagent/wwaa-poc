#!/usr/bin/env python3
"""Generate the Local Agent API v1 OpenAPI snapshot and SDK files.

Host-side script: Python 3.9 standard library and docker CLI only.
Exports the OpenAPI JSON from ``protocol/wwaa_services/agent_node/api_contract.py``
inside the existing ``wwaa-poc/protocol-test:local`` container (no network,
read-only mount), then generates:

- ``protocol/schemas/openapi/local_agent_api.v1.openapi.json``
- ``sdk/wwaa_app_sdk/openapi/local_agent_api.v1.openapi.json`` (byte-identical)
- ``sdk/wwaa_app_sdk/models.py`` (Pydantic v2 models; no protocol imports)
- ``sdk/wwaa_app_sdk/api.py`` (low-level httpx bindings for every operationId)

Use ``--check`` to fail non-zero if any committed file drifts from the
regenerated output. Use ``--from-snapshot`` to regenerate SDK files directly
from the committed OpenAPI snapshot without invoking Docker.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

IMAGE = "wwaa-poc/protocol-test:local"

PROTOCOL_SNAPSHOT_REL = os.path.join(
    "protocol", "schemas", "openapi", "local_agent_api.v1.openapi.json"
)
SDK_SNAPSHOT_REL = os.path.join(
    "sdk", "wwaa_app_sdk", "openapi", "local_agent_api.v1.openapi.json"
)
SDK_MODELS_REL = os.path.join("sdk", "wwaa_app_sdk", "models.py")
SDK_API_REL = os.path.join("sdk", "wwaa_app_sdk", "api.py")

HTTP_METHODS = ("get", "post", "put", "patch", "delete")


def repo_root() -> str:
    here = os.path.dirname(os.path.abspath(__file__))
    return os.path.dirname(here)


def serialize_json(document: Dict[str, Any]) -> bytes:
    """Byte-stable ASCII JSON matching ``api_contract.serialize_openapi_schema``."""
    text = json.dumps(document, indent=2, sort_keys=True, ensure_ascii=True) + "\n"
    return text.encode("ascii")


def export_openapi_via_docker(root: str) -> bytes:
    """Run ``api_contract`` inside the network-less protocol-test image."""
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
        "-m",
        "wwaa_services.agent_node.api_contract",
    ]
    proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if proc.returncode != 0:
        sys.stderr.write(proc.stderr.decode("utf-8", "replace"))
        raise SystemExit(proc.returncode)
    try:
        parsed = json.loads(proc.stdout.decode("utf-8"))
    except ValueError as exc:
        sys.stderr.write(proc.stderr.decode("utf-8", "replace"))
        raise SystemExit("OpenAPI export did not return valid JSON: %s" % exc) from exc
    return serialize_json(parsed)


def _ref_name(ref: str) -> str:
    prefix = "#/components/schemas/"
    if not ref.startswith(prefix):
        raise ValueError("unsupported $ref: %r" % (ref,))
    return ref[len(prefix) :]


def _collect_refs(schema: Any, out: Set[str]) -> None:
    if isinstance(schema, dict):
        if "$ref" in schema:
            out.add(_ref_name(schema["$ref"]))
        for value in schema.values():
            _collect_refs(value, out)
    elif isinstance(schema, list):
        for item in schema:
            _collect_refs(item, out)


def _toposort_schemas(schemas: Dict[str, Dict[str, Any]]) -> Tuple[List[str], List[str]]:
    enums: List[str] = []
    models: Dict[str, Set[str]] = {}
    for name in sorted(schemas):
        defn = schemas[name]
        if "enum" in defn and "properties" not in defn:
            enums.append(name)
        else:
            deps: Set[str] = set()
            _collect_refs(defn, deps)
            deps.discard(name)
            models[name] = {d for d in deps if d in schemas and d not in enums}

    ordered_models: List[str] = []
    remaining = {name: set(deps) for name, deps in models.items()}
    while remaining:
        ready = sorted(name for name, deps in remaining.items() if not deps)
        if not ready:
            ready = [sorted(remaining)[0]]
        for name in ready:
            ordered_models.append(name)
            remaining.pop(name)
            for deps in remaining.values():
                deps.discard(name)
    return enums, ordered_models


def _is_null_schema(schema: Dict[str, Any]) -> bool:
    return schema.get("type") == "null"


def _schema_to_type_and_constraints(
    schema: Dict[str, Any],
) -> Tuple[str, Dict[str, Any], bool]:
    """Return ``(python_type_expr, field_kwargs, is_nullable)`` for one OpenAPI schema."""
    if "$ref" in schema:
        return _ref_name(schema["$ref"]), {}, False

    if "anyOf" in schema:
        branches = schema["anyOf"]
        non_null = [b for b in branches if not _is_null_schema(b)]
        has_null = len(non_null) < len(branches)
        if len(non_null) == 1:
            base_type, constraints, _ = _schema_to_type_and_constraints(non_null[0])
            if has_null:
                return f"{base_type} | None", constraints, True
            return base_type, constraints, False
        parts = [_schema_to_type_and_constraints(b)[0] for b in non_null]
        if has_null:
            parts.append("None")
        return " | ".join(parts), {}, has_null

    if "const" in schema:
        return f"Literal[{schema['const']!r}]", {}, False

    if "enum" in schema:
        vals = ", ".join(repr(v) for v in schema["enum"])
        return f"Literal[{vals}]", {}, False

    kind = schema.get("type")
    if kind == "string":
        constraints: Dict[str, Any] = {}
        if "pattern" in schema:
            constraints["pattern"] = schema["pattern"]
        if "minLength" in schema:
            constraints["min_length"] = schema["minLength"]
        if "maxLength" in schema:
            constraints["max_length"] = schema["maxLength"]
        return "str", constraints, False
    if kind == "integer":
        constraints = {}
        if "minimum" in schema:
            constraints["ge"] = schema["minimum"]
        if "maximum" in schema:
            constraints["le"] = schema["maximum"]
        return "int", constraints, False
    if kind == "boolean":
        return "bool", {}, False
    if kind == "array":
        item_type, _, _ = _schema_to_type_and_constraints(schema.get("items", {}))
        constraints = {}
        if "minItems" in schema:
            constraints["min_length"] = schema["minItems"]
        if "maxItems" in schema:
            constraints["max_length"] = schema["maxItems"]
        return f"list[{item_type}]", constraints, False
    if kind == "object":
        return "dict[str, Any]", {}, False
    return "Any", {}, False


def _enum_member_name(value: str) -> str:
    cleaned = []
    for ch in value:
        if ch.isalnum():
            cleaned.append(ch.upper())
        else:
            cleaned.append("_")
    name = "".join(cleaned)
    if not name or name[0].isdigit():
        name = "V_" + name
    return name


def _format_field_line(
    prop_name: str,
    prop_schema: Dict[str, Any],
    is_required: bool,
) -> str:
    type_expr, constraints, is_nullable = _schema_to_type_and_constraints(prop_schema)
    has_default = "default" in prop_schema
    default_val = prop_schema.get("default")

    field_args: List[str] = []
    if not is_required:
        if has_default:
            if default_val == []:
                field_args.append("default_factory=list")
            elif default_val == {}:
                field_args.append("default_factory=dict")
            else:
                field_args.append(f"default={default_val!r}")
        elif is_nullable:
            field_args.append("default=None")
        elif prop_schema.get("type") == "array":
            field_args.append("default_factory=list")
        elif prop_schema.get("type") == "object":
            field_args.append("default_factory=dict")
        else:
            type_expr = f"{type_expr} | None"
            field_args.append("default=None")
    elif has_default:
        if default_val == []:
            field_args.append("default_factory=list")
        elif default_val == {}:
            field_args.append("default_factory=dict")
        else:
            field_args.append(f"default={default_val!r}")

    for key in ("pattern", "min_length", "max_length", "ge", "le"):
        if key in constraints:
            field_args.append(f"{key}={constraints[key]!r}")

    if not field_args:
        return f"    {prop_name}: {type_expr}"
    if len(field_args) == 1 and field_args[0].startswith("default="):
        return f"    {prop_name}: {type_expr} = {field_args[0][len('default='):]}"
    return f"    {prop_name}: {type_expr} = Field({', '.join(field_args)})"


_EVENT_KIND_ORDER = (
    "request.quote",
    "request.sealed_delivery",
    "request.observation",
    "request.evaluation",
    "notice.acceptance",
    "notice.dispute",
    "operation.updated",
    "approval.resolved",
    "hold.updated",
    "receipt.final",
    "sealed.received",
    "episode.captured",
    "spine.status_changed",
    "policy.epoch_changed",
    "writer.fenced",
    "bundle.updated",
)


def _needs_model_validator(schemas: Dict[str, Dict[str, Any]]) -> bool:
    for name, defn in schemas.items():
        if defn.get("dependentRequired"):
            return True
        if name == "AgentEvent" and "oneOf" in defn:
            return True
    return False


def _ordered_event_kinds(agent: Dict[str, Any], schemas: Dict[str, Dict[str, Any]]) -> List[str]:
    found: List[str] = []
    for branch in agent.get("oneOf", ()):
        if "$ref" not in branch:
            continue
        kind_schema = schemas[_ref_name(branch["$ref"])]["properties"]["kind"]
        if "const" in kind_schema:
            found.append(kind_schema["const"])
        elif "enum" in kind_schema:
            found.extend(kind_schema["enum"])
    ordered: List[str] = []
    for kind in list(_EVENT_KIND_ORDER) + found:
        if kind in found and kind not in ordered:
            ordered.append(kind)
    return ordered


def _amount_payload_pairs(
    agent: Dict[str, Any],
    schemas: Dict[str, Dict[str, Any]],
) -> List[Tuple[str, str]]:
    mapping = agent.get("discriminator", {}).get("mapping", {})
    pairs: List[Tuple[str, str]] = []
    for kind in _ordered_event_kinds(agent, schemas):
        ref = mapping.get(kind)
        if not isinstance(ref, str):
            continue
        payload = schemas[_ref_name(ref)].get("properties", {}).get("payload", {})
        if "$ref" in payload:
            pairs.append((kind, _ref_name(payload["$ref"])))
    return pairs


def _dependent_required_lines(rules: Dict[str, Any]) -> List[str]:
    rendered = json.dumps(rules, sort_keys=True)
    return [
        "",
        "    @model_validator(mode='before')",
        "    @classmethod",
        "    def _require_dependent_fields(cls, data: Any) -> Any:",
        "        if isinstance(data, dict):",
        "            missing: list[str] = []",
        "            rules: dict[str, list[str]] = %s" % rendered,
        "            for key, deps in rules.items():",
        "                if key in data and data[key] is not None:",
        "                    for dep in deps:",
        "                        if data.get(dep) is None:",
        "                            missing.append(dep)",
        "            if missing:",
        "                raise ValueError('missing dependent fields: ' + ', '.join(missing))",
        "        return data",
    ]


def _agent_event_lines(defn: Dict[str, Any], schemas: Dict[str, Dict[str, Any]]) -> List[str]:
    """One constructable ``AgentEvent`` whose payload stays a dict.

    The snapshot types amount-bearing kinds as a ``oneOf`` on ``kind``. Apps
    read ``payload`` with ``dict.get``, so the generated class validates the
    matching payload model and stores the result as a dict.
    """
    lines: List[str] = []
    pairs = _amount_payload_pairs(defn, schemas)
    if pairs:
        lines.append("")
        lines.append("_AMOUNT_EVENT_PAYLOADS: dict[str, type[BaseModel]] = {")
        for kind, model_name in pairs:
            lines.append("    %r: %s," % (kind, model_name))
        lines.append("}")
    doc = defn.get("description") or "Generated model AgentEvent."
    first_line = doc.strip().splitlines()[0]
    branch = schemas[_ref_name(defn["oneOf"][0]["$ref"])]
    props: Dict[str, Dict[str, Any]] = branch.get("properties", {})
    required = set(branch.get("required", ()))
    kinds = _ordered_event_kinds(defn, schemas)
    kind_literal = "Literal[" + ", ".join(repr(kind) for kind in kinds) + "]"
    lines.append("")
    lines.append("class AgentEvent(_StrictSdkModel):")
    lines.append("    %s" % (first_line.__repr__(),))
    lines.append("")
    for prop_name in props:
        if prop_name == "kind":
            lines.append("    kind: %s" % kind_literal)
            continue
        if prop_name == "payload":
            lines.append("    payload: dict[str, Any] = Field(default_factory=dict)")
            continue
        lines.append(_format_field_line(prop_name, props[prop_name], prop_name in required))
    if pairs:
        lines.extend(
            [
                "",
                "    @model_validator(mode='before')",
                "    @classmethod",
                "    def _validate_amount_payload(cls, data: Any) -> Any:",
                "        if not isinstance(data, dict):",
                "            return data",
                "        kind = data.get('kind')",
                "        if hasattr(kind, 'value'):",
                "            kind = kind.value",
                "        payload_model = _AMOUNT_EVENT_PAYLOADS.get(kind)",
                "        if payload_model is None:",
                "            return data",
                "        payload = data.get('payload') or {}",
                "        if not isinstance(payload, dict):",
                "            raise ValueError('payload must be an object')",
                "        checked = payload_model.model_validate(payload)",
                "        rewritten = dict(data)",
                "        rewritten['payload'] = checked.model_dump(mode='json', exclude_unset=True)",
                "        return rewritten",
            ]
        )
    lines.append("")
    return lines


def generate_models_py(openapi_doc: Dict[str, Any]) -> str:
    """Generate ``sdk/wwaa_app_sdk/models.py`` from the OpenAPI snapshot."""
    schemas: Dict[str, Dict[str, Any]] = openapi_doc.get("components", {}).get("schemas", {})
    enums, models = _toposort_schemas(schemas)
    capabilities = tuple(openapi_doc.get("x-wwaa-capabilities", ()))
    pydantic_import = "from pydantic import BaseModel, ConfigDict, Field"
    if _needs_model_validator(schemas):
        pydantic_import += ", model_validator"

    lines: List[str] = [
        '"""Generated Pydantic v2 models for the Local Agent API v1.',
        "",
        "DO NOT EDIT BY HAND. Regenerate with ``python3 tools/gen_sdk.py``.",
        "Source: ``sdk/wwaa_app_sdk/openapi/local_agent_api.v1.openapi.json``.",
        "This module imports only the standard library and pydantic (never protocol code).",
        '"""',
        "",
        "from __future__ import annotations",
        "",
        "from enum import Enum",
        "from typing import Any, Literal",
        "",
        pydantic_import,
        "",
        f"CAPABILITIES: tuple[str, ...] = {capabilities!r}",
        "",
        "",
        "class _StrictSdkModel(BaseModel):",
        '    """Base for closed API models; rejects unexpected keys."""',
        "",
        '    model_config = ConfigDict(extra="forbid")',
        "",
    ]

    for name in enums:
        defn = schemas[name]
        doc = defn.get("description") or f"Generated enum {name}."
        first_line = doc.strip().splitlines()[0]
        lines.append("")
        lines.append(f"class {name}(str, Enum):")
        lines.append(f"    {first_line!r}")
        lines.append("")
        for val in defn["enum"]:
            member = _enum_member_name(str(val))
            lines.append(f"    {member} = {val!r}")
        lines.append("")

    for name in models:
        defn = schemas[name]
        if name == "AgentEvent" and "oneOf" in defn:
            lines.extend(_agent_event_lines(defn, schemas))
            continue
        doc = defn.get("description") or f"Generated model {name}."
        first_line = doc.strip().splitlines()[0]
        base = "_StrictSdkModel" if defn.get("additionalProperties") is False else "BaseModel"
        lines.append("")
        lines.append(f"class {name}({base}):")
        lines.append(f"    {first_line!r}")
        lines.append("")
        props: Dict[str, Dict[str, Any]] = defn.get("properties", {})
        required = set(defn.get("required", ()))
        if not props:
            lines.append("    pass")
        else:
            for prop_name in props:
                lines.append(_format_field_line(prop_name, props[prop_name], prop_name in required))
        if defn.get("dependentRequired"):
            lines.extend(_dependent_required_lines(defn["dependentRequired"]))
        lines.append("")

    all_exports = ["CAPABILITIES", *enums, *models]
    lines.append("")
    lines.append("__all__ = [")
    for item in all_exports:
        lines.append(f"    {item!r},")
    lines.append("]")
    lines.append("")
    return "\n".join(lines)


def _success_response_model(operation: Dict[str, Any]) -> Tuple[Tuple[int, ...], str]:
    responses: Dict[str, Dict[str, Any]] = operation.get("responses", {})
    codes: List[int] = []
    model_name: Optional[str] = None
    for code_str in sorted(responses):
        if code_str.isdigit() and 200 <= int(code_str) < 300:
            codes.append(int(code_str))
            content = responses[code_str].get("content", {})
            json_body = content.get("application/json", {})
            schema = json_body.get("schema", {})
            if "$ref" in schema:
                model_name = _ref_name(schema["$ref"])
    if not codes or model_name is None:
        raise ValueError(
            "operation %r missing 2xx JSON response schema" % (operation.get("operationId"),)
        )
    return tuple(codes), model_name


def _request_body_model(operation: Dict[str, Any]) -> Optional[str]:
    req = operation.get("requestBody")
    if not req:
        return None
    schema = req.get("content", {}).get("application/json", {}).get("schema", {})
    if "$ref" in schema:
        return _ref_name(schema["$ref"])
    return None


def _param_type_expr(param: Dict[str, Any]) -> str:
    schema = param.get("schema", {})
    type_expr, _, _ = _schema_to_type_and_constraints(schema)
    return type_expr


def generate_api_py(openapi_doc: Dict[str, Any]) -> str:
    """Generate ``sdk/wwaa_app_sdk/api.py`` covering every operationId in the snapshot."""
    paths: Dict[str, Dict[str, Any]] = openapi_doc.get("paths", {})
    operations_meta: List[Tuple[str, str, str, str, Dict[str, Any]]] = []
    imported_models: Set[str] = set()

    for path in sorted(paths):
        path_item = paths[path]
        for method in HTTP_METHODS:
            if method not in path_item:
                continue
            op = path_item[method]
            op_id = op["operationId"]
            cap = op["x-wwaa-capability"]
            operations_meta.append((op_id, method.upper(), path, cap, op))
            body_model = _request_body_model(op)
            if body_model:
                imported_models.add(body_model)
            _, resp_model = _success_response_model(op)
            imported_models.add(resp_model)
            for param in op.get("parameters", ()):
                refs: Set[str] = set()
                _collect_refs(param.get("schema", {}), refs)
                imported_models.update(refs)

    sorted_imports = sorted(imported_models, key=lambda s: (s.lower(), s))

    lines: List[str] = [
        '"""Generated low-level HTTP bindings for the Local Agent API v1.',
        "",
        "DO NOT EDIT BY HAND. Regenerate with ``python3 tools/gen_sdk.py``.",
        "Source: ``sdk/wwaa_app_sdk/openapi/local_agent_api.v1.openapi.json``.",
        "Imports only the standard library, httpx and generated SDK models.",
        '"""',
        "",
        "from __future__ import annotations",
        "",
        "from collections.abc import Callable",
        "from typing import Any, Literal",
        "from urllib.parse import quote",
        "",
        "import httpx",
        "",
        "from wwaa_app_sdk.models import (",
    ]
    for model in sorted_imports:
        lines.append(f"    {model},")
    lines.extend(
        [
            ")",
            "",
            "OPERATIONS: dict[str, tuple[str, str, str]] = {",
        ]
    )
    for op_id, method_upper, path, cap, _ in operations_meta:
        lines.append(f"    {op_id!r}: ({method_upper!r}, {path!r}, {cap!r}),")
    lines.extend(
        [
            "}",
            "",
            "",
            "class GeneratedApi:",
            '    """Low-level typed caller for every operationId in Local Agent API v1."""',
            "",
            "    def __init__(",
            "        self,",
            "        http_client: httpx.Client,",
            "        error_factory: Callable[[httpx.Response], Exception],",
            "    ) -> None:",
            "        self._http = http_client",
            "        self._error_factory = error_factory",
            "",
            "    def _send(",
            "        self,",
            "        method: str,",
            "        path: str,",
            "        *,",
            "        expected_statuses: tuple[int, ...],",
            "        params: dict[str, Any] | None = None,",
            "        headers: dict[str, str] | None = None,",
            "        json_body: dict[str, Any] | None = None,",
            "    ) -> httpx.Response:",
            "        response = self._http.request(",
            "            method,",
            "            path,",
            "            params=params,",
            "            headers=headers,",
            "            json=json_body,",
            "        )",
            "        if response.status_code not in expected_statuses:",
            "            raise self._error_factory(response)",
            "        return response",
        ]
    )

    for op_id, method_upper, path, cap, op in operations_meta:
        success_codes, resp_model = _success_response_model(op)
        body_model = _request_body_model(op)
        params = op.get("parameters", ())
        path_params = [p for p in params if p.get("in") == "path"]
        query_params = [p for p in params if p.get("in") == "query"]
        header_params = [p for p in params if p.get("in") == "header"]
        needs_idem = any(p.get("name") == "Idempotency-Key" for p in header_params)

        sig_parts: List[str] = ["self"]
        for p in path_params:
            sig_parts.append(f"{p['name']}: str")
        if body_model:
            sig_parts.append(f"body: {body_model}")
        kw_parts: List[str] = []
        if needs_idem:
            kw_parts.append("idempotency_key: str")
        for p in query_params:
            p_type = _param_type_expr(p)
            default_val = p.get("schema", {}).get("default")
            if default_val is None and "| None" not in p_type:
                p_type = f"{p_type} | None"
            kw_parts.append(f"{p['name']}: {p_type} = {default_val!r}")
        if kw_parts:
            sig_parts.append("*")
            sig_parts.extend(kw_parts)

        lines.append("")
        lines.append(f"    def {op_id}(")
        for part in sig_parts:
            lines.append(f"        {part},")
        lines.append(f"    ) -> {resp_model}:")
        lines.append(f'        """Call ``{method_upper} {path}`` (capability: ``{cap}``)."""')

        # Build formatted path with URL-encoded path params.
        if path_params:
            fmt_expr = repr(path)
            for p in path_params:
                pname = p["name"]
                fmt_expr = f"{fmt_expr}.replace('{{{pname}}}', quote({pname}, safe=''))"
            lines.append(f"        path = {fmt_expr}")
        else:
            lines.append(f"        path = {path!r}")

        if query_params:
            lines.append("        query: dict[str, Any] = {}")
            for p in query_params:
                pname = p["name"]
                lines.append(f"        if {pname} is not None:")
                lines.append(
                    f"            query[{pname!r}] = {pname}.value if hasattr({pname}, 'value') else {pname}"
                )
        else:
            lines.append("        query = None")

        if needs_idem:
            lines.append('        headers = {"Idempotency-Key": idempotency_key}')
        else:
            lines.append("        headers = None")

        if body_model:
            lines.append('        payload = body.model_dump(mode="json")')
        else:
            lines.append("        payload = None")

        lines.append("        response = self._send(")
        lines.append(f"            {method_upper!r},")
        lines.append("            path,")
        lines.append(f"            expected_statuses={success_codes!r},")
        lines.append("            params=query,")
        lines.append("            headers=headers,")
        lines.append("            json_body=payload,")
        lines.append("        )")
        lines.append(f"        return {resp_model}.model_validate(response.json())")

    lines.append("")
    lines.append('__all__ = ["GeneratedApi", "OPERATIONS"]')
    lines.append("")
    return "\n".join(lines)


def build_artifacts(snapshot_bytes: bytes) -> Dict[str, bytes]:
    """Return all four generated files as ``{repo_rel_path: bytes}``."""
    doc = json.loads(snapshot_bytes.decode("utf-8"))
    canonical_snapshot = serialize_json(doc)
    models_src = generate_models_py(doc).encode("utf-8")
    api_src = generate_api_py(doc).encode("utf-8")
    return {
        PROTOCOL_SNAPSHOT_REL: canonical_snapshot,
        SDK_SNAPSHOT_REL: canonical_snapshot,
        SDK_MODELS_REL: models_src,
        SDK_API_REL: api_src,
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
        description="Regenerate or drift-check the Local Agent API OpenAPI snapshot and SDK."
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Fail non-zero if any generated file differs from what is committed.",
    )
    parser.add_argument(
        "--from-snapshot",
        action="store_true",
        help="Read the committed OpenAPI snapshot instead of exporting via Docker.",
    )
    args = parser.parse_args(argv)
    root = repo_root()

    if args.from_snapshot:
        snap_path = os.path.join(root, PROTOCOL_SNAPSHOT_REL)
        if not os.path.isfile(snap_path):
            sys.stderr.write("snapshot missing: %s\n" % snap_path)
            return 1
        with open(snap_path, "rb") as handle:
            snapshot_bytes = handle.read()
    else:
        snapshot_bytes = export_openapi_via_docker(root)

    files = build_artifacts(snapshot_bytes)
    if args.check:
        bad = check_all(root, files)
        if bad:
            sys.stderr.write("OpenAPI / SDK drift detected:\n")
            for line in bad:
                sys.stderr.write("  " + line + "\n")
            return 1
        print("sdk-check ok (%d files in sync)" % len(files))
        return 0

    write_all(root, files)
    print("sdk-update wrote %d files" % len(files))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

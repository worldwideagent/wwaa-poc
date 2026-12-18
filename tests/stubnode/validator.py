"""OpenAPI 3.1 request and response validator for the recorded stub node.

Uses only the Python standard library so ``tests/stubnode`` never imports
protocol code and needs no extra third-party JSON Schema package inside
``wwaa-poc/app-test:local``.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import unquote


class SchemaValidationError(ValueError):
    """Raised when an HTTP request or response violates the OpenAPI snapshot."""

    def __init__(self, path: str, message: str) -> None:
        self.path = path
        super().__init__(f"{path}: {message}" if path else message)


@dataclass(frozen=True)
class MatchedOperation:
    """Resolved OpenAPI operation for one incoming HTTP request."""

    method: str
    path_template: str
    operation_id: str
    capability: str
    path_params: dict[str, str]
    spec: dict[str, Any]


def _compile_template(template: str) -> tuple[re.Pattern[str], tuple[str, ...]]:
    names: list[str] = []
    parts: list[str] = ["^"]
    pos = 0
    for match in re.finditer(r"\{([^}]+)\}", template):
        parts.append(re.escape(template[pos : match.start()]))
        names.append(match.group(1))
        parts.append(r"([^/]+)")
        pos = match.end()
    parts.append(re.escape(template[pos:]))
    parts.append("$")
    return re.compile("".join(parts)), tuple(names)


class OpenApiValidator:
    """Validates HTTP requests and responses directly against the OpenAPI JSON snapshot."""

    def __init__(self, openapi_doc: dict[str, Any]) -> None:
        self.doc = openapi_doc
        self.schemas: dict[str, dict[str, Any]] = openapi_doc.get("components", {}).get("schemas", {})
        self._routes: list[tuple[str, str, re.Pattern[str], tuple[str, ...], dict[str, Any]]] = []
        # Match static/literal paths before parameterized templates (e.g. /bundles/imports before /bundles/{bundle_id}).
        ordered_paths = sorted(
            openapi_doc.get("paths", {}).items(),
            key=lambda kv: (kv[0].count("{"), kv[0]),
        )
        for path_template, path_item in ordered_paths:
            regex, param_names = _compile_template(path_template)
            for method in ("get", "post", "put", "patch", "delete"):
                if method in path_item:
                    self._routes.append(
                        (method.upper(), path_template, regex, param_names, path_item[method])
                    )

    @classmethod
    def from_file(cls, path: Path) -> OpenApiValidator:
        """Load an OpenAPI JSON snapshot from disk."""
        return cls(json.loads(path.read_text(encoding="utf-8")))

    def match(self, method: str, raw_path: str) -> MatchedOperation | None:
        """Match ``(method, raw_path)`` to a declared OpenAPI operation."""
        upper = method.upper()
        for route_method, template, regex, names, op in self._routes:
            if route_method != upper:
                continue
            m = regex.fullmatch(raw_path)
            if m is None:
                continue
            params = {name: unquote(m.group(i + 1)) for i, name in enumerate(names)}
            return MatchedOperation(
                method=upper,
                path_template=template,
                operation_id=op["operationId"],
                capability=op["x-wwaa-capability"],
                path_params=params,
                spec=op,
            )
        return None

    def validate_request(
        self,
        matched: MatchedOperation,
        *,
        headers: dict[str, str],
        query_items: list[tuple[str, str]],
        json_body: Any,
        has_body: bool,
    ) -> dict[str, Any]:
        """Validate path params, headers, query params and JSON body; return parsed query map."""
        lower_headers = {k.lower(): v for k, v in headers.items()}
        query_grouped: dict[str, list[str]] = {}
        for k, v in query_items:
            query_grouped.setdefault(k, []).append(v)

        parsed_query: dict[str, Any] = {}
        declared_query_names: set[str] = set()

        for param in matched.spec.get("parameters", ()):
            location = param["in"]
            name = param["name"]
            required = bool(param.get("required", False))
            schema = param.get("schema", {})

            if location == "path":
                val = matched.path_params.get(name)
                if val is None:
                    raise SchemaValidationError(f"path.{name}", "missing path parameter")
                self.validate_value(val, schema, f"path.{name}")
            elif location == "header":
                val = lower_headers.get(name.lower())
                if val is None:
                    if required:
                        raise SchemaValidationError(f"header.{name}", "missing required header")
                    continue
                self.validate_value(val, schema, f"header.{name}")
            elif location == "query":
                declared_query_names.add(name)
                values = query_grouped.get(name)
                if values is None:
                    if required:
                        raise SchemaValidationError(f"query.{name}", "missing required query param")
                    if "default" in schema:
                        parsed_query[name] = schema["default"]
                    else:
                        parsed_query[name] = None
                    continue
                coerced = self._coerce_query_value(values, schema, f"query.{name}")
                self.validate_value(coerced, schema, f"query.{name}")
                parsed_query[name] = coerced

        unknown_query = set(query_grouped) - declared_query_names
        if unknown_query:
            raise SchemaValidationError(
                "query",
                f"unexpected query parameter(s): {sorted(unknown_query)}",
            )

        req_body = matched.spec.get("requestBody")
        if req_body is not None:
            if not has_body:
                if req_body.get("required", False):
                    raise SchemaValidationError("body", "missing required JSON request body")
            else:
                body_schema = (
                    req_body.get("content", {}).get("application/json", {}).get("schema")
                )
                if body_schema is not None:
                    self.validate_value(json_body, body_schema, "body")
        elif has_body:
            raise SchemaValidationError("body", "unexpected request body on this operation")

        return parsed_query

    def validate_response(
        self,
        matched: MatchedOperation,
        *,
        status_code: int,
        media_type: str,
        headers: dict[str, str],
        json_body: Any,
    ) -> None:
        """Validate response status, media type, declared headers and JSON body."""
        responses = matched.spec.get("responses", {})
        resp_spec = responses.get(str(status_code))
        if resp_spec is None:
            raise SchemaValidationError(
                f"{matched.operation_id}.response",
                f"undeclared HTTP status {status_code}",
            )
        content = resp_spec.get("content", {})
        clean_media = media_type.split(";", 1)[0].strip().lower()
        media_spec = content.get(clean_media)
        if media_spec is None:
            raise SchemaValidationError(
                f"{matched.operation_id}.response.content_type",
                f"undeclared media type {clean_media!r} for status {status_code}",
            )
        schema = media_spec.get("schema")
        if schema is not None:
            self.validate_value(json_body, schema, f"{matched.operation_id}.response[{status_code}]")

        lower_headers = {k.lower(): v for k, v in headers.items()}
        for header_name, header_spec in resp_spec.get("headers", {}).items():
            hval = lower_headers.get(header_name.lower())
            if hval is None:
                raise SchemaValidationError(
                    f"{matched.operation_id}.response.header.{header_name}",
                    f"missing declared response header {header_name}",
                )
            hschema = header_spec.get("schema")
            if hschema is not None:
                self.validate_value(hval, hschema, f"{matched.operation_id}.response.header.{header_name}")

    def _coerce_query_value(self, values: list[str], schema: dict[str, Any], path: str) -> Any:
        resolved = self._resolve(schema)
        if "anyOf" in resolved:
            non_null = [b for b in resolved["anyOf"] if self._resolve(b).get("type") != "null"]
            if len(non_null) == 1:
                return self._coerce_query_value(values, non_null[0], path)
        kind = resolved.get("type")
        if kind == "array":
            return values
        if len(values) != 1:
            raise SchemaValidationError(path, "expected single query value")
        raw = values[0]
        if kind == "integer":
            try:
                return int(raw)
            except ValueError as exc:
                raise SchemaValidationError(path, f"expected integer, got {raw!r}") from exc
        if kind == "boolean":
            if raw.lower() == "true":
                return True
            if raw.lower() == "false":
                return False
            raise SchemaValidationError(path, f"expected boolean, got {raw!r}")
        return raw

    def _resolve(self, schema: dict[str, Any]) -> dict[str, Any]:
        if "$ref" in schema:
            ref = schema["$ref"]
            prefix = "#/components/schemas/"
            if not ref.startswith(prefix):
                raise SchemaValidationError("$ref", f"unsupported ref {ref!r}")
            name = ref[len(prefix) :]
            if name not in self.schemas:
                raise SchemaValidationError("$ref", f"unknown schema {name!r}")
            return self.schemas[name]
        return schema

    def validate_value(self, value: Any, schema: dict[str, Any], path: str) -> None:
        """Recursively validate ``value`` against an OpenAPI 3.1 JSON Schema node."""
        resolved = self._resolve(schema)

        if "oneOf" in resolved:
            errors: list[str] = []
            matched = 0
            for branch in resolved["oneOf"]:
                try:
                    self.validate_value(value, branch, path)
                except SchemaValidationError as exc:
                    errors.append(str(exc))
                else:
                    matched += 1
            if matched == 1:
                return
            if matched == 0:
                raise SchemaValidationError(path, f"matched no oneOf branch: {'; '.join(errors)}")
            raise SchemaValidationError(path, f"matched {matched} oneOf branches")

        if "anyOf" in resolved:
            errors: list[str] = []
            for branch in resolved["anyOf"]:
                try:
                    self.validate_value(value, branch, path)
                    return
                except SchemaValidationError as exc:
                    errors.append(str(exc))
            raise SchemaValidationError(path, f"matched no anyOf branch: {'; '.join(errors)}")

        if "const" in resolved:
            if value != resolved["const"]:
                raise SchemaValidationError(path, f"expected {resolved['const']!r}, got {value!r}")
            return

        if "enum" in resolved:
            if value not in resolved["enum"]:
                raise SchemaValidationError(path, f"{value!r} not in {resolved['enum']!r}")
            return

        kind = resolved.get("type")
        if kind == "null":
            if value is not None:
                raise SchemaValidationError(path, f"expected null, got {type(value).__name__}")
            return
        if kind == "string":
            if not isinstance(value, str):
                raise SchemaValidationError(path, f"expected string, got {type(value).__name__}")
            if "minLength" in resolved and len(value) < resolved["minLength"]:
                raise SchemaValidationError(path, f"string shorter than {resolved['minLength']}")
            if "maxLength" in resolved and len(value) > resolved["maxLength"]:
                raise SchemaValidationError(path, f"string longer than {resolved['maxLength']}")
            if "pattern" in resolved and re.fullmatch(resolved["pattern"], value) is None:
                raise SchemaValidationError(path, f"string {value!r} failed pattern {resolved['pattern']!r}")
            return
        if kind == "integer":
            if isinstance(value, bool) or not isinstance(value, int):
                raise SchemaValidationError(path, f"expected integer, got {type(value).__name__}")
            if "minimum" in resolved and value < resolved["minimum"]:
                raise SchemaValidationError(path, f"integer {value} < {resolved['minimum']}")
            if "maximum" in resolved and value > resolved["maximum"]:
                raise SchemaValidationError(path, f"integer {value} > {resolved['maximum']}")
            return
        if kind == "boolean":
            if not isinstance(value, bool):
                raise SchemaValidationError(path, f"expected boolean, got {type(value).__name__}")
            return
        if kind == "array":
            if not isinstance(value, list):
                raise SchemaValidationError(path, f"expected array, got {type(value).__name__}")
            if "minItems" in resolved and len(value) < resolved["minItems"]:
                raise SchemaValidationError(path, f"array shorter than {resolved['minItems']}")
            if "maxItems" in resolved and len(value) > resolved["maxItems"]:
                raise SchemaValidationError(path, f"array longer than {resolved['maxItems']}")
            item_schema = resolved.get("items")
            if item_schema is not None:
                for idx, item in enumerate(value):
                    self.validate_value(item, item_schema, f"{path}[{idx}]")
            return
        if kind == "object":
            if not isinstance(value, dict):
                raise SchemaValidationError(path, f"expected object, got {type(value).__name__}")
            props = resolved.get("properties", {})
            for req in resolved.get("required", ()):
                if req not in value:
                    raise SchemaValidationError(f"{path}.{req}", "missing required field")
            for key, deps in resolved.get("dependentRequired", {}).items():
                if key in value and value[key] is not None:
                    for dep in deps:
                        if dep not in value or value[dep] is None:
                            raise SchemaValidationError(
                                f"{path}.{dep}",
                                f"required when {key} is present",
                            )
            additional = resolved.get("additionalProperties", True)
            for key, item in value.items():
                if key in props:
                    self.validate_value(item, props[key], f"{path}.{key}")
                elif additional is False:
                    raise SchemaValidationError(f"{path}.{key}", "unexpected extra field")
                elif isinstance(additional, dict):
                    self.validate_value(item, additional, f"{path}.{key}")
            return


__all__ = ["MatchedOperation", "OpenApiValidator", "SchemaValidationError"]

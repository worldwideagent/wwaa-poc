"""Independent checks for the closed JSON-schema subset used by import."""

from __future__ import annotations

import json
import re
from functools import lru_cache
from pathlib import Path

from .digest import tagged_digest_text
from .jcs import canonicalize

WIRE = Path(__file__).resolve().parents[1] / "schemas" / "wire"
if not WIRE.is_dir():
    WIRE = Path("/opt/wwaa/schemas/wire")


class Refused(ValueError):
    """Only a registry code crosses the socket on refusal."""


def require(condition, code="UNTYPED_PROPOSAL"):
    if not condition:
        raise Refused(code)


def typed_digest(name: str, body: dict) -> str:
    return tagged_digest_text("wwaa-poc/v1/" + name, canonicalize(body))


@lru_cache(maxsize=32)
def _schema(name):
    require(re.fullmatch("[a-z][a-z0-9_.]*", name))
    return json.loads((WIRE / f"{name}.schema.json").read_bytes())


def _valid(rule, value):
    """Evaluate only the wire vocabulary. Never resolve external references."""
    if "anyOf" in rule:
        return any(_valid(candidate, value) for candidate in rule["anyOf"])
    if "const" in rule:
        return type(value) is type(rule["const"]) and value == rule["const"]
    if "enum" in rule and value not in rule["enum"]:
        return False
    kind = rule.get("type")
    if kind == "object":
        if type(value) is not dict or not value.keys() >= set(rule.get("required", [])):
            return False
        fields = rule.get("properties", {})
        if rule.get("additionalProperties") is False and not value.keys() <= fields.keys():
            return False
        return all(_valid(fields[k], obj) for k, obj in value.items() if k in fields)
    if kind == "array":
        if type(value) is not list or not rule.get("minItems", 0) <= len(value) <= rule.get("maxItems", 256):
            return False
        if rule.get("uniqueItems") and len({canonicalize(x) for x in value}) != len(value):
            return False
        return all(_valid(rule["items"], x) for x in value)
    if kind == "string":
        return (
            type(value) is str
            and rule.get("minLength", 0) <= len(value) <= rule.get("maxLength", len(value))
            and ("pattern" not in rule or re.fullmatch(rule["pattern"], value) is not None)
        )
    if kind == "integer":
        return type(value) is int and rule.get("minimum", value) <= value <= rule.get("maximum", value)
    if kind == "boolean":
        return type(value) is bool
    return kind == "null" and value is None


def validate(name, value):
    require(_valid(_schema(name), value))
    return value

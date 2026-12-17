"""Declarative records: field specs, strict validate, JSON Schema export.

Unknown fields are rejected. A field is required unless ``optional`` is set.
An optional field that is absent is left out of the validated object and out
of the JSON Schema ``required`` list, so an additive field does not change the
canonical bytes of an existing document. A value that may be JSON null is
``null=True``; that key is still present when the caller sends it.

The Python validator is the authority. Exported JSON Schema mirrors it and is
weaker for opaque objects (it cannot express the float ban; the parser already
rejected floats before a schema library would see them). A constant field
compares type and value, so a JSON boolean does not satisfy an integer.
"""

from __future__ import annotations

import copy
import re
from collections.abc import Callable
from typing import Any

from wwaa_core.actions import LABEL_PATTERN
from wwaa_core.canonical import (
    CanonicalError,
    dumps,
    format_hex,
    parse_amount,
    parse_hex,
    parse_index,
)
from wwaa_core.dst import parse_digest_text

REGISTRY: dict[str, type[Record]] = {}

ID_PATTERN = r"^[a-z0-9][a-z0-9._:-]{0,127}$"
ASSET_PATTERN = r"^[a-z0-9][a-z0-9:_-]{0,63}$"
TOKEN_PATTERN = r"^[a-z0-9][a-z0-9._:/-]{0,128}$"
_ID_RE = re.compile(ID_PATTERN)
_ASSET_RE = re.compile(ASSET_PATTERN)
_TOKEN_RE = re.compile(TOKEN_PATTERN)
_LABEL_RE = re.compile(LABEL_PATTERN)


class SchemaError(ValueError):
    """A value does not match its record. ``path`` is the dotted location."""

    def __init__(self, path: str, message: str) -> None:
        self.path = path
        super().__init__(f"{path}: {message}" if path else message)


class Field:
    """One field of a record.

    ``digest`` is false for signature material, which is randomised and must
    not enter an id (review U-06). ``null`` allows JSON null. ``optional``
    allows the key to be omitted; an omitted key is not written back as null.
    """

    def __init__(
        self,
        name: str,
        kind: str,
        *,
        digest: bool = True,
        null: bool = False,
        optional: bool = False,
        **args: Any,
    ) -> None:
        self.name = name
        self.kind = kind
        self.digest = digest
        self.null = null
        self.optional = optional
        self.args = args


class Record:
    """Base of every frozen record. Subclasses with a ``type_id`` register themselves."""

    type_id: str = ""
    origin: str = ""
    fields: tuple[Field, ...] = ()
    example: dict[str, Any]

    def __init_subclass__(cls, **kwargs: Any) -> None:
        super().__init_subclass__(**kwargs)
        type_id = cls.__dict__.get("type_id", "")
        if not type_id:
            return
        if type_id in REGISTRY:
            raise RuntimeError(f"duplicate record type {type_id}")
        names = [field.name for field in cls.fields]
        if len(names) != len(set(names)):
            raise RuntimeError(f"duplicate field on {type_id}")
        if not names or names[0] != "schema":
            raise RuntimeError(f"{type_id} must start with a schema field")
        REGISTRY[type_id] = cls

    @staticmethod
    def check(obj: dict[str, Any]) -> None:
        """Reject combinations that are well-typed but illegal. Override on the record."""
        return None


def schema_field(type_id: str) -> Field:
    """The self-describing schema constant every record starts with."""
    return Field("schema", "const", value=f"wwaa-poc/{type_id}/1")


def const(name: str, value: Any) -> Field:
    return Field(name, "const", value=value)


def enum(name: str, values: tuple[str, ...] | list[str], **kwargs: Any) -> Field:
    return Field(name, "enum", values=tuple(values), **kwargs)


def boolean(name: str, **kwargs: Any) -> Field:
    return Field(name, "bool", **kwargs)


def integer(name: str, **kwargs: Any) -> Field:
    return Field(name, "int", **kwargs)


def ident(name: str, **kwargs: Any) -> Field:
    return Field(name, "id", **kwargs)


def label(name: str, **kwargs: Any) -> Field:
    return Field(name, "label", **kwargs)


def asset(name: str, **kwargs: Any) -> Field:
    return Field(name, "asset", **kwargs)


def amount(name: str, **kwargs: Any) -> Field:
    return Field(name, "amount", **kwargs)


def index(name: str, **kwargs: Any) -> Field:
    return Field(name, "index", **kwargs)


def digest(name: str, **kwargs: Any) -> Field:
    return Field(name, "digest", **kwargs)


def hexbytes(name: str, **kwargs: Any) -> Field:
    return Field(name, "hex", **kwargs)


def obj(name: str, fields: tuple[Field, ...], **kwargs: Any) -> Field:
    return Field(name, "object", fields=fields, **kwargs)


def ref(name: str, type_id: str, **kwargs: Any) -> Field:
    return Field(name, "object", type_id=type_id, **kwargs)


def arr(name: str, item: Field, **kwargs: Any) -> Field:
    return Field(name, "array", item=item, **kwargs)


def item(kind: str, **kwargs: Any) -> Field:
    """Array element. The name is unused."""
    return Field("_", kind, **kwargs)


def validate(type_id: str, obj: Any, *, _depth: int = 0) -> dict[str, Any]:
    """Validate ``obj`` against a registered record and return a new dict."""
    try:
        record = REGISTRY[type_id]
    except KeyError as exc:
        raise SchemaError(type_id, "unknown record type") from exc
    return _validate_record(record, obj, type_id, _depth)


def example_for(type_id: str) -> dict[str, Any]:
    """Deep copy of the record's valid example."""
    if type_id not in REGISTRY:
        raise SchemaError(type_id, "unknown record type")
    example = REGISTRY[type_id].example
    if not isinstance(example, dict):
        raise SchemaError(type_id, "record has no example")
    return copy.deepcopy(example)


def digest_body(type_id: str, obj: dict[str, Any]) -> dict[str, Any]:
    """Validate ``obj`` and copy it without signature material.

    Nested records are stripped the same way. The result is what
    ``object_digest`` should hash. Signature bytes remain on the wire object
    and out of every id (review U-06).
    """
    validated = validate(type_id, obj)
    return _strip(REGISTRY[type_id], validated)


def json_schema(type_id: str) -> dict[str, Any]:
    """JSON Schema 2020-12 for one record. Nested records are inlined."""
    record = REGISTRY[type_id]
    doc = (record.__doc__ or "").strip().split("\n", 1)[0]
    body = _schema_object(record.fields, _depth=0)
    body["$schema"] = "https://json-schema.org/draft/2020-12/schema"
    body["$id"] = f"wwaa-poc/v1/{type_id}"
    body["title"] = type_id
    body["description"] = doc
    return body


def _validate_record(record: type[Record], obj: Any, path: str, depth: int) -> dict[str, Any]:
    if depth > 32:
        raise SchemaError(path, "max depth")
    if type(obj) is not dict:
        raise SchemaError(path, "expected an object")
    known = {field.name for field in record.fields}
    unknown = sorted(set(obj) - known)
    if unknown:
        raise SchemaError(path, "unknown fields: " + ", ".join(unknown))
    missing = [field.name for field in record.fields if field.name not in obj and not field.optional]
    if missing:
        raise SchemaError(path, "missing fields: " + ", ".join(missing))
    out: dict[str, Any] = {}
    for field in record.fields:
        if field.name not in obj:
            continue
        out[field.name] = _validate_field(field, obj[field.name], f"{path}.{field.name}", depth + 1)
    record.check(out)
    return out


def _validate_field(field: Field, value: Any, path: str, depth: int) -> Any:
    if value is None:
        if field.null:
            return None
        raise SchemaError(path, "null is not allowed")
    return _validate_kind(field.kind, field.args, value, path, depth)


def _validate_kind(kind: str, args: dict[str, Any], value: Any, path: str, depth: int) -> Any:
    if kind == "const":
        expected = args["value"]
        if type(value) is not type(expected) or value != expected:
            raise SchemaError(path, f"expected {expected!r}")
        return value
    if kind == "enum":
        if not isinstance(value, str) or value not in args["values"]:
            raise SchemaError(path, "value is outside the closed set")
        return value
    if kind == "bool":
        if type(value) is not bool:
            raise SchemaError(path, "expected a boolean")
        return value
    if kind == "int":
        if type(value) is not int:
            raise SchemaError(path, "expected an integer")
        if "minimum" in args and value < args["minimum"]:
            raise SchemaError(path, "below minimum")
        if "maximum" in args and value > args["maximum"]:
            raise SchemaError(path, "above maximum")
        return value
    if kind == "str":
        return _validate_str(value, args, path)
    if kind == "id":
        return _match(value, _ID_RE, path, "expected an identifier")
    if kind == "label":
        return _match(value, _LABEL_RE, path, "expected a namespaced label")
    if kind == "asset":
        return _match(value, _ASSET_RE, path, "expected an asset id")
    if kind == "token":
        return _match(value, _TOKEN_RE, path, "expected a token string")
    if kind == "amount":
        return _decimal(value, parse_amount, path)
    if kind == "index":
        return _decimal(value, parse_index, path)
    if kind == "digest":
        if not isinstance(value, str):
            raise SchemaError(path, "expected a digest string")
        try:
            parse_digest_text(value)
        except Exception as exc:
            raise SchemaError(path, "expected s512: and 128 lower-case hex characters") from exc
        return value
    if kind == "hex":
        return _validate_hex(value, args, path)
    if kind == "object":
        return _validate_object(args, value, path, depth)
    if kind == "opaque":
        return _validate_opaque(value, args, path, depth)
    if kind == "array":
        return _validate_array(args, value, path, depth)
    raise SchemaError(path, f"unknown field kind {kind}")


def _validate_str(value: Any, args: dict[str, Any], path: str) -> str:
    if not isinstance(value, str):
        raise SchemaError(path, "expected a string")
    if "pattern" in args and re.fullmatch(args["pattern"], value) is None:
        raise SchemaError(path, "does not match the required pattern")
    min_len = args.get("min_len", 0)
    max_len = args.get("max_len", 256)
    if not min_len <= len(value) <= max_len:
        raise SchemaError(path, "string length is out of range")
    return value


def _match(value: Any, pattern: re.Pattern[str], path: str, message: str) -> str:
    if not isinstance(value, str) or pattern.fullmatch(value) is None:
        raise SchemaError(path, message)
    return value


def _decimal(value: Any, parser: Callable[[str], int], path: str) -> str:
    if not isinstance(value, str):
        raise SchemaError(path, "expected an integer string")
    try:
        parser(value)
    except CanonicalError as exc:
        raise SchemaError(path, str(exc)) from exc
    return value


def _validate_hex(value: Any, args: dict[str, Any], path: str) -> str:
    if not isinstance(value, str):
        raise SchemaError(path, "expected lower-case hex")
    try:
        raw = parse_hex(value)
    except CanonicalError as exc:
        raise SchemaError(path, str(exc)) from exc
    exact = args.get("nbytes")
    if exact is not None and len(raw) != exact:
        raise SchemaError(path, f"expected {exact} bytes")
    if len(raw) < args.get("min_bytes", 1):
        raise SchemaError(path, "hex is shorter than the minimum")
    if len(raw) > args.get("max_bytes", 20000):
        raise SchemaError(path, "hex is longer than the maximum")
    return format_hex(raw)


def _validate_object(args: dict[str, Any], value: Any, path: str, depth: int) -> dict[str, Any]:
    if "type_id" in args:
        return validate(args["type_id"], value, _depth=depth)
    fields = args["fields"]
    ghost = _anonymous(fields)
    return _validate_record(ghost, value, path, depth)


def _anonymous(fields: tuple[Field, ...]) -> type[Record]:
    # Not registered: type_id is empty because it is set only via the class dict
    # of a real subclass. We pass a throwaway class that does not register.
    return type("Anonymous", (Record,), {"fields": fields, "check": staticmethod(lambda obj: None)})


def _validate_opaque(value: Any, args: dict[str, Any], path: str, depth: int) -> dict[str, Any]:
    if depth > 32:
        raise SchemaError(path, "max depth")
    if type(value) is not dict:
        raise SchemaError(path, "opaque body must be an object")
    _reject_opaque(value, path, depth)
    try:
        raw = dumps(value)
    except CanonicalError as exc:
        raise SchemaError(path, str(exc)) from exc
    if len(raw) > args.get("max_bytes", 8192):
        raise SchemaError(path, "opaque body exceeds its byte cap")
    return copy.deepcopy(value)


def _reject_opaque(value: Any, path: str, depth: int) -> None:
    if depth > 32:
        raise SchemaError(path, "max depth")
    if type(value) is dict:
        for key, item in value.items():
            if not isinstance(key, str):
                raise SchemaError(path, "opaque keys must be strings")
            _reject_opaque(item, path, depth + 1)
        return
    if type(value) is list:
        for item in value:
            _reject_opaque(item, path, depth + 1)
        return
    if value is None or type(value) is bool or type(value) is str or type(value) is int:
        return
    raise SchemaError(path, "opaque body contains a non-JSON value")


def _validate_array(args: dict[str, Any], value: Any, path: str, depth: int) -> list[Any]:
    if type(value) is not list:
        raise SchemaError(path, "expected an array")
    minimum = args.get("min_items", 0)
    maximum = args.get("max_items", 256)
    if not minimum <= len(value) <= maximum:
        raise SchemaError(path, "array length is out of range")
    item = args["item"]
    out = [_validate_field(item, element, f"{path}[{index}]", depth) for index, element in enumerate(value)]
    if args.get("unique"):
        seen: list[Any] = []
        for element in out:
            if element in seen:
                raise SchemaError(path, "duplicate item")
            seen.append(element)
    return out


def _strip(record: type[Record], obj: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for field in record.fields:
        if not field.digest or field.name not in obj:
            continue
        out[field.name] = _strip_value(field, obj[field.name])
    return out


def _strip_value(field: Field, value: Any) -> Any:
    if value is None:
        return None
    if field.kind == "object":
        if "type_id" in field.args:
            return _strip(REGISTRY[field.args["type_id"]], value)
        ghost = _anonymous(field.args["fields"])
        return _strip(ghost, value)
    if field.kind == "array" and field.args["item"].kind == "object":
        item = field.args["item"]
        return [_strip_value(item, element) for element in value]
    return value


def _schema_object(fields: tuple[Field, ...], *, _depth: int) -> dict[str, Any]:
    return {
        "type": "object",
        "additionalProperties": False,
        "required": [field.name for field in fields if not field.optional],
        "properties": {field.name: _schema_field(field, _depth) for field in fields},
    }


def _schema_field(field: Field, depth: int) -> dict[str, Any]:
    inner = _schema_kind(field.kind, field.args, depth)
    if field.null:
        return {"anyOf": [inner, {"type": "null"}]}
    return inner


def _schema_kind(kind: str, args: dict[str, Any], depth: int) -> dict[str, Any]:
    if kind == "const":
        return {"const": args["value"]}
    if kind == "enum":
        return {"type": "string", "enum": list(args["values"])}
    if kind == "bool":
        return {"type": "boolean"}
    if kind == "int":
        schema: dict[str, Any] = {"type": "integer"}
        if "minimum" in args:
            schema["minimum"] = args["minimum"]
        if "maximum" in args:
            schema["maximum"] = args["maximum"]
        return schema
    if kind == "str":
        schema = {"type": "string", "minLength": args.get("min_len", 0), "maxLength": args.get("max_len", 256)}
        if "pattern" in args:
            schema["pattern"] = args["pattern"]
        return schema
    if kind == "id":
        return {"type": "string", "pattern": ID_PATTERN}
    if kind == "label":
        return {"type": "string", "pattern": LABEL_PATTERN}
    if kind == "asset":
        return {"type": "string", "pattern": ASSET_PATTERN}
    if kind == "token":
        return {"type": "string", "pattern": TOKEN_PATTERN}
    if kind in ("amount", "index"):
        return {"type": "string", "pattern": r"^(0|[1-9][0-9]{0,19})$"}
    if kind == "digest":
        return {"type": "string", "pattern": r"^s512:[0-9a-f]{128}$"}
    if kind == "hex":
        exact = args.get("nbytes")
        if exact is not None:
            return {"type": "string", "pattern": f"^(?:[0-9a-f]{{2}}){{{exact}}}$"}
        low = args.get("min_bytes", 1)
        high = args.get("max_bytes", 20000)
        return {"type": "string", "pattern": f"^(?:[0-9a-f]{{2}}){{{low},{high}}}$"}
    if kind == "object":
        if "type_id" in args:
            return _schema_object(REGISTRY[args["type_id"]].fields, _depth=depth + 1)
        return _schema_object(args["fields"], _depth=depth + 1)
    if kind == "opaque":
        return {
            "type": "object",
            "description": "Opaque to protocol code. It is hashed and never interpreted.",
        }
    if kind == "array":
        schema = {
            "type": "array",
            "items": _schema_field(args["item"], depth + 1),
            "minItems": args.get("min_items", 0),
            "maxItems": args.get("max_items", 256),
        }
        if args.get("unique"):
            schema["uniqueItems"] = True
        return schema
    raise SchemaError("", f"unknown field kind {kind}")

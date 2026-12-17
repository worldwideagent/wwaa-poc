"""Pending contract extensions for the cold-device Unix-socket protocol.

Frozen ``signer.request`` and ``signer.response`` (``wwaa_core.types.signing``
and ``wwaa_services.cold_device.protocol``) do not yet carry:

1. ``approval_code``: per-approval code supplied by the caller on
   ``SIGN_ROOT_MANDATE``, ``SIGN_POLICY_UPDATE``, and ``SIGN_APPROVAL``.
2. ``payload_type`` and ``payload``: canonical object whose ``record_digest``
   must match ``m["payload_digest"]`` on cold signing operations.
3. ``stats`` on ``GET_STATS`` responses, including ``signatures_by_owner``.

Every request's frozen 8 core fields are still validated through frozen
``admit_cold``, and every response's frozen 9 core fields are validated through
frozen ``validate("signer.response", ...)``. Unknown fields are rejected.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any

from wwaa_core.canonical import (
    MAX_FRAME_BODY,
    CanonicalError,
    FrameError,
    decode_frame,
    dumps,
    encode_frame,
    loads_strict,
)
from wwaa_core.types import SchemaError, validate
from wwaa_core.types.signing import SignerOp

FROZEN_REQUEST_KEYS: frozenset[str] = frozenset(
    {
        "schema",
        "v",
        "req_id",
        "type",
        "account_id",
        "m",
        "kem_ciphertext",
        "evidence",
    }
)

FROZEN_RESPONSE_KEYS: frozenset[str] = frozenset(
    {
        "schema",
        "req_id",
        "result",
        "code",
        "key_id",
        "signature",
        "audit_seq",
        "shared_secret",
        "public_key",
    }
)

ALLOWED_COLD_EXTENSIONS: dict[SignerOp, frozenset[str]] = {
    SignerOp.SIGN_ROOT_MANDATE: frozenset({"approval_code", "payload_type", "payload"}),
    SignerOp.SIGN_POLICY_UPDATE: frozenset({"approval_code", "payload_type", "payload"}),
    SignerOp.SIGN_APPROVAL: frozenset({"approval_code", "payload_type", "payload"}),
    SignerOp.GET_PUBLIC: frozenset(),
    SignerOp.GET_STATS: frozenset(),
}

ALLOWED_COLD_PAYLOAD_TYPES: dict[SignerOp, frozenset[str]] = {
    SignerOp.SIGN_ROOT_MANDATE: frozenset({"auth.mandate"}),
    SignerOp.SIGN_POLICY_UPDATE: frozenset({"auth.policy_update", "client.rebind"}),
    SignerOp.SIGN_APPROVAL: frozenset({"spine.owner_approval"}),
}

_APPROVAL_CODE_RE = re.compile(r"^[A-Za-z0-9._-]{6,64}$")


def validate_approval_code(value: Any) -> str:
    """Validate a caller-supplied per-approval code string."""
    if not isinstance(value, str) or _APPROVAL_CODE_RE.fullmatch(value) is None:
        raise SchemaError(
            "signer.request.approval_code",
            "approval_code must be 6..64 characters of [A-Za-z0-9._-]",
        )
    return value


def split_cold_request(raw: Mapping[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
    """Split a cold-device request into frozen core fields and validated pending fields."""
    if not isinstance(raw, Mapping):
        raise SchemaError("signer.request", "expected an object")
    raw_dict = dict(raw)
    op_name = raw_dict.get("type")
    if not isinstance(op_name, str):
        raise SchemaError("signer.request.type", "missing or invalid operation type")
    try:
        op = SignerOp(op_name)
    except ValueError as exc:
        raise SchemaError("signer.request.type", "value is outside the closed set") from exc

    allowed_ext = ALLOWED_COLD_EXTENSIONS.get(op, frozenset())
    extra_keys = set(raw_dict) - FROZEN_REQUEST_KEYS
    unknown = sorted(extra_keys - allowed_ext)
    if unknown:
        raise SchemaError("signer.request", "unknown fields: " + ", ".join(unknown))

    core = {k: raw_dict[k] for k in raw_dict if k in FROZEN_REQUEST_KEYS}
    ext: dict[str, Any] = {}

    if op in ALLOWED_COLD_PAYLOAD_TYPES:
        if "approval_code" in raw_dict and raw_dict["approval_code"] is not None:
            ext["approval_code"] = validate_approval_code(raw_dict["approval_code"])
        else:
            ext["approval_code"] = None

        if "payload_type" not in raw_dict or "payload" not in raw_dict:
            raise SchemaError(
                "signer.request",
                f"{op.value} requires payload_type and payload to verify payload_digest",
            )
        payload_type = raw_dict["payload_type"]
        if not isinstance(payload_type, str) or payload_type not in ALLOWED_COLD_PAYLOAD_TYPES[op]:
            raise SchemaError(
                "signer.request.payload_type",
                f"payload_type {payload_type!r} is not allowed for {op.value}",
            )
        ext["payload_type"] = payload_type
        ext["payload"] = validate(payload_type, raw_dict["payload"])

    return core, ext


def validate_cold_stats(stats: Any) -> dict[str, Any]:
    """Validate the pending ``stats`` object carried on cold-device ``GET_STATS`` responses."""
    if type(stats) is not dict:
        raise SchemaError("signer.response.stats", "expected an object")
    for key in (
        "accepted_connections",
        "op_connections",
        "signed_count",
        "refused_count",
        "audit_lines",
    ):
        val = stats.get(key)
        if type(val) is not int or val < 0:
            raise SchemaError(f"signer.response.stats.{key}", "expected a non-negative integer")
    for mapping_key in ("ops", "signatures_by_owner"):
        mapping = stats.get(mapping_key)
        if type(mapping) is not dict:
            raise SchemaError(f"signer.response.stats.{mapping_key}", "expected an object")
        for k, v in mapping.items():
            if not isinstance(k, str) or type(v) is not int or v < 0:
                raise SchemaError(
                    f"signer.response.stats.{mapping_key}",
                    "expected string keys with non-negative integer values",
                )
    try:
        dumps(stats)
    except CanonicalError as exc:
        raise SchemaError("signer.response.stats", str(exc)) from exc
    return dict(stats)


def encode_cold_request_ext(obj: Mapping[str, Any]) -> bytes:
    """Validate a core or extended cold-device request and return one canonical frame."""
    core, _ext = split_cold_request(obj)
    validate("signer.request", core)
    return encode_frame(dict(obj))


def encode_cold_response_ext(obj: Mapping[str, Any]) -> bytes:
    """Validate a core or stats-extended cold-device response and return one canonical frame."""
    raw = dict(obj)
    extra = set(raw) - FROZEN_RESPONSE_KEYS
    unknown = sorted(extra - {"stats"})
    if unknown:
        raise SchemaError("signer.response", "unknown fields: " + ", ".join(unknown))
    core = {k: raw[k] for k in raw if k in FROZEN_RESPONSE_KEYS}
    validated = validate("signer.response", core)
    if "stats" in raw:
        validated["stats"] = validate_cold_stats(raw["stats"])
    return encode_frame(validated)


def decode_cold_response_ext(buf: bytes) -> tuple[dict[str, Any], int]:
    """Decode one canonical cold-device response frame, allowing the pending ``stats`` field."""
    value, consumed = decode_frame(buf)
    if type(value) is not dict:
        raise FrameError("response frame body must be a JSON object")
    extra = set(value) - FROZEN_RESPONSE_KEYS
    unknown = sorted(extra - {"stats"})
    if unknown:
        raise SchemaError("signer.response", "unknown fields: " + ", ".join(unknown))
    core = {k: value[k] for k in value if k in FROZEN_RESPONSE_KEYS}
    validated = validate("signer.response", core)
    if "stats" in value:
        validated["stats"] = validate_cold_stats(value["stats"])
    return validated, consumed


def loads_canonical_object(raw_body: bytes) -> dict[str, Any]:
    """Parse strictly canonical JSON bytes and require a top-level object."""
    value = loads_strict(raw_body, reject_noncanonical=True, max_bytes=MAX_FRAME_BODY)
    if type(value) is not dict:
        raise CanonicalError("top-level JSON value must be an object")
    return value


__all__ = [
    "ALLOWED_COLD_EXTENSIONS",
    "ALLOWED_COLD_PAYLOAD_TYPES",
    "FROZEN_REQUEST_KEYS",
    "FROZEN_RESPONSE_KEYS",
    "decode_cold_response_ext",
    "encode_cold_request_ext",
    "encode_cold_response_ext",
    "loads_canonical_object",
    "split_cold_request",
    "validate_approval_code",
    "validate_cold_stats",
]

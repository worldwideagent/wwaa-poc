"""Pending contract extensions for the isolated signer socket protocol.

The core wire records ``signer.request`` and ``signer.response`` are frozen by
package 0B (``wwaa_core.types.signing`` and
``wwaa_services.isolated_signer.protocol``). Several operations required by the
isolated signer need additional structured fields not yet present on those
frozen records:

1. Payload binding verification on signing operations:
   - ``payload_type`` (registered record type in ``wwaa_core.dst.RECORD_TYPES``)
   - ``payload`` (canonical JSON record whose ``record_digest`` must equal
     ``m["payload_digest"]``)
2. Stateless re-check evidence on ``SIGN_DISPATCH`` and ``SIGN_CHILD_MANDATE``:
   - ``recheck_context`` (optional canonical JSON dict; the daemon reads only
     ``mandate_chain`` and non-cold-root intermediate ``public_keys``, and
     ignores caller-asserted ``current_epoch``, ``amount``, ``fee_amount``,
     ``asset_id``, ``action_kind``, and ``per_action_limits``)
3. Enclosing signed envelope verification on ``KEM_DECAPSULATE``:
   - ``envelope`` (``wwap.envelope`` wrapping an ``access.release`` record whose
     9,752-byte FrodoKEM ciphertext currently exceeds ``WwapEnvelope``'s 8,192 B
     opaque cap in frozen ``wwaa_core.types.commerce``)
   - ``sender_key`` (``key`` record of the envelope sender)
4. Cold-root verification on ``APPLY_POLICY_UPDATE``:
   - ``policy_update`` (``auth.policy_update`` or ``client.rebind``)
   - ``cold_root_signature`` (``signature.block`` signed by the pinned cold root)
   - ``activate_pending_key`` (optional bool to promote a prepared delegate key)
5. Owner approval on ``SIGN_SPINE_DECISION``:
   - ``owner_approval`` (optional ``spine.owner_approval`` record; required for
     ``PROCEDURES`` ``PROMOTE`` decisions to bind ``subject_digest`` to
     ``payload.target_revision_digest``)
   - ``owner_approval_signature`` (optional ``signature.block`` signed by the
     pinned cold root)
6. Counter snapshot on ``GET_STATS`` responses:
   - ``stats`` (object carrying socket accept, signature, refusal, and audit
     counters plus the current policy epoch)

Every request's core 8 fields are still validated through the frozen
``admit_delegate`` / ``admit_adjudicator`` / ``admit_kem`` functions, and every
response's core 9 fields are validated through frozen ``validate("signer.response", ...)``.
No unknown field outside this closed set is ever accepted.
"""

from __future__ import annotations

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
    parse_amount,
)
from wwaa_core.dst import RECORD_TYPES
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

# Per-operation allow-list of pending extension request fields.
ALLOWED_REQUEST_EXTENSIONS: dict[SignerOp, frozenset[str]] = {
    SignerOp.SIGN_DISPATCH: frozenset({"payload_type", "payload", "recheck_context"}),
    SignerOp.SIGN_WWAP_ENVELOPE: frozenset({"payload_type", "payload"}),
    SignerOp.SIGN_CHILD_MANDATE: frozenset({"payload_type", "payload", "recheck_context"}),
    SignerOp.SIGN_SPINE_DECISION: frozenset(
        {"payload_type", "payload", "owner_approval", "owner_approval_signature"}
    ),
    SignerOp.APPLY_POLICY_UPDATE: frozenset(
        {"policy_update", "cold_root_signature", "activate_pending_key"}
    ),
    SignerOp.KEM_DECAPSULATE: frozenset({"envelope", "sender_key"}),
    SignerOp.PREPARE_ROTATION: frozenset(),
    SignerOp.GET_PUBLIC: frozenset(),
    SignerOp.GET_STATS: frozenset(),
}

# Closed field set inside ``recheck_context`` for stateless re-check evidence.
ALLOWED_RECHECK_CONTEXT_KEYS: frozenset[str] = frozenset(
    {
        "mandate_chain",
        "public_keys",
        "current_epoch",
        "amount",
        "fee_amount",
        "asset_id",
        "action_kind",
        "per_action_limits",
    }
)

# Expected payload_type per signing op (None means any registered record type).
REQUIRED_PAYLOAD_TYPE: dict[SignerOp, str | None] = {
    SignerOp.SIGN_DISPATCH: "dispatch.envelope",
    SignerOp.SIGN_CHILD_MANDATE: "auth.child_mandate",
    SignerOp.SIGN_SPINE_DECISION: "spine.promotion_decision",
    SignerOp.SIGN_WWAP_ENVELOPE: None,
}

POLICY_UPDATE_SCHEMAS: dict[str, str] = {
    "wwaa-poc/auth.policy_update/1": "auth.policy_update",
    "wwaa-poc/client.rebind/1": "client.rebind",
}

_RECORD_TYPE_SET: frozenset[str] = frozenset(RECORD_TYPES)
_MANDATE_SCHEMAS: dict[str, str] = {
    "wwaa-poc/auth.mandate/1": "auth.mandate",
    "wwaa-poc/auth.child_mandate/1": "auth.child_mandate",
}


def validate_recheck_context(ctx: Any) -> dict[str, Any]:
    """Validate structured stateless re-check evidence carried in ``recheck_context``."""
    if type(ctx) is not dict:
        raise SchemaError("signer.request.recheck_context", "expected an object or null")
    unknown = sorted(set(ctx) - ALLOWED_RECHECK_CONTEXT_KEYS)
    if unknown:
        raise SchemaError(
            "signer.request.recheck_context",
            "unknown fields: " + ", ".join(unknown),
        )
    out: dict[str, Any] = {}

    if "mandate_chain" in ctx and ctx["mandate_chain"] is not None:
        raw_chain = ctx["mandate_chain"]
        if type(raw_chain) is not list:
            raise SchemaError("signer.request.recheck_context.mandate_chain", "expected a list")
        validated_chain: list[dict[str, Any]] = []
        for idx, item in enumerate(raw_chain):
            if type(item) is not dict or set(item) != {"body", "signature"}:
                raise SchemaError(
                    f"signer.request.recheck_context.mandate_chain[{idx}]",
                    "expected {body, signature}",
                )
            body = item["body"]
            if type(body) is not dict:
                raise SchemaError(
                    f"signer.request.recheck_context.mandate_chain[{idx}].body",
                    "expected an object",
                )
            m_type = _MANDATE_SCHEMAS.get(body.get("schema", ""))
            if m_type is None:
                raise SchemaError(
                    f"signer.request.recheck_context.mandate_chain[{idx}].body.schema",
                    "expected auth.mandate or auth.child_mandate schema",
                )
            validated_chain.append(
                {
                    "body": validate(m_type, body),
                    "signature": validate("signature.block", item["signature"]),
                }
            )
        out["mandate_chain"] = validated_chain

    if "public_keys" in ctx and ctx["public_keys"] is not None:
        raw_pks = ctx["public_keys"]
        if type(raw_pks) is not dict:
            raise SchemaError("signer.request.recheck_context.public_keys", "expected an object")
        validated_pks: dict[str, dict[str, Any]] = {}
        for kid, rec in raw_pks.items():
            if not isinstance(kid, str):
                raise SchemaError(
                    "signer.request.recheck_context.public_keys", "key ids must be strings"
                )
            validated_pks[kid] = validate("key", rec)
        out["public_keys"] = validated_pks

    if "current_epoch" in ctx and ctx["current_epoch"] is not None:
        val = ctx["current_epoch"]
        if type(val) is not int or val < 0:
            raise SchemaError(
                "signer.request.recheck_context.current_epoch",
                "expected a non-negative integer",
            )
        out["current_epoch"] = val

    for amt_field in ("amount", "fee_amount"):
        if amt_field in ctx and ctx[amt_field] is not None:
            val = ctx[amt_field]
            if type(val) is int and val >= 0:
                out[amt_field] = val
            elif isinstance(val, str):
                try:
                    out[amt_field] = parse_amount(val)
                except CanonicalError as exc:
                    raise SchemaError(f"signer.request.recheck_context.{amt_field}", str(exc)) from exc
            else:
                raise SchemaError(
                    f"signer.request.recheck_context.{amt_field}",
                    "expected a non-negative integer or amount string",
                )

    for str_field in ("asset_id", "action_kind"):
        if str_field in ctx and ctx[str_field] is not None:
            val = ctx[str_field]
            if not isinstance(val, str) or not val:
                raise SchemaError(
                    f"signer.request.recheck_context.{str_field}",
                    "expected a non-empty string",
                )
            out[str_field] = val

    if "per_action_limits" in ctx and ctx["per_action_limits"] is not None:
        raw_pal = ctx["per_action_limits"]
        if type(raw_pal) is not dict:
            raise SchemaError(
                "signer.request.recheck_context.per_action_limits", "expected an object"
            )
        validated_pal: dict[str, list[dict[str, Any]]] = {}
        for digest_key, rows in raw_pal.items():
            if not isinstance(digest_key, str) or type(rows) is not list:
                raise SchemaError(
                    "signer.request.recheck_context.per_action_limits",
                    "expected mapping of digest string to list of limit rows",
                )
            validated_rows: list[dict[str, Any]] = []
            for row in rows:
                if type(row) is not dict or set(row) != {"action_kind", "asset_id", "max_amount"}:
                    raise SchemaError(
                        "signer.request.recheck_context.per_action_limits",
                        "each row must carry action_kind, asset_id, max_amount",
                    )
                if not isinstance(row["action_kind"], str) or not isinstance(row["asset_id"], str):
                    raise SchemaError(
                        "signer.request.recheck_context.per_action_limits",
                        "action_kind and asset_id must be strings",
                    )
                max_amt = row["max_amount"]
                if not ((type(max_amt) is int and max_amt >= 0) or isinstance(max_amt, str)):
                    raise SchemaError(
                        "signer.request.recheck_context.per_action_limits",
                        "max_amount must be a non-negative integer or amount string",
                    )
                if isinstance(max_amt, str):
                    try:
                        parse_amount(max_amt)
                    except CanonicalError as exc:
                        raise SchemaError(
                            "signer.request.recheck_context.per_action_limits", str(exc)
                        ) from exc
                validated_rows.append(dict(row))
            validated_pal[digest_key] = validated_rows
        out["per_action_limits"] = validated_pal

    try:
        dumps(ctx)
    except CanonicalError as exc:
        raise SchemaError("signer.request.recheck_context", str(exc)) from exc
    return out


def validate_access_release_envelope(envelope: Any) -> tuple[dict[str, Any], dict[str, Any]]:
    """Validate an enclosing signed ``wwap.envelope`` carrying an ``access.release``.

    Frozen ``WwapEnvelope`` caps its opaque ``payload`` at 8,192 bytes, which is
    smaller than a hex-encoded 9,752-byte FrodoKEM-640-SHAKE ciphertext (~20 KiB).
    This pending helper validates the exact same outer fields and signature
    blocks while validating ``payload`` directly against ``access.release``.
    """
    if type(envelope) is not dict:
        raise SchemaError("envelope", "expected an object")
    expected_keys = {"schema", "v", "type", "payload", "att"}
    unknown = sorted(set(envelope) - expected_keys)
    if unknown:
        raise SchemaError("envelope", "unknown fields: " + ", ".join(unknown))
    missing = sorted(expected_keys - set(envelope))
    if missing:
        raise SchemaError("envelope", "missing fields: " + ", ".join(missing))
    if envelope["schema"] != "wwaa-poc/wwap.envelope/1":
        raise SchemaError("envelope.schema", "expected 'wwaa-poc/wwap.envelope/1'")
    if type(envelope["v"]) is not int or envelope["v"] != 1:
        raise SchemaError("envelope.v", "expected 1")
    if envelope["type"] != "access.release":
        raise SchemaError("envelope.type", "KEM_DECAPSULATE requires an access.release envelope")

    validated_payload = validate("access.release", envelope["payload"])

    raw_att = envelope["att"]
    if type(raw_att) is not list or not (1 <= len(raw_att) <= 8):
        raise SchemaError("envelope.att", "expected 1..8 signature blocks")
    validated_att = [validate("signature.block", item) for item in raw_att]

    validated_env = {
        "schema": "wwaa-poc/wwap.envelope/1",
        "v": 1,
        "type": "access.release",
        "payload": validated_payload,
        "att": validated_att,
    }
    return validated_env, validated_payload


def split_request(raw: Mapping[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
    """Separate a parsed request dict into frozen core fields and validated pending fields.

    Raises ``SchemaError`` if any unknown field is present or if a pending field
    is not permitted for ``raw["type"]`` or fails validation.
    """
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

    allowed_ext = ALLOWED_REQUEST_EXTENSIONS.get(op, frozenset())
    extra_keys = set(raw_dict) - FROZEN_REQUEST_KEYS
    unknown = sorted(extra_keys - allowed_ext)
    if unknown:
        raise SchemaError("signer.request", "unknown fields: " + ", ".join(unknown))

    core = {key: raw_dict[key] for key in raw_dict if key in FROZEN_REQUEST_KEYS}
    ext = _validate_request_extensions(op, {key: raw_dict[key] for key in extra_keys})
    return core, ext


def _validate_request_extensions(op: SignerOp, ext: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    if op in REQUIRED_PAYLOAD_TYPE:
        if "payload_type" not in ext or "payload" not in ext:
            raise SchemaError(
                "signer.request",
                f"{op.value} requires payload_type and payload to verify payload_digest",
            )
        payload_type = ext["payload_type"]
        if not isinstance(payload_type, str) or payload_type not in _RECORD_TYPE_SET:
            raise SchemaError("signer.request.payload_type", "unknown record type")
        expected_type = REQUIRED_PAYLOAD_TYPE[op]
        if expected_type is not None and payload_type != expected_type:
            raise SchemaError(
                "signer.request.payload_type",
                f"{op.value} requires payload_type {expected_type!r}",
            )
        out["payload_type"] = payload_type
        out["payload"] = validate(payload_type, ext["payload"])

        if "recheck_context" in ext and ext["recheck_context"] is not None:
            out["recheck_context"] = validate_recheck_context(ext["recheck_context"])
        elif "recheck_context" in ext:
            out["recheck_context"] = None

        if "owner_approval" in ext and ext["owner_approval"] is not None:
            out["owner_approval"] = validate("spine.owner_approval", ext["owner_approval"])
        elif "owner_approval" in ext:
            out["owner_approval"] = None

        if "owner_approval_signature" in ext and ext["owner_approval_signature"] is not None:
            out["owner_approval_signature"] = validate(
                "signature.block", ext["owner_approval_signature"]
            )
        elif "owner_approval_signature" in ext:
            out["owner_approval_signature"] = None

    elif op is SignerOp.APPLY_POLICY_UPDATE:
        if "policy_update" not in ext or "cold_root_signature" not in ext:
            raise SchemaError(
                "signer.request",
                "APPLY_POLICY_UPDATE requires policy_update and cold_root_signature",
            )
        raw_update = ext["policy_update"]
        if type(raw_update) is not dict:
            raise SchemaError("signer.request.policy_update", "expected an object")
        update_schema = raw_update.get("schema")
        update_type = POLICY_UPDATE_SCHEMAS.get(update_schema) if isinstance(update_schema, str) else None
        if update_type is None:
            raise SchemaError(
                "signer.request.policy_update.schema",
                "expected auth.policy_update or client.rebind schema",
            )
        out["policy_update_type"] = update_type
        out["policy_update"] = validate(update_type, raw_update)
        out["cold_root_signature"] = validate("signature.block", ext["cold_root_signature"])
        activate = ext.get("activate_pending_key", False)
        if type(activate) is not bool:
            raise SchemaError("signer.request.activate_pending_key", "expected a boolean")
        out["activate_pending_key"] = activate

    elif op is SignerOp.KEM_DECAPSULATE:
        if "envelope" not in ext or "sender_key" not in ext:
            raise SchemaError(
                "signer.request",
                "KEM_DECAPSULATE requires envelope and sender_key",
            )
        validated_env, validated_payload = validate_access_release_envelope(ext["envelope"])
        out["envelope"] = validated_env
        out["access_release"] = validated_payload
        out["sender_key"] = validate("key", ext["sender_key"])

    return out


def validate_stats_object(stats: Any) -> dict[str, Any]:
    """Validate the pending ``stats`` object carried on ``GET_STATS`` responses."""
    if type(stats) is not dict:
        raise SchemaError("signer.response.stats", "expected an object")
    required_ints = (
        "accepted_connections",
        "op_connections",
        "signed_count",
        "decapsulated_count",
        "refused_count",
        "indeterminate_count",
        "audit_lines",
    )
    for key in required_ints:
        val = stats.get(key)
        if type(val) is not int or val < 0:
            raise SchemaError(f"signer.response.stats.{key}", "expected a non-negative integer")
    if not isinstance(stats.get("policy_epoch"), str):
        raise SchemaError("signer.response.stats.policy_epoch", "expected an index string")
    for mapping_key in ("ops", "sockets"):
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


def encode_request_ext(obj: Mapping[str, Any]) -> bytes:
    """Validate a core or extended signer request and return one canonical frame."""
    core, _ext = split_request(obj)
    validate("signer.request", core)
    return encode_frame(dict(obj))


def decode_request_raw(buf: bytes) -> tuple[dict[str, Any], int]:
    """Decode one strictly canonical JSON request frame without stripping pending fields."""
    value, consumed = decode_frame(buf)
    if type(value) is not dict:
        raise FrameError("request frame body must be a JSON object")
    return value, consumed


def encode_response_ext(obj: Mapping[str, Any]) -> bytes:
    """Validate a core or stats-extended signer response and return one canonical frame."""
    raw = dict(obj)
    extra = set(raw) - FROZEN_RESPONSE_KEYS
    unknown = sorted(extra - {"stats"})
    if unknown:
        raise SchemaError("signer.response", "unknown fields: " + ", ".join(unknown))
    core = {k: raw[k] for k in raw if k in FROZEN_RESPONSE_KEYS}
    validated_core = validate("signer.response", core)
    if "stats" in raw:
        validated_core["stats"] = validate_stats_object(raw["stats"])
    return encode_frame(validated_core)


def decode_response_ext(buf: bytes) -> tuple[dict[str, Any], int]:
    """Decode one canonical signer response frame, allowing the pending ``stats`` field."""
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
        validated["stats"] = validate_stats_object(value["stats"])
    return validated, consumed


def loads_canonical_object(raw_body: bytes) -> dict[str, Any]:
    """Parse strictly canonical JSON bytes and require a top-level object."""
    value = loads_strict(raw_body, reject_noncanonical=True, max_bytes=MAX_FRAME_BODY)
    if type(value) is not dict:
        raise CanonicalError("top-level JSON value must be an object")
    return value


__all__ = [
    "ALLOWED_RECHECK_CONTEXT_KEYS",
    "ALLOWED_REQUEST_EXTENSIONS",
    "FROZEN_REQUEST_KEYS",
    "FROZEN_RESPONSE_KEYS",
    "POLICY_UPDATE_SCHEMAS",
    "REQUIRED_PAYLOAD_TYPE",
    "decode_request_raw",
    "decode_response_ext",
    "encode_request_ext",
    "encode_response_ext",
    "loads_canonical_object",
    "split_request",
    "validate_access_release_envelope",
    "validate_recheck_context",
    "validate_stats_object",
]

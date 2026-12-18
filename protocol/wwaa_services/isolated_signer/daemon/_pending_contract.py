"""Pending contract extensions for the isolated signer socket protocol.

Contract Amendment 5 froze almost every field that previously lived here inside
``wwaa_core.types.signing`` (``payload_type``, ``payload``, ``recheck_context``
on ``SIGN_CHILD_MANDATE``, ``evidence.action_intent``, ``evidence.authorization``,
``envelope`` + ``sender_key`` on ``KEM_DECAPSULATE`` with the 131 KiB
``wwap.envelope`` cap, ``policy_update`` + ``cold_root_signature`` +
``activate_pending_key`` on ``APPLY_POLICY_UPDATE``, ``owner_approval_signature``
on ``SIGN_SPINE_DECISION``, and ``signer.stats`` on ``signer.response``).
All of those now validate directly through frozen ``wwaa_core.types`` and
``wwaa_services.isolated_signer.protocol``.

Only three items remain pending here (filed under CHANGE REQUESTS for 0B):
1. ``recheck_context`` on ``SIGN_WWAP_ENVELOPE``: carries signed
   ``mandate_chain`` ``[{body, signature}, ...]`` records and optional
   non-cold-root intermediate delegate ``public_keys`` for ``recheck_gated_send``
   (frozen ``signing.py`` currently allows only ``payload_type`` and ``payload``
   on ``SIGN_WWAP_ENVELOPE``, while ``evidence.mandate_chain`` holds digest
   strings only).
2. ``owner_approval`` (``spine.owner_approval``) on ``SIGN_SPINE_DECISION``:
   required by Finding 10 / Ruling 14 to bind ``owner_approval.subject_digest``
   to ``payload.target_revision_digest`` and verify the owner-console context.
3. Optional ``delegate_key_id`` (``s512:`` digest) on ``auth.mandate`` and
   ``auth.child_mandate`` bodies (Contract Amendment 6 / Ruling 16). Once 0B
   freezes ``delegate_key_id`` in ``wwaa_core.types.auth``, the compatibility
   helpers delegate directly to frozen ``validate(...)`` and ``record_digest(...)``.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from wwaa_core.canonical import (
    MAX_FRAME_BODY,
    CanonicalError,
    dumps,
    encode_frame,
    loads_strict,
)
from wwaa_core.dst import DigestError, digest_text, object_digest, parse_digest_text
from wwaa_core.types import REGISTRY, SchemaError, record_digest, validate
from wwaa_core.types.signing import SignerOp

_MANDATE_SCHEMAS: dict[str, str] = {
    "wwaa-poc/auth.mandate/1": "auth.mandate",
    "wwaa-poc/auth.child_mandate/1": "auth.child_mandate",
}
_ENVELOPE_RECHECK_KEYS: frozenset[str] = frozenset({"mandate_chain", "public_keys"})


def mandate_has_frozen_delegate_key_id() -> bool:
    """Return True once frozen ``auth.mandate`` and ``auth.child_mandate`` include ``delegate_key_id``."""
    for type_id in ("auth.mandate", "auth.child_mandate"):
        rec = REGISTRY.get(type_id)
        if rec is None or not any(f.name == "delegate_key_id" for f in rec.fields):
            return False
    return True


def validate_mandate_body_compat(type_id: str, body: Mapping[str, Any]) -> dict[str, Any]:
    """Validate ``auth.mandate`` or ``auth.child_mandate`` accepting pending ``delegate_key_id``."""
    raw = dict(body)
    if mandate_has_frozen_delegate_key_id() or "delegate_key_id" not in raw:
        return validate(type_id, raw)
    dkid = raw.pop("delegate_key_id")
    validated = validate(type_id, raw)
    if not isinstance(dkid, str):
        raise SchemaError(f"{type_id}.delegate_key_id", "expected an s512 digest")
    try:
        parse_digest_text(dkid)
    except DigestError as exc:
        raise SchemaError(f"{type_id}.delegate_key_id", str(exc)) from exc
    validated["delegate_key_id"] = dkid
    return validated


def mandate_digest_compat(body: Mapping[str, Any]) -> str:
    """Compute canonical ``s512:...`` object digest for a root or child mandate body."""
    schema = body.get("schema")
    type_id = _MANDATE_SCHEMAS.get(schema) if isinstance(schema, str) else None
    if type_id is None:
        raise SchemaError("mandate.schema", "expected auth.mandate or auth.child_mandate schema")
    validated = validate_mandate_body_compat(type_id, body)
    if mandate_has_frozen_delegate_key_id() or "delegate_key_id" not in validated:
        return digest_text(record_digest(type_id, validated))
    return digest_text(object_digest(type_id, validated))


def validate_envelope_recheck_context(ctx: Any) -> dict[str, Any]:
    """Validate pending ``recheck_context`` on ``SIGN_WWAP_ENVELOPE`` (mandate_chain + public_keys only)."""
    if type(ctx) is not dict:
        raise SchemaError("signer.request.recheck_context", "expected an object or null")
    unknown = sorted(set(ctx) - _ENVELOPE_RECHECK_KEYS)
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
            path = f"signer.request.recheck_context.mandate_chain[{idx}]"
            if type(item) is not dict or set(item) != {"body", "signature"}:
                raise SchemaError(path, "expected {body, signature}")
            body = item["body"]
            if type(body) is not dict:
                raise SchemaError(f"{path}.body", "expected an object")
            m_type = _MANDATE_SCHEMAS.get(body.get("schema", ""))
            if m_type is None:
                raise SchemaError(f"{path}.body.schema", "expected auth.mandate or auth.child_mandate schema")
            validated_chain.append(
                {
                    "body": validate_mandate_body_compat(m_type, body),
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
                raise SchemaError("signer.request.recheck_context.public_keys", "key ids must be strings")
            validated_pks[kid] = validate("key", rec)
        out["public_keys"] = validated_pks
    try:
        dumps(ctx)
    except CanonicalError as exc:
        raise SchemaError("signer.request.recheck_context", str(exc)) from exc
    return out


def _strip_pending_mandate_delegate_key_ids(
    raw_chain: Any,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Validate a raw mandate chain with pending ``delegate_key_id`` and return ``(full, stripped)``."""
    if type(raw_chain) is not list:
        raise SchemaError("signer.request.recheck_context.mandate_chain", "expected a list")
    full_chain: list[dict[str, Any]] = []
    stripped_chain: list[dict[str, Any]] = []
    for idx, item in enumerate(raw_chain):
        path = f"signer.request.recheck_context.mandate_chain[{idx}]"
        if type(item) is not dict or set(item) != {"body", "signature"}:
            raise SchemaError(path, "expected {body, signature}")
        body = item["body"]
        if type(body) is not dict:
            raise SchemaError(f"{path}.body", "expected an object")
        m_type = _MANDATE_SCHEMAS.get(body.get("schema", ""))
        if m_type is None:
            raise SchemaError(f"{path}.body.schema", "expected auth.mandate or auth.child_mandate schema")
        val_body = validate_mandate_body_compat(m_type, body)
        val_sig = validate("signature.block", item["signature"])
        full_chain.append({"body": val_body, "signature": val_sig})
        body_no_dkid = {k: v for k, v in val_body.items() if k != "delegate_key_id"}
        stripped_chain.append({"body": body_no_dkid, "signature": val_sig})
    return full_chain, stripped_chain


def split_pending_request(raw: Mapping[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
    """Strip and validate only the fields not yet frozen in ``wwaa_core.types.signing``.

    Returns ``(frozen_request, pending)`` so ``frozen_request`` can be passed
    straight into frozen ``admit_delegate`` / ``admit_adjudicator`` / ``admit_kem``.
    """
    if not isinstance(raw, Mapping):
        raise SchemaError("signer.request", "expected an object")
    frozen = dict(raw)
    pending: dict[str, Any] = {}
    op_name = frozen.get("type")

    if op_name == SignerOp.SIGN_WWAP_ENVELOPE.value and "recheck_context" in frozen:
        raw_rc = frozen.pop("recheck_context")
        if raw_rc is not None:
            pending["recheck_context"] = validate_envelope_recheck_context(raw_rc)
        else:
            pending["recheck_context"] = None

    if op_name == SignerOp.SIGN_SPINE_DECISION.value and "owner_approval" in frozen:
        raw_oa = frozen.pop("owner_approval")
        if raw_oa is not None:
            pending["owner_approval"] = validate("spine.owner_approval", raw_oa)
        else:
            pending["owner_approval"] = None

    if op_name == SignerOp.SIGN_CHILD_MANDATE.value and not mandate_has_frozen_delegate_key_id():
        raw_payload = frozen.get("payload")
        if type(raw_payload) is dict and "delegate_key_id" in raw_payload:
            val_child = validate_mandate_body_compat("auth.child_mandate", raw_payload)
            pending["child_payload_full"] = val_child
            frozen["payload"] = {k: v for k, v in val_child.items() if k != "delegate_key_id"}
        raw_rc = frozen.get("recheck_context")
        if type(raw_rc) is dict and type(raw_rc.get("mandate_chain")) is list:
            if any(
                type(item) is dict
                and type(item.get("body")) is dict
                and "delegate_key_id" in item["body"]
                for item in raw_rc["mandate_chain"]
            ):
                full_chain, stripped_chain = _strip_pending_mandate_delegate_key_ids(
                    raw_rc["mandate_chain"]
                )
                pending["mandate_chain_full"] = full_chain
                rc_copy = dict(raw_rc)
                rc_copy["mandate_chain"] = stripped_chain
                frozen["recheck_context"] = rc_copy

    return frozen, pending


def encode_request_pending(obj: Mapping[str, Any]) -> bytes:
    """Validate a signer request (frozen fields + pending extensions) and return one canonical frame."""
    frozen, _pending = split_pending_request(obj)
    validate("signer.request", frozen)
    return encode_frame(dict(obj))


def loads_canonical_object(raw_body: bytes) -> dict[str, Any]:
    """Parse strictly canonical JSON bytes and require a top-level object."""
    value = loads_strict(raw_body, reject_noncanonical=True, max_bytes=MAX_FRAME_BODY)
    if type(value) is not dict:
        raise CanonicalError("top-level JSON value must be an object")
    return value


__all__ = [
    "encode_request_pending",
    "loads_canonical_object",
    "mandate_digest_compat",
    "mandate_has_frozen_delegate_key_id",
    "split_pending_request",
    "validate_envelope_recheck_context",
    "validate_mandate_body_compat",
]

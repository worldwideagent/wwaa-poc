"""Pending contract extensions for the isolated signer socket protocol.

Contract Amendment 5 froze ``payload_type``, ``payload``, ``recheck_context``
on ``SIGN_CHILD_MANDATE``, ``evidence.action_intent``, ``evidence.authorization``,
``envelope`` + ``sender_key`` on ``KEM_DECAPSULATE``, ``policy_update`` +
``cold_root_signature`` + ``activate_pending_key`` on ``APPLY_POLICY_UPDATE``,
``owner_approval_signature`` on ``SIGN_SPINE_DECISION``, and ``signer.stats``
on ``signer.response``.

Contract Amendment 6 froze optional ``delegate_key_id`` on ``auth.mandate`` /
``auth.child_mandate`` and ``owner_approval`` on ``SIGN_SPINE_DECISION``. All
of those now validate directly through frozen ``wwaa_core.types`` and
``wwaa_services.isolated_signer.protocol``.

Only one field remains pending here (being frozen in parallel by package 0B):
- ``recheck_context`` on ``SIGN_WWAP_ENVELOPE``: carries signed
  ``mandate_chain`` ``[{body, signature}, ...]`` records and optional
  non-cold-root intermediate delegate ``public_keys`` for ``recheck_gated_send``
  (frozen ``signing.py`` currently allows only ``payload_type`` and ``payload``
  on ``SIGN_WWAP_ENVELOPE``, while ``evidence.mandate_chain`` holds digest
  strings only).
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
from wwaa_core.types import SchemaError, validate
from wwaa_core.types.signing import SignerOp

_MANDATE_SCHEMAS: dict[str, str] = {
    "wwaa-poc/auth.mandate/1": "auth.mandate",
    "wwaa-poc/auth.child_mandate/1": "auth.child_mandate",
}
_ENVELOPE_RECHECK_KEYS: frozenset[str] = frozenset({"mandate_chain", "public_keys"})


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
                raise SchemaError(
                    f"{path}.body.schema",
                    "expected auth.mandate or auth.child_mandate schema",
                )
            validated_chain.append(
                {
                    "body": validate(m_type, dict(body)),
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
                    "signer.request.recheck_context.public_keys",
                    "key ids must be strings",
                )
            validated_pks[kid] = validate("key", rec)
        out["public_keys"] = validated_pks
    try:
        dumps(ctx)
    except CanonicalError as exc:
        raise SchemaError("signer.request.recheck_context", str(exc)) from exc
    return out


def split_pending_request(raw: Mapping[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
    """Strip and validate only ``recheck_context`` on ``SIGN_WWAP_ENVELOPE``.

    Every other request extension (including Amendment 6 ``delegate_key_id`` and
    ``owner_approval``) remains on ``frozen_request`` and is validated directly by
    frozen ``admit_delegate`` / ``admit_adjudicator`` / ``admit_kem``.
    """
    if not isinstance(raw, Mapping):
        raise SchemaError("signer.request", "expected an object")
    frozen = dict(raw)
    pending: dict[str, Any] = {}
    if frozen.get("type") == SignerOp.SIGN_WWAP_ENVELOPE.value and "recheck_context" in frozen:
        raw_rc = frozen.pop("recheck_context")
        if raw_rc is not None:
            pending["recheck_context"] = validate_envelope_recheck_context(raw_rc)
        else:
            pending["recheck_context"] = None
    return frozen, pending


def encode_request_pending(obj: Mapping[str, Any]) -> bytes:
    """Validate a signer request (frozen fields + pending ``recheck_context``) and frame it."""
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
    "split_pending_request",
    "validate_envelope_recheck_context",
]

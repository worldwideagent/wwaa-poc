"""Pending contract extensions and approval-code binding helpers for ``cold.sock``.

Contract Amendment 5 froze ``approval_code``, ``payload_type``, ``payload``, and
``cold.stats`` on ``signer.response``. Contract Amendment 6 froze optional
``delegate_key_id`` on ``auth.mandate``. All of those now validate directly
through frozen ``wwaa_core.types`` and ``wwaa_services.cold_device.protocol``.

Only one field remains pending here (Trust-Path Finding 22 / Ruling 14, filed
under CHANGE REQUESTS for package 0B and package CONSOLE):
- ``approval_binding`` on ``SIGN_ROOT_MANDATE``, ``SIGN_POLICY_UPDATE``, and
  ``SIGN_APPROVAL``: binds the per-approval confirmation code verified by the
  owner console's ``SessionSecurityStore`` to ``(account_id, node_id, kind,
  payload_digest)`` via a domain-tagged SHAKE256-512 ``binding_digest``, so the
  cold device can verify the binding from the request alone without holding
  console session state.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any

from wwaa_core.canonical import MAX_FRAME_BODY, CanonicalError, dumps, encode_frame, loads_strict
from wwaa_core.dst import DigestError, digest, digest_text, parse_digest_text, tag_for
from wwaa_core.types import SchemaError, validate
from wwaa_core.types.model import ID_PATTERN
from wwaa_core.types.signing import SignerOp

APPROVAL_CODE_DOMAIN_TAG = tag_for("cold.approval_code")
# Pending domain tag (filed in CHANGE REQUESTS for package 0B: wwaa_core.dst.DOMAIN_TYPES).
APPROVAL_BINDING_DOMAIN_TAG = "wwaa-poc/v1/cold.approval_binding"

APPROVAL_KINDS: frozenset[str] = frozenset(
    {
        "MANDATE_ISSUE",
        "PROMOTION_APPROVAL",
        "CLIENT_REBIND",
        "EPOCH_BUMP",
        "ACTION_APPROVAL",
    }
)
_COLD_SIGN_OPS: frozenset[str] = frozenset(
    {
        SignerOp.SIGN_ROOT_MANDATE.value,
        SignerOp.SIGN_POLICY_UPDATE.value,
        SignerOp.SIGN_APPROVAL.value,
    }
)
_BINDING_KEYS: frozenset[str] = frozenset(
    {"account_id", "node_id", "kind", "payload_digest", "binding_digest"}
)
_ID_RE = re.compile(ID_PATTERN)
_CODE_RE = re.compile(r"^[A-Za-z0-9._-]{6,64}$")


def compute_approval_binding_digest(
    *,
    approval_code: str,
    account_id: str,
    node_id: str,
    kind: str,
    payload_digest: str,
) -> str:
    """Compute the canonical SHAKE256-512 digest binding an approval code to a card tuple.

    Binds ``(approval_code, account_id, node_id, kind, payload_digest)`` under
    ``APPROVAL_BINDING_DOMAIN_TAG`` so the cold device can re-verify from the
    request alone that the code the console verified was issued for this exact
    account, node, action kind, and canonical payload digest (Finding 22).
    """
    if not isinstance(approval_code, str) or _CODE_RE.fullmatch(approval_code) is None:
        raise ValueError("invalid approval_code format")
    if not isinstance(account_id, str) or _ID_RE.fullmatch(account_id) is None:
        raise ValueError(f"invalid account_id: {account_id!r}")
    if not isinstance(node_id, str) or _ID_RE.fullmatch(node_id) is None:
        raise ValueError(f"invalid node_id: {node_id!r}")
    if kind not in APPROVAL_KINDS:
        raise ValueError(f"unsupported approval kind: {kind!r}")
    parse_digest_text(payload_digest)
    preimage = dumps(
        {
            "account_id": account_id,
            "approval_code": approval_code,
            "kind": kind,
            "node_id": node_id,
            "payload_digest": payload_digest,
        }
    )
    return digest_text(digest(APPROVAL_BINDING_DOMAIN_TAG, preimage))


def build_approval_binding(
    *,
    approval_code: str,
    account_id: str,
    node_id: str,
    kind: str,
    payload_digest: str,
) -> dict[str, str]:
    """Construct a validated ``approval_binding`` object for a cold-device signing call."""
    binding_digest = compute_approval_binding_digest(
        approval_code=approval_code,
        account_id=account_id,
        node_id=node_id,
        kind=kind,
        payload_digest=payload_digest,
    )
    return {
        "account_id": account_id,
        "node_id": node_id,
        "kind": kind,
        "payload_digest": payload_digest,
        "binding_digest": binding_digest,
    }


def validate_approval_binding(raw: Any) -> dict[str, str]:
    """Strictly validate a pending ``approval_binding`` object."""
    if type(raw) is not dict:
        raise SchemaError("signer.request.approval_binding", "expected an object or null")
    unknown = sorted(set(raw) - _BINDING_KEYS)
    if unknown:
        raise SchemaError(
            "signer.request.approval_binding",
            "unknown fields: " + ", ".join(unknown),
        )
    missing = sorted(_BINDING_KEYS - set(raw))
    if missing:
        raise SchemaError(
            "signer.request.approval_binding",
            "missing required fields: " + ", ".join(missing),
        )
    acct = raw["account_id"]
    if not isinstance(acct, str) or _ID_RE.fullmatch(acct) is None:
        raise SchemaError("signer.request.approval_binding.account_id", "invalid identifier")
    node = raw["node_id"]
    if not isinstance(node, str) or _ID_RE.fullmatch(node) is None:
        raise SchemaError("signer.request.approval_binding.node_id", "invalid identifier")
    kind = raw["kind"]
    if not isinstance(kind, str) or kind not in APPROVAL_KINDS:
        raise SchemaError("signer.request.approval_binding.kind", "unsupported approval kind")
    pdig = raw["payload_digest"]
    bdig = raw["binding_digest"]
    try:
        if not isinstance(pdig, str):
            raise DigestError("expected string")
        parse_digest_text(pdig)
    except DigestError as exc:
        raise SchemaError("signer.request.approval_binding.payload_digest", str(exc)) from exc
    try:
        if not isinstance(bdig, str):
            raise DigestError("expected string")
        parse_digest_text(bdig)
    except DigestError as exc:
        raise SchemaError("signer.request.approval_binding.binding_digest", str(exc)) from exc
    try:
        dumps(raw)
    except CanonicalError as exc:
        raise SchemaError("signer.request.approval_binding", str(exc)) from exc
    return {
        "account_id": acct,
        "node_id": node,
        "kind": kind,
        "payload_digest": pdig,
        "binding_digest": bdig,
    }


def split_cold_pending_request(
    raw: Mapping[str, Any],
) -> tuple[dict[str, Any], dict[str, str] | None]:
    """Strip pending ``approval_binding`` before frozen ``admit_cold``.

    Returns ``(frozen_request, validated_approval_binding_or_none)``.
    """
    if not isinstance(raw, Mapping):
        raise SchemaError("signer.request", "expected an object")
    frozen = dict(raw)
    binding: dict[str, str] | None = None
    if frozen.get("type") in _COLD_SIGN_OPS and "approval_binding" in frozen:
        raw_binding = frozen.pop("approval_binding")
        if raw_binding is not None:
            binding = validate_approval_binding(raw_binding)
    return frozen, binding


def encode_cold_request_pending(obj: Mapping[str, Any]) -> bytes:
    """Validate a cold-device request (frozen fields + pending ``approval_binding``) and frame it."""
    frozen, _binding = split_cold_pending_request(obj)
    validate("signer.request", frozen)
    return encode_frame(dict(obj))


def loads_canonical_object(raw_body: bytes) -> dict[str, Any]:
    """Parse strictly canonical JSON bytes and require a top-level object."""
    value = loads_strict(raw_body, reject_noncanonical=True, max_bytes=MAX_FRAME_BODY)
    if type(value) is not dict:
        raise CanonicalError("top-level JSON value must be an object")
    return value


__all__ = [
    "APPROVAL_BINDING_DOMAIN_TAG",
    "APPROVAL_CODE_DOMAIN_TAG",
    "APPROVAL_KINDS",
    "build_approval_binding",
    "compute_approval_binding_digest",
    "encode_cold_request_pending",
    "loads_canonical_object",
    "split_cold_pending_request",
    "validate_approval_binding",
]

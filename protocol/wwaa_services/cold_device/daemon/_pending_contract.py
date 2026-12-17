"""Pending contract shim for the simulated cold-device socket protocol.

Contract Amendment 5 froze every cold-device request and response extension
previously staged here (``approval_code``, ``payload_type``, ``payload``, and
``cold.stats`` on ``signer.response``). Responses now use frozen
``wwaa_services.cold_device.protocol.encode_response`` / ``decode_response``
directly.

Only one item remains pending here (Contract Amendment 6 / Ruling 16):
- Optional ``delegate_key_id`` (``s512:`` digest) on ``auth.mandate`` payloads
  signed by ``SIGN_ROOT_MANDATE``. Once 0B freezes ``delegate_key_id`` in
  ``wwaa_core.types.auth``, this shim becomes a pure pass-through to frozen
  ``validate("signer.request", ...)`` and ``record_digest(...)``.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from wwaa_core.canonical import MAX_FRAME_BODY, CanonicalError, encode_frame, loads_strict
from wwaa_core.dst import digest_text, object_digest
from wwaa_core.types import SchemaError, record_digest, validate
from wwaa_core.types.signing import SignerOp

from wwaa_services.isolated_signer.daemon._pending_contract import (
    mandate_has_frozen_delegate_key_id,
    validate_mandate_body_compat,
)


def split_cold_pending_request(raw: Mapping[str, Any]) -> tuple[dict[str, Any], dict[str, Any] | None]:
    """Strip pending ``auth.mandate.delegate_key_id`` before frozen ``admit_cold``.

    Returns ``(frozen_request, full_mandate_payload_or_none)``.
    """
    if not isinstance(raw, Mapping):
        raise SchemaError("signer.request", "expected an object")
    frozen = dict(raw)
    if (
        frozen.get("type") == SignerOp.SIGN_ROOT_MANDATE.value
        and frozen.get("payload_type") == "auth.mandate"
        and type(frozen.get("payload")) is dict
        and "delegate_key_id" in frozen["payload"]
        and not mandate_has_frozen_delegate_key_id()
    ):
        full_payload = validate_mandate_body_compat("auth.mandate", frozen["payload"])
        frozen["payload"] = {k: v for k, v in full_payload.items() if k != "delegate_key_id"}
        return frozen, full_payload
    return frozen, None


def cold_payload_digest(payload_type: str, payload: Mapping[str, Any]) -> str:
    """Compute canonical payload digest, handling pending ``auth.mandate.delegate_key_id``."""
    if (
        payload_type == "auth.mandate"
        and "delegate_key_id" in payload
        and not mandate_has_frozen_delegate_key_id()
    ):
        validated = validate_mandate_body_compat("auth.mandate", payload)
        return digest_text(object_digest("auth.mandate", validated))
    return digest_text(record_digest(payload_type, dict(payload)))


def encode_cold_request_pending(obj: Mapping[str, Any]) -> bytes:
    """Validate a cold-device request (frozen + pending ``delegate_key_id``) and frame it."""
    frozen, _full = split_cold_pending_request(obj)
    validate("signer.request", frozen)
    return encode_frame(dict(obj))


def loads_canonical_object(raw_body: bytes) -> dict[str, Any]:
    """Parse strictly canonical JSON bytes and require a top-level object."""
    value = loads_strict(raw_body, reject_noncanonical=True, max_bytes=MAX_FRAME_BODY)
    if type(value) is not dict:
        raise CanonicalError("top-level JSON value must be an object")
    return value


__all__ = [
    "cold_payload_digest",
    "encode_cold_request_pending",
    "loads_canonical_object",
    "split_cold_pending_request",
]

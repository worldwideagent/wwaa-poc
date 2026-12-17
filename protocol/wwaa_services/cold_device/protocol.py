"""Unix-socket protocol for the cold-root device.

Same framing as the hot sockets: 4-byte big-endian length plus canonical JSON,
capped at 256 KiB. This module does not open a socket or sign.

The cold root signs root mandates, policy updates (including a client rebind,
which is a different payload under the same operation) and owner approvals.
``GET_PUBLIC`` and ``GET_STATS`` are accepted here too. There is no raw-bytes
signing call.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from wwaa_core.canonical import decode_frame, encode_frame
from wwaa_core.types.model import validate
from wwaa_core.types.signing import (
    PURPOSE_ALLOWLIST,
    SIGNING_PURPOSE,
    KeyRole,
    SignerOp,
    SignerResult,
    SignPurpose,
    admit,
)

COLD_SOCKET = "/run/wwaa/cold.sock"

COLD_OPS: frozenset[SignerOp] = frozenset(
    {
        SignerOp.SIGN_ROOT_MANDATE,
        SignerOp.SIGN_POLICY_UPDATE,
        SignerOp.SIGN_APPROVAL,
        SignerOp.GET_PUBLIC,
        SignerOp.GET_STATS,
    }
)


def encode_request(obj: Mapping[str, Any]) -> bytes:
    """Validate a signer request and return one frame."""
    return encode_frame(validate("signer.request", dict(obj)))


def decode_request(buf: bytes) -> tuple[dict[str, Any], int]:
    """Decode one request frame. The body must be canonical."""
    value, consumed = decode_frame(buf)
    return validate("signer.request", value), consumed


def encode_response(obj: Mapping[str, Any]) -> bytes:
    """Validate a signer response and return one frame."""
    return encode_frame(validate("signer.response", dict(obj)))


def decode_response(buf: bytes) -> tuple[dict[str, Any], int]:
    """Decode one response frame. The body must be canonical."""
    value, consumed = decode_frame(buf)
    return validate("signer.response", value), consumed


def admit_cold(request: Mapping[str, Any]) -> dict[str, Any]:
    """Admit a request on the cold-root socket."""
    return admit(COLD_OPS, KeyRole.COLD_ROOT, request)


__all__ = [
    "COLD_OPS",
    "COLD_SOCKET",
    "PURPOSE_ALLOWLIST",
    "SIGNING_PURPOSE",
    "KeyRole",
    "SignPurpose",
    "SignerOp",
    "SignerResult",
    "admit",
    "admit_cold",
    "decode_request",
    "decode_response",
    "encode_request",
    "encode_response",
]

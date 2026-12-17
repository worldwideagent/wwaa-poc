"""Unix-socket protocol for the delegate, adjudicator and KEM sockets.

Framing is a 4-byte big-endian length plus canonical JSON, capped at 256 KiB.
This module does not open a socket, sign, or decapsulate.

A signing call carries a canonical signed-context object. The context's
purpose must be the one purpose paired with that operation, and that purpose
must be on the key role's allow-list. There is no raw-bytes signing call.

``GET_PUBLIC`` and ``GET_STATS`` are on every socket, including the cold
device. Reference C3's ``SIGN_PROMOTION_APPROVAL`` is not an operation; a
promotion approval is ``SIGN_APPROVAL`` on the cold socket.

``SIGN_DISPATCH`` and purpose ``DISPATCH`` remain registered. Ruling 14 marks
both registered, not produced, accepted nowhere. ``signing_use.v1.json`` is
the note a later check reads. This module still names ``SIGN_DISPATCH`` on
the delegate socket so the registered operation can be admitted.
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

DELEGATE_SOCKET = "/run/wwaa/delegate.sock"
ADJUDICATOR_SOCKET = "/run/wwaa/adjudicator.sock"
KEM_SOCKET = "/run/wwaa/kem.sock"

DELEGATE_OPS: frozenset[SignerOp] = frozenset(
    {
        SignerOp.SIGN_DISPATCH,
        SignerOp.SIGN_WWAP_ENVELOPE,
        SignerOp.SIGN_CHILD_MANDATE,
        SignerOp.PREPARE_ROTATION,
        SignerOp.APPLY_POLICY_UPDATE,
        SignerOp.GET_PUBLIC,
        SignerOp.GET_STATS,
    }
)
ADJUDICATOR_OPS: frozenset[SignerOp] = frozenset(
    {
        SignerOp.SIGN_SPINE_DECISION,
        SignerOp.GET_PUBLIC,
        SignerOp.GET_STATS,
    }
)
KEM_OPS: frozenset[SignerOp] = frozenset(
    {
        SignerOp.KEM_DECAPSULATE,
        SignerOp.GET_PUBLIC,
        SignerOp.GET_STATS,
    }
)

SOCKETS: dict[str, tuple[str, frozenset[SignerOp], KeyRole]] = {
    "delegate": (DELEGATE_SOCKET, DELEGATE_OPS, KeyRole.DELEGATE),
    "adjudicator": (ADJUDICATOR_SOCKET, ADJUDICATOR_OPS, KeyRole.ADJUDICATOR),
    "kem": (KEM_SOCKET, KEM_OPS, KeyRole.KEM),
}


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


def admit_delegate(request: Mapping[str, Any]) -> dict[str, Any]:
    """Admit a request on the delegate socket."""
    return admit(DELEGATE_OPS, KeyRole.DELEGATE, request)


def admit_adjudicator(request: Mapping[str, Any]) -> dict[str, Any]:
    """Admit a request on the adjudicator socket."""
    return admit(ADJUDICATOR_OPS, KeyRole.ADJUDICATOR, request)


def admit_kem(request: Mapping[str, Any]) -> dict[str, Any]:
    """Admit a request on the KEM socket."""
    return admit(KEM_OPS, KeyRole.KEM, request)


__all__ = [
    "ADJUDICATOR_OPS",
    "ADJUDICATOR_SOCKET",
    "DELEGATE_OPS",
    "DELEGATE_SOCKET",
    "KEM_OPS",
    "KEM_SOCKET",
    "PURPOSE_ALLOWLIST",
    "SIGNING_PURPOSE",
    "SOCKETS",
    "KeyRole",
    "SignPurpose",
    "SignerOp",
    "SignerResult",
    "admit",
    "admit_adjudicator",
    "admit_delegate",
    "admit_kem",
    "decode_request",
    "decode_response",
    "encode_request",
    "encode_response",
]

"""Blocking Unix-socket client and approval-binding helpers for ``cold.sock``.

This module holds no key material and never imports ``wwaa_core.crypto_pq``,
``oqs``, or any ``cold_device.daemon`` module, so the owner console and other
key-free services can safely import ``ColdDeviceClient``,
``build_approval_binding``, and ``compute_approval_binding_digest`` directly.
"""

from __future__ import annotations

import re
import secrets
import socket
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from wwaa_core.canonical import MAX_FRAME_BODY, CanonicalError, dumps, parse_index
from wwaa_core.dst import digest, digest_text, parse_digest_text, tag_for
from wwaa_core.errors import ReasonCode
from wwaa_core.types import SchemaError
from wwaa_core.types.model import ID_PATTERN
from wwaa_core.types.signing import SignerOp, SignerResult

from wwaa_services.cold_device.protocol import COLD_SOCKET, decode_response, encode_request

APPROVAL_CODE_DOMAIN_TAG = tag_for("cold.approval_code")
APPROVAL_BINDING_DOMAIN_TAG = tag_for("cold.approval_binding")

APPROVAL_KINDS: frozenset[str] = frozenset(
    {
        "MANDATE_ISSUE",
        "PROMOTION_APPROVAL",
        "CLIENT_REBIND",
        "EPOCH_BUMP",
        "ACTION_APPROVAL",
    }
)
_ID_RE = re.compile(ID_PATTERN)
_CODE_RE = re.compile(r"^[A-Za-z0-9._-]{6,64}$")

_DEFAULT_EVIDENCE: dict[str, Any] = {
    "mandate_chain": [],
    "approval_digest": None,
    "policy_head_digest": None,
}


def compute_approval_binding_digest(
    *,
    approval_code: str,
    account_id: str,
    node_id: str,
    kind: str,
    payload_digest: str,
) -> str:
    """Compute the SHAKE256-512 digest binding an approval code to an approval card tuple.

    Hashes the canonical JSON of ``{account_id, approval_code, kind, node_id,
    payload_digest}`` under the frozen domain tag ``cold.approval_binding``
    (Contract Amendment 9, Finding 22).

    Called by ``build_approval_binding`` (in the owner console after
    ``SessionSecurityStore.verify_and_consume_code`` succeeds) and recomputed
    independently by ``ColdDeviceDaemon._verify_approval_binding`` from the
    incoming request fields alone.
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
    """Build the ``approval_binding`` object for a cold-device signing request.

    Who calls this:
    - The owner console (``wwaa_services.owner_console``), immediately after
      ``SessionSecurityStore.verify_and_consume_code`` verifies and consumes
      the single-use per-approval confirmation code against the verified card's
      ``(account_id, node_id, kind, canonical_payload_digest)`` tuple.

    What the cold-device daemon checks (Finding 22 / Contract Amendment 9):
    - Frozen ``validate("signer.request")`` validates the object shape, grammar
      of ``account_id`` / ``node_id``, closed ``kind`` enum, and ``s512:``
      digests before daemon dispatch.
    - ``ColdDeviceDaemon`` requires ``approval_binding`` to be present on every
      ``SIGN_ROOT_MANDATE``, ``SIGN_POLICY_UPDATE``, and ``SIGN_APPROVAL`` call,
      checks that ``account_id`` matches the request account, ``m.account_id``,
      ``m.authority_id``, and payload account, checks that ``payload_digest``
      matches ``m.payload_digest`` and ``record_digest(payload_type, payload)``,
      checks that ``kind`` selects the operation, purpose, and payload type
      (plus ``payload.kind``, ``payload.node_id``, and ``m.audience`` on
      ``SIGN_APPROVAL``), recomputes ``binding_digest`` under
      ``cold.approval_binding`` in constant time, and records both
      ``code_digest`` (under ``cold.approval_code``) and ``binding_digest`` as
      durably single-use.
    """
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


class ColdDeviceClientError(Exception):
    """Transport or framing error while communicating with ``cold.sock``."""


@dataclass(frozen=True, slots=True)
class ColdCallResult:
    """Typed result returned by one cold-device socket request."""

    req_id: str
    result: SignerResult
    code: ReasonCode | None
    key_id: str | None
    signature: bytes | None
    audit_seq: int
    public_key: bytes | None
    stats: dict[str, Any] | None = None
    raw: dict[str, Any] = field(default_factory=dict)

    @property
    def ok(self) -> bool:
        """True when the cold device returned ``SIGNED``."""
        return self.result is SignerResult.SIGNED


def _default_req_id() -> str:
    return f"req-{secrets.token_hex(8)}"


def _normalize_evidence(evidence: Mapping[str, Any] | None) -> dict[str, Any]:
    if evidence is None:
        return dict(_DEFAULT_EVIDENCE)
    return {
        "mandate_chain": list(evidence.get("mandate_chain", [])),
        "approval_digest": evidence.get("approval_digest"),
        "policy_head_digest": evidence.get("policy_head_digest"),
    }


def _recv_exact(sock: socket.socket, nbytes: int) -> bytes:
    chunks: list[bytes] = []
    remaining = nbytes
    while remaining > 0:
        chunk = sock.recv(remaining)
        if not chunk:
            raise ColdDeviceClientError("unexpected EOF from cold-device socket")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def _result_from_dict(decoded: dict[str, Any]) -> ColdCallResult:
    code_raw = decoded["code"]
    sig_hex = decoded["signature"]
    pk_hex = decoded["public_key"]
    return ColdCallResult(
        req_id=decoded["req_id"],
        result=SignerResult(decoded["result"]),
        code=ReasonCode(code_raw) if code_raw is not None else None,
        key_id=decoded["key_id"],
        signature=bytes.fromhex(sig_hex) if sig_hex is not None else None,
        audit_seq=parse_index(decoded["audit_seq"]),
        public_key=bytes.fromhex(pk_hex) if pk_hex is not None else None,
        stats=dict(decoded["stats"]) if "stats" in decoded else None,
        raw=dict(decoded),
    )


class ColdDeviceClient:
    """Blocking AF_UNIX client for ``cold.sock``."""

    def __init__(
        self,
        socket_path: str | Path = COLD_SOCKET,
        *,
        timeout: float = 30.0,
    ) -> None:
        self.socket_path = Path(socket_path)
        self.timeout = float(timeout)

    def call_raw_frame(self, frame: bytes) -> ColdCallResult:
        """Send an already-framed request to ``cold.sock`` and parse the typed reply."""
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
                sock.settimeout(self.timeout)
                sock.connect(str(self.socket_path))
                try:
                    sock.sendall(frame)
                except BrokenPipeError:
                    pass
                header = _recv_exact(sock, 4)
                declared = int.from_bytes(header, "big")
                if declared == 0 or declared > MAX_FRAME_BODY:
                    raise ColdDeviceClientError(
                        f"invalid cold-device response frame length: {declared}"
                    )
                body = _recv_exact(sock, declared)
                decoded, consumed = decode_response(header + body)
                if consumed != 4 + declared:
                    raise ColdDeviceClientError("trailing bytes in cold-device response frame")
                return _result_from_dict(decoded)
        except ColdDeviceClientError:
            raise
        except (OSError, CanonicalError, SchemaError, ValueError) as exc:
            raise ColdDeviceClientError(
                f"cold-device call failed on {self.socket_path}: {exc}"
            ) from exc

    def call(self, request: Mapping[str, Any]) -> ColdCallResult:
        """Validate against frozen ``signer.request``, frame, and execute one cold-device request."""
        frame = encode_request(request)
        return self.call_raw_frame(frame)

    def get_public(self, *, account_id: str, req_id: str | None = None) -> ColdCallResult:
        """Read an owner's 128s cold-root public key and key id."""
        req = {
            "schema": "wwaa-poc/signer.request/1",
            "v": 1,
            "req_id": req_id or _default_req_id(),
            "type": SignerOp.GET_PUBLIC.value,
            "account_id": account_id,
            "m": None,
            "kem_ciphertext": None,
            "evidence": dict(_DEFAULT_EVIDENCE),
        }
        return self.call(req)

    def get_stats(self, *, account_id: str, req_id: str | None = None) -> ColdCallResult:
        """Read cold-device counters including per-owner signature counts."""
        req = {
            "schema": "wwaa-poc/signer.request/1",
            "v": 1,
            "req_id": req_id or _default_req_id(),
            "type": SignerOp.GET_STATS.value,
            "account_id": account_id,
            "m": None,
            "kem_ciphertext": None,
            "evidence": dict(_DEFAULT_EVIDENCE),
        }
        return self.call(req)

    def sign_root_mandate(
        self,
        *,
        account_id: str,
        m: Mapping[str, Any],
        payload: Mapping[str, Any],
        approval_code: str,
        approval_binding: Mapping[str, Any],
        evidence: Mapping[str, Any] | None = None,
        req_id: str | None = None,
    ) -> ColdCallResult:
        """Sign a root mandate (``auth.mandate``) with ``account_id``'s 128s cold root."""
        req = {
            "schema": "wwaa-poc/signer.request/1",
            "v": 1,
            "req_id": req_id or _default_req_id(),
            "type": SignerOp.SIGN_ROOT_MANDATE.value,
            "account_id": account_id,
            "m": dict(m),
            "kem_ciphertext": None,
            "evidence": _normalize_evidence(evidence),
            "approval_code": approval_code,
            "approval_binding": dict(approval_binding),
            "payload_type": "auth.mandate",
            "payload": dict(payload),
        }
        return self.call(req)

    def sign_policy_update(
        self,
        *,
        account_id: str,
        m: Mapping[str, Any],
        payload: Mapping[str, Any],
        approval_code: str,
        approval_binding: Mapping[str, Any],
        payload_type: str = "auth.policy_update",
        evidence: Mapping[str, Any] | None = None,
        req_id: str | None = None,
    ) -> ColdCallResult:
        """Sign an ``auth.policy_update`` or ``client.rebind`` with the owner's cold root."""
        req = {
            "schema": "wwaa-poc/signer.request/1",
            "v": 1,
            "req_id": req_id or _default_req_id(),
            "type": SignerOp.SIGN_POLICY_UPDATE.value,
            "account_id": account_id,
            "m": dict(m),
            "kem_ciphertext": None,
            "evidence": _normalize_evidence(evidence),
            "approval_code": approval_code,
            "approval_binding": dict(approval_binding),
            "payload_type": payload_type,
            "payload": dict(payload),
        }
        return self.call(req)

    def sign_approval(
        self,
        *,
        account_id: str,
        m: Mapping[str, Any],
        payload: Mapping[str, Any],
        approval_code: str,
        approval_binding: Mapping[str, Any],
        evidence: Mapping[str, Any] | None = None,
        req_id: str | None = None,
    ) -> ColdCallResult:
        """Sign a ``spine.owner_approval`` record with the owner's cold root."""
        req = {
            "schema": "wwaa-poc/signer.request/1",
            "v": 1,
            "req_id": req_id or _default_req_id(),
            "type": SignerOp.SIGN_APPROVAL.value,
            "account_id": account_id,
            "m": dict(m),
            "kem_ciphertext": None,
            "evidence": _normalize_evidence(evidence),
            "approval_code": approval_code,
            "approval_binding": dict(approval_binding),
            "payload_type": "spine.owner_approval",
            "payload": dict(payload),
        }
        return self.call(req)


__all__ = [
    "APPROVAL_BINDING_DOMAIN_TAG",
    "APPROVAL_CODE_DOMAIN_TAG",
    "APPROVAL_KINDS",
    "ColdCallResult",
    "ColdDeviceClient",
    "ColdDeviceClientError",
    "build_approval_binding",
    "compute_approval_binding_digest",
]

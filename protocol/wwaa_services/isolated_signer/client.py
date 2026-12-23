"""Blocking Unix-socket client for the isolated signer (delegate, adjudicator, KEM).

This module never imports ``wwaa_core.crypto_pq.secret`` or any daemon secret
state, so agent nodes and other key-free protocol services can import it safely
under the repository's import contracts.
"""

from __future__ import annotations

import secrets
import socket
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any

from wwaa_core.canonical import MAX_FRAME_BODY, CanonicalError, loads_strict, parse_index
from wwaa_core.dst import digest_text
from wwaa_core.errors import Decision, ReasonCode
from wwaa_core.types import SchemaError, record_digest
from wwaa_core.types.signing import SignerOp, SignerResult

from wwaa_services.isolated_signer.protocol import decode_response, encode_request

if TYPE_CHECKING:
    from wwaa_core.broker.gate import GateEvaluation

_DEFAULT_EVIDENCE: dict[str, Any] = {
    "mandate_chain": [],
    "approval_digest": None,
    "policy_head_digest": None,
}
_MANDATE_SCHEMAS: dict[str, str] = {
    "wwaa-poc/auth.mandate/1": "auth.mandate",
    "wwaa-poc/auth.child_mandate/1": "auth.child_mandate",
}


def _mandate_body_digest(body: Mapping[str, Any]) -> str:
    """Compute canonical ``s512:...`` digest for a frozen root or child mandate body."""
    schema = body.get("schema")
    type_id = _MANDATE_SCHEMAS.get(schema) if isinstance(schema, str) else None
    if type_id is None:
        raise SchemaError("mandate.schema", "expected auth.mandate or auth.child_mandate schema")
    return digest_text(record_digest(type_id, dict(body)))


class SignerClientError(Exception):
    """Transport or framing error while communicating with an isolated signer socket."""


@dataclass(frozen=True, slots=True)
class SignerCallResult:
    """Typed result returned by one isolated-signer socket request."""

    req_id: str
    result: SignerResult
    code: ReasonCode | None
    key_id: str | None
    signature: bytes | None
    audit_seq: int
    shared_secret: bytes | None
    public_key: bytes | None
    stats: dict[str, Any] | None = None
    raw: dict[str, Any] = field(default_factory=dict)

    @property
    def ok(self) -> bool:
        """True when the signer returned ``SIGNED``."""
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


def _normalize_signed_context(m: Mapping[str, Any] | bytes) -> dict[str, Any]:
    """Accept either a signed-context mapping or its exact canonical JCS bytes."""
    if isinstance(m, bytes):
        parsed = loads_strict(m, reject_noncanonical=True)
        if type(parsed) is not dict:
            raise CanonicalError("signed.context bytes must decode to a JSON object")
        return parsed
    return dict(m)


def _serialize_recheck_context(
    *,
    recheck_context: Mapping[str, Any] | None = None,
    mandate_chain: Sequence[Any] | None = None,
    public_keys: Mapping[str, Mapping[str, Any]] | None = None,
) -> dict[str, Any] | None:
    ctx: dict[str, Any] = dict(recheck_context) if recheck_context is not None else {}
    if mandate_chain is not None:
        serialized_chain: list[dict[str, Any]] = []
        for item in mandate_chain:
            if hasattr(item, "body") and hasattr(item, "signature"):
                serialized_chain.append(
                    {"body": dict(item.body), "signature": dict(item.signature)}
                )
            else:
                serialized_chain.append(dict(item))
        ctx["mandate_chain"] = serialized_chain
    if public_keys is not None:
        ctx["public_keys"] = {kid: dict(rec) for kid, rec in public_keys.items()}
    return ctx or None


def _recv_exact(sock: socket.socket, nbytes: int) -> bytes:
    chunks: list[bytes] = []
    remaining = nbytes
    while remaining > 0:
        chunk = sock.recv(remaining)
        if not chunk:
            raise SignerClientError("unexpected EOF from signer socket")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def _result_from_dict(decoded: dict[str, Any]) -> SignerCallResult:
    code_raw = decoded["code"]
    sig_hex = decoded["signature"]
    ss_hex = decoded["shared_secret"]
    pk_hex = decoded["public_key"]
    return SignerCallResult(
        req_id=decoded["req_id"],
        result=SignerResult(decoded["result"]),
        code=ReasonCode(code_raw) if code_raw is not None else None,
        key_id=decoded["key_id"],
        signature=bytes.fromhex(sig_hex) if sig_hex is not None else None,
        audit_seq=parse_index(decoded["audit_seq"]),
        shared_secret=bytes.fromhex(ss_hex) if ss_hex is not None else None,
        public_key=bytes.fromhex(pk_hex) if pk_hex is not None else None,
        stats=dict(decoded["stats"]) if "stats" in decoded else None,
        raw=dict(decoded),
    )


class IsolatedSignerClient:
    """Blocking AF_UNIX client for ``delegate.sock``, ``adjudicator.sock``, and ``kem.sock``."""

    def __init__(
        self,
        socket_dir: str | Path = "/run/wwaa",
        *,
        timeout: float = 10.0,
        delegate_socket: str | Path | None = None,
        adjudicator_socket: str | Path | None = None,
        kem_socket: str | Path | None = None,
    ) -> None:
        base = Path(socket_dir)
        self.socket_paths: dict[str, Path] = {
            "delegate": Path(delegate_socket) if delegate_socket else base / "delegate.sock",
            "adjudicator": Path(adjudicator_socket) if adjudicator_socket else base / "adjudicator.sock",
            "kem": Path(kem_socket) if kem_socket else base / "kem.sock",
        }
        self.timeout = float(timeout)

    def _socket_path(self, socket_name: str) -> Path:
        try:
            return self.socket_paths[socket_name]
        except KeyError as exc:
            raise ValueError(f"unknown signer socket {socket_name!r}") from exc

    def call_raw_frame(self, socket_name: str, frame: bytes) -> SignerCallResult:
        """Send an already-framed request over ``socket_name`` and parse the typed reply."""
        path = self._socket_path(socket_name)
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
                sock.settimeout(self.timeout)
                sock.connect(str(path))
                try:
                    sock.sendall(frame)
                except BrokenPipeError:
                    # Daemon may have refused immediately (e.g. peer-uid check)
                    # before reading a large body; still attempt to read its reply.
                    pass
                header = _recv_exact(sock, 4)
                declared = int.from_bytes(header, "big")
                if declared == 0 or declared > MAX_FRAME_BODY:
                    raise SignerClientError(f"invalid signer response frame length: {declared}")
                body = _recv_exact(sock, declared)
                decoded, consumed = decode_response(header + body)
                if consumed != 4 + declared:
                    raise SignerClientError("trailing bytes in signer response frame")
                return _result_from_dict(decoded)
        except SignerClientError:
            raise
        except (OSError, CanonicalError, SchemaError, ValueError) as exc:
            raise SignerClientError(f"signer call failed on {path}: {exc}") from exc

    def call(self, socket_name: str, request: Mapping[str, Any]) -> SignerCallResult:
        """Validate against frozen ``signer.request``, frame, and execute one request."""
        frame = encode_request(request)
        return self.call_raw_frame(socket_name, frame)

    def get_public(
        self,
        socket_name: str,
        *,
        account_id: str,
        req_id: str | None = None,
    ) -> SignerCallResult:
        """Fetch the active public key and key id for ``socket_name``."""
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
        return self.call(socket_name, req)

    def get_stats(
        self,
        socket_name: str = "delegate",
        *,
        account_id: str,
        req_id: str | None = None,
    ) -> SignerCallResult:
        """Fetch daemon counters and policy epoch from ``socket_name``."""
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
        return self.call(socket_name, req)

    def prepare_rotation(
        self,
        *,
        account_id: str,
        req_id: str | None = None,
    ) -> SignerCallResult:
        """Generate and stage the next delegate keypair without activating it yet."""
        req = {
            "schema": "wwaa-poc/signer.request/1",
            "v": 1,
            "req_id": req_id or _default_req_id(),
            "type": SignerOp.PREPARE_ROTATION.value,
            "account_id": account_id,
            "m": None,
            "kem_ciphertext": None,
            "evidence": dict(_DEFAULT_EVIDENCE),
        }
        return self.call("delegate", req)

    def sign_gated_send(
        self,
        evaluation: GateEvaluation,
        *,
        account_id: str | None = None,
        public_keys: Mapping[str, Mapping[str, Any]] | None = None,
        policy_head_digest: str | None = None,
        req_id: str | None = None,
    ) -> SignerCallResult:
        """Sign a gated outbound WWAP envelope directly from a gate ``ALLOW`` evaluation.

        Accepts ONLY a ``GateEvaluation`` with ``decision is Decision.ALLOW`` and
        populated ``signed_context_bytes``, ``effect_payload_type``,
        ``effect_payload``, ``action_intent``, ``authorization``, and
        ``verified_mandate_chain`` so the caller cannot assemble or mutate
        outbound bytes or evidence between the gate and the signer (Ruling 14).
        """
        required_attrs = (
            "decision",
            "signed_context_bytes",
            "effect_payload_type",
            "effect_payload",
            "action_intent",
            "authorization",
            "verified_mandate_chain",
        )
        if not all(hasattr(evaluation, attr) for attr in required_attrs):
            raise TypeError("sign_gated_send requires a GateEvaluation")
        if evaluation.decision is not Decision.ALLOW:
            raise ValueError(
                f"sign_gated_send requires Decision.ALLOW, got {evaluation.decision.value!r}"
            )
        if (
            evaluation.signed_context_bytes is None
            or evaluation.effect_payload_type is None
            or evaluation.effect_payload is None
            or evaluation.action_intent is None
            or evaluation.authorization is None
            or not evaluation.verified_mandate_chain
        ):
            raise ValueError(
                "sign_gated_send requires signed_context_bytes, effect_payload_type, "
                "effect_payload, action_intent, authorization, and verified_mandate_chain"
            )

        m = _normalize_signed_context(evaluation.signed_context_bytes)
        resolved_account = account_id if account_id is not None else str(m["account_id"])
        mandate_digests = [
            _mandate_body_digest(sm.body) for sm in evaluation.verified_mandate_chain
        ]
        approval = evaluation.owner_approval
        evidence: dict[str, Any] = {
            "mandate_chain": mandate_digests,
            "approval_digest": None if approval is None else approval.digest,
            "policy_head_digest": policy_head_digest,
            "action_intent": dict(evaluation.action_intent),
            "authorization": dict(evaluation.authorization),
        }
        recheck_ctx = _serialize_recheck_context(
            mandate_chain=evaluation.verified_mandate_chain,
            public_keys=public_keys,
        )
        req: dict[str, Any] = {
            "schema": "wwaa-poc/signer.request/1",
            "v": 1,
            "req_id": req_id or _default_req_id(),
            "type": SignerOp.SIGN_WWAP_ENVELOPE.value,
            "account_id": resolved_account,
            "m": m,
            "kem_ciphertext": None,
            "evidence": evidence,
            "payload_type": evaluation.effect_payload_type,
            "payload": dict(evaluation.effect_payload),
        }
        if approval is not None:
            req["owner_approval"] = dict(approval.record)
            req["owner_approval_signature"] = dict(approval.signature)
        if recheck_ctx is not None:
            req["recheck_context"] = recheck_ctx
        return self.call("delegate", req)

    def sign_child_mandate(
        self,
        *,
        account_id: str,
        m: Mapping[str, Any] | bytes,
        payload: Mapping[str, Any],
        evidence: Mapping[str, Any] | None = None,
        recheck_context: Mapping[str, Any] | None = None,
        mandate_chain: Sequence[Any] | None = None,
        public_keys: Mapping[str, Mapping[str, Any]] | None = None,
        req_id: str | None = None,
    ) -> SignerCallResult:
        """Request a ``SIGN_CHILD_MANDATE`` signature over ``m`` bound to ``auth.child_mandate``."""
        req: dict[str, Any] = {
            "schema": "wwaa-poc/signer.request/1",
            "v": 1,
            "req_id": req_id or _default_req_id(),
            "type": SignerOp.SIGN_CHILD_MANDATE.value,
            "account_id": account_id,
            "m": _normalize_signed_context(m),
            "kem_ciphertext": None,
            "evidence": _normalize_evidence(evidence),
            "payload_type": "auth.child_mandate",
            "payload": dict(payload),
        }
        merged_ctx = _serialize_recheck_context(
            recheck_context=recheck_context,
            mandate_chain=mandate_chain,
            public_keys=public_keys,
        )
        if merged_ctx is not None:
            req["recheck_context"] = merged_ctx
        return self.call("delegate", req)

    def sign_spine_decision(
        self,
        *,
        account_id: str,
        m: Mapping[str, Any],
        payload: Mapping[str, Any],
        evidence: Mapping[str, Any] | None = None,
        owner_approval: Mapping[str, Any] | None = None,
        owner_approval_signature: Mapping[str, Any] | None = None,
        req_id: str | None = None,
    ) -> SignerCallResult:
        """Request a ``SIGN_SPINE_DECISION`` signature on ``adjudicator.sock``."""
        req: dict[str, Any] = {
            "schema": "wwaa-poc/signer.request/1",
            "v": 1,
            "req_id": req_id or _default_req_id(),
            "type": SignerOp.SIGN_SPINE_DECISION.value,
            "account_id": account_id,
            "m": dict(m),
            "kem_ciphertext": None,
            "evidence": _normalize_evidence(evidence),
            "payload_type": "spine.promotion_decision",
            "payload": dict(payload),
        }
        if owner_approval is not None:
            req["owner_approval"] = dict(owner_approval)
        if owner_approval_signature is not None:
            req["owner_approval_signature"] = dict(owner_approval_signature)
        return self.call("adjudicator", req)

    def apply_policy_update(
        self,
        *,
        account_id: str,
        m: Mapping[str, Any],
        policy_update: Mapping[str, Any],
        cold_root_signature: Mapping[str, Any],
        activate_pending_key: bool = False,
        new_keyset: Mapping[str, Any] | None = None,
        evidence: Mapping[str, Any] | None = None,
        req_id: str | None = None,
    ) -> SignerCallResult:
        """Apply a cold-root-signed policy update and receive a ``POLICY_ACK`` signature.

        An ``auth.policy_update`` needs ``new_keyset``: the signer activates the prepared key that it names.
        """
        req = {
            "schema": "wwaa-poc/signer.request/1",
            "v": 1,
            "req_id": req_id or _default_req_id(),
            "type": SignerOp.APPLY_POLICY_UPDATE.value,
            "account_id": account_id,
            "m": dict(m),
            "kem_ciphertext": None,
            "evidence": _normalize_evidence(evidence),
            "policy_update": dict(policy_update),
            "cold_root_signature": dict(cold_root_signature),
            "activate_pending_key": bool(activate_pending_key),
        }
        if new_keyset is not None:
            req["new_keyset"] = dict(new_keyset)
        return self.call("delegate", req)

    def kem_decapsulate(
        self,
        *,
        account_id: str,
        kem_ciphertext: bytes | str,
        envelope: Mapping[str, Any],
        sender_key: Mapping[str, Any],
        evidence: Mapping[str, Any] | None = None,
        req_id: str | None = None,
    ) -> SignerCallResult:
        """Request ``KEM_DECAPSULATE`` after the signer verifies ``envelope``."""
        ct_hex = kem_ciphertext.hex() if isinstance(kem_ciphertext, bytes) else kem_ciphertext
        req = {
            "schema": "wwaa-poc/signer.request/1",
            "v": 1,
            "req_id": req_id or _default_req_id(),
            "type": SignerOp.KEM_DECAPSULATE.value,
            "account_id": account_id,
            "m": None,
            "kem_ciphertext": ct_hex,
            "evidence": _normalize_evidence(evidence),
            "envelope": dict(envelope),
            "sender_key": dict(sender_key),
        }
        return self.call("kem", req)


__all__ = [
    "IsolatedSignerClient",
    "SignerCallResult",
    "SignerClientError",
]

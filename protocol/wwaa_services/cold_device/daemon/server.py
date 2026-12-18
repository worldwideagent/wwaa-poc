"""Simulated cold-device Unix-socket daemon holding SLH-DSA-SHAKE-128s cold roots.

Honesty note (PLAN.md "Key custody", appendix D.8):
- This daemon is a simulated offline device that holds the 128s cold roots for
  several demo owners in a single network-less container. One device for all
  owners is an explicit PoC simplification, not isolated hardware custody.

Serves one AF_UNIX stream socket (default ``/run/wwaa/cold.sock``, mode ``0660``)
with ``SO_PEERCRED`` peer-uid enforcement. Supports ``SIGN_ROOT_MANDATE``,
``SIGN_POLICY_UPDATE``, ``SIGN_APPROVAL``, ``GET_PUBLIC``, and ``GET_STATS``.
Each signing call requires canonical signed-context bytes with an allow-listed
purpose, a matching payload digest, and a single-use per-approval code supplied
by the caller. Signatures are counted per owner and logged in a hash-chained
JSONL audit log.
"""

from __future__ import annotations

import hmac
import os
import re
import selectors
import signal
import socket
import struct
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from wwaa_core.canonical import MAX_FRAME_BODY, CanonicalError, dumps
from wwaa_core.crypto_pq import SUITE_SLH_DSA_128S
from wwaa_core.crypto_pq.secret import sign as pq_sign
from wwaa_core.crypto_pq.selftest import run_selftest
from wwaa_core.dst import digest, digest_text
from wwaa_core.errors import DecisionError, ReasonCode
from wwaa_core.types import SchemaError
from wwaa_core.types.model import ID_PATTERN
from wwaa_core.types.signing import SignerOp, SignerResult

from wwaa_services.cold_device.daemon._pending_contract import (
    cold_payload_digest,
    loads_canonical_object,
    split_cold_pending_request,
)
from wwaa_services.cold_device.daemon.keystore import ColdKeyStore
from wwaa_services.cold_device.protocol import COLD_OPS, COLD_SOCKET, admit_cold, encode_response
from wwaa_services.isolated_signer.daemon.audit import AuditLog

_ID_RE = re.compile(ID_PATTERN)
APPROVAL_CODE_DOMAIN_TAG = "wwaa-poc/v1/cold.approval_code"
DEFAULT_COLD_OWNERS: tuple[str, ...] = ("acct-1", "acct-2", "acct-3")


@dataclass(frozen=True)
class ColdDeviceConfig:
    """Configuration for ``ColdDeviceDaemon``."""

    socket_path: Path = Path(COLD_SOCKET)
    keys_dir: Path = Path("/var/lib/wwaa/keys")
    pub_dir: Path | None = None
    audit_log: Path | None = None
    allowed_uids: frozenset[int] = field(default_factory=lambda: frozenset({10004}))
    owners: tuple[str, ...] = DEFAULT_COLD_OWNERS
    expected_approval_codes: frozenset[str] | None = None
    conn_timeout: float = 10.0
    ready_file: Path | None = None


def _get_peer_uid(conn: socket.socket) -> int | None:
    if not hasattr(socket, "SO_PEERCRED"):
        return None
    try:
        creds = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
        _pid, uid, _gid = struct.unpack("3i", creds)
        return int(uid)
    except OSError:
        return None


def _recv_exact(conn: socket.socket, nbytes: int) -> bytes | None:
    chunks: list[bytes] = []
    remaining = nbytes
    while remaining > 0:
        chunk = conn.recv(remaining)
        if not chunk:
            return None
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def _safe_req_id(candidate: Any, fallback: str = "req-invalid") -> str:
    if isinstance(candidate, str) and _ID_RE.fullmatch(candidate) is not None:
        return candidate
    return fallback


class ColdDeviceDaemon:
    """Unix-socket simulated cold device serving ``cold.sock``."""

    def __init__(self, config: ColdDeviceConfig) -> None:
        self.config = config
        self.keystore: ColdKeyStore | None = None
        self.audit: AuditLog | None = None
        self._selector: selectors.BaseSelector | None = None
        self._listener: socket.socket | None = None
        self._running: bool = False

    def start(self) -> None:
        """Run the PQ self-test, initialize owner keys and audit log, and bind ``cold.sock``."""
        run_selftest()

        self.keystore = ColdKeyStore(
            self.config.keys_dir,
            self.config.owners,
            pub_dir=self.config.pub_dir,
        )
        audit_path = self.config.audit_log or (self.config.keys_dir / "cold_audit.jsonl")
        self.audit = AuditLog(audit_path)

        sock_path = self.config.socket_path
        sock_path.parent.mkdir(parents=True, exist_ok=True)
        if sock_path.exists() or sock_path.is_symlink():
            sock_path.unlink()

        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        old_umask = os.umask(0o117)
        try:
            srv.bind(str(sock_path))
        finally:
            os.umask(old_umask)
        os.chmod(sock_path, 0o660)
        srv.listen(16)
        srv.setblocking(False)

        selector = selectors.DefaultSelector()
        selector.register(srv, selectors.EVENT_READ, data="cold")
        self._listener = srv
        self._selector = selector
        self._running = True

        if self.config.ready_file is not None:
            self.config.ready_file.parent.mkdir(parents=True, exist_ok=True)
            self.config.ready_file.write_text("ready\n", encoding="utf-8")

    def stop(self) -> None:
        """Stop serving and remove ``cold.sock``."""
        self._running = False
        if self._selector is not None:
            self._selector.close()
            self._selector = None
        if self._listener is not None:
            try:
                self._listener.close()
            except OSError:
                pass
            self._listener = None
        try:
            if self.config.socket_path.exists():
                self.config.socket_path.unlink()
        except OSError:
            pass

    def serve_forever(self, *, install_signals: bool = True) -> None:
        """Accept and handle connections until stopped or signalled."""
        if self._selector is None:
            raise RuntimeError("daemon.start() must be called before serve_forever()")
        if install_signals:
            def _handle_signal(_signum: int, _frame: Any) -> None:
                self._running = False

            signal.signal(signal.SIGTERM, _handle_signal)
            signal.signal(signal.SIGINT, _handle_signal)

        try:
            while self._running:
                events = self._selector.select(timeout=0.2)
                for key, _mask in events:
                    srv: socket.socket = key.fileobj  # type: ignore[assignment]
                    try:
                        conn, _addr = srv.accept()
                    except OSError:
                        continue
                    self._handle_connection(conn)
        finally:
            self.stop()

    def _handle_connection(self, conn: socket.socket) -> None:
        assert self.keystore is not None
        assert self.audit is not None
        self.keystore.state.accepted_connections += 1

        try:
            conn.settimeout(self.config.conn_timeout)
            peer_uid = _get_peer_uid(conn)
            if peer_uid is None or peer_uid not in self.config.allowed_uids:
                response = self._refuse(
                    peer_uid=peer_uid,
                    req_id="req-peer-uid",
                    op="PEER_UID_REJECTED",
                    account_id=None,
                    key_id=None,
                    purpose=None,
                    payload_digest=None,
                    code=ReasonCode.GRANT_RESTRICTED,
                )
                self._send_response(conn, response)
                return

            raw_len = _recv_exact(conn, 4)
            if raw_len is None:
                response = self._refuse(
                    peer_uid=peer_uid,
                    req_id="req-invalid",
                    op="MALFORMED_FRAME",
                    account_id=None,
                    key_id=None,
                    purpose=None,
                    payload_digest=None,
                    code=ReasonCode.UNTYPED_PROPOSAL,
                )
                self._send_response(conn, response)
                return

            declared = int.from_bytes(raw_len, "big")
            if declared == 0 or declared > MAX_FRAME_BODY:
                response = self._refuse(
                    peer_uid=peer_uid,
                    req_id="req-invalid",
                    op="MALFORMED_FRAME",
                    account_id=None,
                    key_id=None,
                    purpose=None,
                    payload_digest=None,
                    code=ReasonCode.UNTYPED_PROPOSAL,
                )
                self._send_response(conn, response)
                return

            raw_body = _recv_exact(conn, declared)
            if raw_body is None:
                response = self._refuse(
                    peer_uid=peer_uid,
                    req_id="req-invalid",
                    op="MALFORMED_FRAME",
                    account_id=None,
                    key_id=None,
                    purpose=None,
                    payload_digest=None,
                    code=ReasonCode.UNTYPED_PROPOSAL,
                )
                self._send_response(conn, response)
                return

            try:
                parsed = loads_canonical_object(raw_body)
            except CanonicalError:
                response = self._refuse(
                    peer_uid=peer_uid,
                    req_id="req-invalid",
                    op="MALFORMED_FRAME",
                    account_id=None,
                    key_id=None,
                    purpose=None,
                    payload_digest=None,
                    code=ReasonCode.UNTYPED_PROPOSAL,
                )
                self._send_response(conn, response)
                return

            response = self._dispatch(peer_uid, parsed)
            self._send_response(conn, response)
        except OSError:
            self.keystore.save_state()
        finally:
            try:
                conn.close()
            except OSError:
                pass

    @staticmethod
    def _send_response(conn: socket.socket, response: Mapping[str, Any]) -> None:
        frame = encode_response(response)
        try:
            conn.sendall(frame)
        except OSError:
            pass

    def _record_outcome(
        self,
        *,
        peer_uid: int | None,
        req_id: str,
        op: str,
        account_id: str | None,
        key_id: str | None,
        purpose: str | None,
        payload_digest: str | None,
        result: SignerResult,
        code: ReasonCode | None,
        approval_code_digest: str | None = None,
        count_op_connection: bool = True,
    ) -> int:
        assert self.keystore is not None
        assert self.audit is not None
        state = self.keystore.state
        if count_op_connection:
            state.op_connections += 1
        state.ops[op] = state.ops.get(op, 0) + 1
        if result is SignerResult.REFUSED:
            state.refused_count += 1

        entry = self.audit.append(
            socket_name="cold",
            peer_uid=peer_uid,
            req_id=req_id,
            op=op,
            account_id=account_id,
            key_id=key_id,
            purpose=purpose,
            payload_digest=payload_digest,
            result=result.value,
            code=code.value if code is not None else None,
            approval_code_digest=approval_code_digest,
        )
        self.keystore.save_state()
        return int(entry["seq"])

    def _refuse(
        self,
        *,
        peer_uid: int | None,
        req_id: str,
        op: str,
        account_id: str | None,
        key_id: str | None,
        purpose: str | None,
        payload_digest: str | None,
        code: ReasonCode,
        approval_code_digest: str | None = None,
    ) -> dict[str, Any]:
        seq = self._record_outcome(
            peer_uid=peer_uid,
            req_id=req_id,
            op=op,
            account_id=account_id,
            key_id=key_id,
            purpose=purpose,
            payload_digest=payload_digest,
            result=SignerResult.REFUSED,
            code=code,
            approval_code_digest=approval_code_digest,
        )
        return {
            "schema": "wwaa-poc/signer.response/1",
            "req_id": req_id,
            "result": SignerResult.REFUSED.value,
            "code": code.value,
            "key_id": key_id,
            "signature": None,
            "audit_seq": str(seq),
            "shared_secret": None,
            "public_key": None,
        }

    def _dispatch(self, peer_uid: int, parsed: dict[str, Any]) -> dict[str, Any]:
        assert self.keystore is not None
        req_id = _safe_req_id(parsed.get("req_id"))
        raw_op = parsed.get("type") if isinstance(parsed.get("type"), str) else "UNKNOWN"
        raw_account = parsed.get("account_id") if isinstance(parsed.get("account_id"), str) else None
        raw_m = parsed.get("m") if isinstance(parsed.get("m"), dict) else None
        raw_purpose = raw_m.get("purpose") if raw_m and isinstance(raw_m.get("purpose"), str) else None
        raw_pdigest = (
            raw_m.get("payload_digest")
            if raw_m and isinstance(raw_m.get("payload_digest"), str)
            else None
        )

        # Refuse any recognized SignerOp that is not allow-listed for cold.sock
        # with GRANT_RESTRICTED before extension schema checks run.
        try:
            parsed_op = SignerOp(raw_op)
        except ValueError:
            parsed_op = None
        if parsed_op is not None and parsed_op not in COLD_OPS:
            return self._refuse(
                peer_uid=peer_uid,
                req_id=req_id,
                op=raw_op,
                account_id=raw_account,
                key_id=None,
                purpose=raw_purpose,
                payload_digest=raw_pdigest,
                code=ReasonCode.GRANT_RESTRICTED,
            )

        try:
            frozen_req, full_mandate = split_cold_pending_request(parsed)
            admitted = admit_cold(frozen_req)
        except DecisionError as exc:
            return self._refuse(
                peer_uid=peer_uid,
                req_id=req_id,
                op=raw_op,
                account_id=raw_account,
                key_id=None,
                purpose=raw_purpose,
                payload_digest=raw_pdigest,
                code=exc.reason_codes[0],
            )
        except SchemaError:
            return self._refuse(
                peer_uid=peer_uid,
                req_id=req_id,
                op=raw_op,
                account_id=raw_account,
                key_id=None,
                purpose=raw_purpose,
                payload_digest=raw_pdigest,
                code=ReasonCode.UNTYPED_PROPOSAL,
            )

        if full_mandate is not None:
            admitted["payload"] = full_mandate

        op = SignerOp(admitted["type"])
        if op is SignerOp.GET_PUBLIC:
            return self._op_get_public(peer_uid, admitted)
        if op is SignerOp.GET_STATS:
            return self._op_get_stats(peer_uid, admitted)
        return self._op_sign(peer_uid, op, admitted)

    def _op_get_public(self, peer_uid: int, core: dict[str, Any]) -> dict[str, Any]:
        assert self.keystore is not None
        owner = core["account_id"]
        key = self.keystore.get_owner_key(owner)
        if key is None:
            return self._refuse(
                peer_uid=peer_uid,
                req_id=core["req_id"],
                op=SignerOp.GET_PUBLIC.value,
                account_id=owner,
                key_id=None,
                purpose=None,
                payload_digest=None,
                code=ReasonCode.KEY_NOT_IN_KEYSET,
            )
        seq = self._record_outcome(
            peer_uid=peer_uid,
            req_id=core["req_id"],
            op=SignerOp.GET_PUBLIC.value,
            account_id=owner,
            key_id=key.key_id,
            purpose=None,
            payload_digest=None,
            result=SignerResult.SIGNED,
            code=None,
        )
        return {
            "schema": "wwaa-poc/signer.response/1",
            "req_id": core["req_id"],
            "result": SignerResult.SIGNED.value,
            "code": None,
            "key_id": key.key_id,
            "signature": None,
            "audit_seq": str(seq),
            "shared_secret": None,
            "public_key": key.public_key.hex(),
        }

    def _op_get_stats(self, peer_uid: int, core: dict[str, Any]) -> dict[str, Any]:
        assert self.keystore is not None
        assert self.audit is not None
        owner = core["account_id"]
        key = self.keystore.get_owner_key(owner) or self.keystore.keys[self.keystore.owners[0]]
        seq = self._record_outcome(
            peer_uid=peer_uid,
            req_id=core["req_id"],
            op=SignerOp.GET_STATS.value,
            account_id=owner,
            key_id=key.key_id,
            purpose=None,
            payload_digest=None,
            result=SignerResult.SIGNED,
            code=None,
            count_op_connection=False,
        )
        state = self.keystore.state
        stats = {
            "accepted_connections": state.accepted_connections,
            "op_connections": state.op_connections,
            "signed_count": state.signed_count,
            "refused_count": state.refused_count,
            "audit_lines": self.audit.seq,
            "ops": dict(state.ops),
            "signatures_by_owner": dict(state.signatures_by_owner),
        }
        return {
            "schema": "wwaa-poc/signer.response/1",
            "req_id": core["req_id"],
            "result": SignerResult.SIGNED.value,
            "code": None,
            "key_id": key.key_id,
            "signature": None,
            "audit_seq": str(seq),
            "shared_secret": None,
            "public_key": key.public_key.hex(),
            "stats": stats,
        }

    def _op_sign(
        self,
        peer_uid: int,
        op: SignerOp,
        core: dict[str, Any],
    ) -> dict[str, Any]:
        assert self.keystore is not None
        owner = core["account_id"]
        m = core["m"]
        purpose = m["purpose"]
        pdigest = m["payload_digest"]

        key = self.keystore.get_owner_key(owner)
        if key is None:
            return self._refuse(
                peer_uid=peer_uid,
                req_id=core["req_id"],
                op=op.value,
                account_id=owner,
                key_id=None,
                purpose=purpose,
                payload_digest=pdigest,
                code=ReasonCode.KEY_NOT_IN_KEYSET,
            )

        if m["account_id"] != owner:
            return self._refuse(
                peer_uid=peer_uid,
                req_id=core["req_id"],
                op=op.value,
                account_id=owner,
                key_id=key.key_id,
                purpose=purpose,
                payload_digest=pdigest,
                code=ReasonCode.PRINCIPAL_MISMATCH,
            )

        if m["suite_id"] != SUITE_SLH_DSA_128S:
            return self._refuse(
                peer_uid=peer_uid,
                req_id=core["req_id"],
                op=op.value,
                account_id=owner,
                key_id=key.key_id,
                purpose=purpose,
                payload_digest=pdigest,
                code=ReasonCode.GRANT_RESTRICTED,
            )

        approval_code: str | None = core.get("approval_code")
        if not approval_code:
            return self._refuse(
                peer_uid=peer_uid,
                req_id=core["req_id"],
                op=op.value,
                account_id=owner,
                key_id=key.key_id,
                purpose=purpose,
                payload_digest=pdigest,
                code=ReasonCode.APPROVAL_REQUIRED,
            )

        code_digest = digest_text(
            digest(APPROVAL_CODE_DOMAIN_TAG, approval_code.encode("ascii"))
        )
        if self.config.expected_approval_codes is not None:
            matched = any(
                hmac.compare_digest(approval_code, allowed)
                for allowed in self.config.expected_approval_codes
            )
            if not matched:
                return self._refuse(
                    peer_uid=peer_uid,
                    req_id=core["req_id"],
                    op=op.value,
                    account_id=owner,
                    key_id=key.key_id,
                    purpose=purpose,
                    payload_digest=pdigest,
                    code=ReasonCode.APPROVAL_REQUIRED,
                    approval_code_digest=code_digest,
                )

        if self.keystore.is_approval_code_used(code_digest):
            return self._refuse(
                peer_uid=peer_uid,
                req_id=core["req_id"],
                op=op.value,
                account_id=owner,
                key_id=key.key_id,
                purpose=purpose,
                payload_digest=pdigest,
                code=ReasonCode.APPROVAL_REQUIRED,
                approval_code_digest=code_digest,
            )

        payload_type: str | None = core.get("payload_type")
        payload: dict[str, Any] | None = core.get("payload")
        if not payload_type or payload is None:
            return self._refuse(
                peer_uid=peer_uid,
                req_id=core["req_id"],
                op=op.value,
                account_id=owner,
                key_id=key.key_id,
                purpose=purpose,
                payload_digest=pdigest,
                code=ReasonCode.UNTYPED_PROPOSAL,
                approval_code_digest=code_digest,
            )
        expected_digest = cold_payload_digest(payload_type, payload)
        if pdigest != expected_digest:
            return self._refuse(
                peer_uid=peer_uid,
                req_id=core["req_id"],
                op=op.value,
                account_id=owner,
                key_id=key.key_id,
                purpose=purpose,
                payload_digest=pdigest,
                code=ReasonCode.UNTYPED_PROPOSAL,
                approval_code_digest=code_digest,
            )

        preimage = dumps(m)
        signature = pq_sign(SUITE_SLH_DSA_128S, key.secret_key, preimage)
        self.keystore.mark_approval_code_used(code_digest)
        self.keystore.state.signed_count += 1
        self.keystore.state.signatures_by_owner[owner] = (
            self.keystore.state.signatures_by_owner.get(owner, 0) + 1
        )
        seq = self._record_outcome(
            peer_uid=peer_uid,
            req_id=core["req_id"],
            op=op.value,
            account_id=owner,
            key_id=key.key_id,
            purpose=purpose,
            payload_digest=pdigest,
            result=SignerResult.SIGNED,
            code=None,
            approval_code_digest=code_digest,
        )
        return {
            "schema": "wwaa-poc/signer.response/1",
            "req_id": core["req_id"],
            "result": SignerResult.SIGNED.value,
            "code": None,
            "key_id": key.key_id,
            "signature": signature.hex(),
            "audit_seq": str(seq),
            "shared_secret": None,
            "public_key": None,
        }


__all__ = [
    "APPROVAL_CODE_DOMAIN_TAG",
    "DEFAULT_COLD_OWNERS",
    "ColdDeviceConfig",
    "ColdDeviceDaemon",
]

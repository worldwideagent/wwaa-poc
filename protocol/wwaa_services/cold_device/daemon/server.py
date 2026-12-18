"""Simulated cold-device Unix-socket daemon holding SLH-DSA-SHAKE-128s cold roots.

Honesty note (PLAN.md "Key custody", appendix D.8):
- This daemon is a simulated offline device that holds the 128s cold roots for
  several demo owners in a single network-less container. One device for all
  owners is an explicit PoC simplification, not isolated hardware custody.

Serves one AF_UNIX stream socket (default ``/run/wwaa/cold.sock``, mode ``0660``)
with ``SO_PEERCRED`` peer-uid enforcement. Supports ``SIGN_ROOT_MANDATE``,
``SIGN_POLICY_UPDATE``, ``SIGN_APPROVAL``, ``GET_PUBLIC``, and ``GET_STATS``.
Each signing call requires canonical signed-context bytes with an allow-listed
purpose, a matching payload digest, a single-use per-approval code, and an
``approval_binding`` record binding that code to ``(account_id, node_id, kind,
payload_digest)`` (Finding 22 / Ruling 14). When configured with ``--seed`` /
``WWAA_SEED_FILE``, signs height-zero payee royalty acceptances idempotently on
first start into ``cold_acceptances.json`` (mode ``0644``, CR-BOOT-06).
Signatures are counted per owner and logged in a hash-chained JSONL audit log.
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
from types import MappingProxyType
from typing import Any

from wwaa_core.canonical import MAX_FRAME_BODY, CanonicalError, dumps, loads_strict
from wwaa_core.crypto_pq import SUITE_SLH_DSA_128S
from wwaa_core.crypto_pq.public import verify as pq_verify
from wwaa_core.crypto_pq.secret import sign as pq_sign
from wwaa_core.crypto_pq.selftest import run_selftest
from wwaa_core.dst import digest, digest_text
from wwaa_core.errors import DecisionError, ReasonCode
from wwaa_core.types import SchemaError, record_digest, validate
from wwaa_core.types.model import ID_PATTERN
from wwaa_core.types.signing import SignerOp, SignerResult, SignPurpose

from wwaa_services.bootstrap import (
    COLD_ACCEPTANCES_FILENAME,
    AcceptanceSigningMaterial,
    ColdDevicePublicRecord,
    PublicKeyRecord,
    PublicRecordError,
    build_acceptance_signing_material,
    load_seed,
    read_cold_acceptances_record,
    write_cold_acceptances_record,
)
from wwaa_services.cold_device.client import (
    APPROVAL_CODE_DOMAIN_TAG,
    compute_approval_binding_digest,
)
from wwaa_services.cold_device.daemon.keystore import ColdKeyStore
from wwaa_services.cold_device.protocol import COLD_OPS, COLD_SOCKET, admit_cold, encode_response
from wwaa_services.isolated_signer.daemon.audit import AuditLog

_ID_RE = re.compile(ID_PATTERN)
DEFAULT_COLD_OWNERS: tuple[str, ...] = ("acct-1", "acct-2", "acct-3")

# Closed mapping from console approval kind to expected (SignerOp, SignPurpose, payload_type).
_KIND_TO_COLD_SPEC: dict[str, tuple[SignerOp, str, str]] = {
    "MANDATE_ISSUE": (SignerOp.SIGN_ROOT_MANDATE, SignPurpose.ROOT_MANDATE.value, "auth.mandate"),
    "EPOCH_BUMP": (
        SignerOp.SIGN_POLICY_UPDATE,
        SignPurpose.POLICY_UPDATE.value,
        "auth.policy_update",
    ),
    "CLIENT_REBIND": (
        SignerOp.SIGN_POLICY_UPDATE,
        SignPurpose.POLICY_UPDATE.value,
        "client.rebind",
    ),
    "PROMOTION_APPROVAL": (
        SignerOp.SIGN_APPROVAL,
        SignPurpose.APPROVAL.value,
        "spine.owner_approval",
    ),
    "ACTION_APPROVAL": (
        SignerOp.SIGN_APPROVAL,
        SignPurpose.APPROVAL.value,
        "spine.owner_approval",
    ),
}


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
    seed_path: Path | None = None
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


def _loads_canonical_object(raw_body: bytes) -> dict[str, Any]:
    value = loads_strict(raw_body, reject_noncanonical=True, max_bytes=MAX_FRAME_BODY)
    if type(value) is not dict:
        raise CanonicalError("top-level JSON value must be an object")
    return value


class ColdDeviceDaemon:
    """Unix-socket simulated cold device serving ``cold.sock``."""

    def __init__(self, config: ColdDeviceConfig) -> None:
        self.config = config
        self.keystore: ColdKeyStore | None = None
        self.audit: AuditLog | None = None
        self._selector: selectors.BaseSelector | None = None
        self._listener: socket.socket | None = None
        self._running: bool = False

    def _acceptances_already_valid(
        self,
        acc_path: Path,
        materials: tuple[AcceptanceSigningMaterial, ...],
        owners_pub: Mapping[str, PublicKeyRecord],
    ) -> bool:
        """Return True iff ``cold_acceptances.json`` exists, matches seed + keys, and verifies."""
        assert self.keystore is not None
        if not acc_path.is_file() or acc_path.is_symlink():
            return False
        try:
            existing = read_cold_acceptances_record(acc_path, known_owners=owners_pub)
        except (PublicRecordError, OSError, ValueError):
            return False
        if set(existing.keys()) != {mat.acceptance_id for mat in materials}:
            return False
        for mat in materials:
            entry = existing[mat.acceptance_id]
            if (
                entry.account_id != mat.account_id
                or entry.acceptance_digest != mat.acceptance_digest
            ):
                return False
            sig = entry.signature
            sig_ctx = sig["ctx"]
            if (
                sig["key_id"] != mat.cold_root_key_id
                or sig["alg"] != SUITE_SLH_DSA_128S
                or dict(sig_ctx) != mat.signed_context
            ):
                return False
            owner_key = self.keystore.get_owner_key(mat.account_id)
            if owner_key is None:
                return False
            if not pq_verify(
                SUITE_SLH_DSA_128S,
                owner_key.public_key,
                dumps(sig_ctx),
                bytes.fromhex(sig["sig"]),
            ):
                return False
        return True

    def _ensure_genesis_acceptances(self) -> None:
        """Idempotently sign height-zero seed royalty acceptances into ``cold_acceptances.json``.

        Honours CR-BOOT-06 and Ruling 14 ("Genesis acceptances"): reads the
        read-only seed file, builds deterministic ``signed.context`` records via
        ``build_acceptance_signing_material``, skips re-signing when an existing
        ``cold_acceptances.json`` already verifies against current keys, and
        otherwise signs each acceptance with the accepting payee's real
        SLH-DSA-128s cold root and writes ``cold_acceptances.json`` atomically
        (mode ``0644``, no secret material).
        """
        if self.config.seed_path is None:
            return
        if self.config.pub_dir is None:
            raise ValueError("--seed / WWAA_SEED_FILE requires --pub-dir / WWAA_PUB_DIR")
        if not self.config.seed_path.is_file():
            raise FileNotFoundError(f"seed file not found: {self.config.seed_path}")
        assert self.keystore is not None
        assert self.audit is not None

        seed_cfg = load_seed(self.config.seed_path)
        owners_pub = {
            owner: PublicKeyRecord(
                key_id=key.key_id,
                suite_id=key.suite_id,
                public_key_hex=key.public_key.hex(),
                key=MappingProxyType(key.public_record()),
            )
            for owner, key in sorted(self.keystore.keys.items())
        }
        cold_pub_record = ColdDevicePublicRecord(
            holder_id="cold-device",
            owners=MappingProxyType(owners_pub),
            acceptances=MappingProxyType({}),
        )
        materials = build_acceptance_signing_material(seed_cfg, cold_pub_record)

        acc_path = self.config.pub_dir / COLD_ACCEPTANCES_FILENAME
        if self._acceptances_already_valid(acc_path, materials, owners_pub):
            return

        signed_entries: dict[str, dict[str, Any]] = {}
        for idx, mat in enumerate(materials):
            owner_key = self.keystore.get_owner_key(mat.account_id)
            if owner_key is None:
                raise ValueError(
                    f"cold device does not hold cold root for accepting account {mat.account_id!r}"
                )
            ctx = mat.signed_context
            sig_bytes = pq_sign(SUITE_SLH_DSA_128S, owner_key.secret_key, dumps(ctx))
            sig_block = validate(
                "signature.block",
                {
                    "schema": "wwaa-poc/signature.block/1",
                    "alg": SUITE_SLH_DSA_128S,
                    "key_id": owner_key.key_id,
                    "sig": sig_bytes.hex(),
                    "ctx": ctx,
                },
            )
            signed_entries[mat.acceptance_id] = {
                "acceptance_id": mat.acceptance_id,
                "account_id": mat.account_id,
                "acceptance_digest": mat.acceptance_digest,
                "signature": sig_block,
            }
            self.keystore.state.signed_count += 1
            self.keystore.state.signatures_by_owner[mat.account_id] = (
                self.keystore.state.signatures_by_owner.get(mat.account_id, 0) + 1
            )
            self.keystore.state.ops["SIGN_GENESIS_ACCEPTANCE"] = (
                self.keystore.state.ops.get("SIGN_GENESIS_ACCEPTANCE", 0) + 1
            )
            self.audit.append(
                socket_name="cold",
                peer_uid=None,
                req_id=f"genesis-acc-{idx}",
                op="SIGN_GENESIS_ACCEPTANCE",
                account_id=mat.account_id,
                key_id=owner_key.key_id,
                purpose=SignPurpose.APPROVAL.value,
                payload_digest=mat.acceptance_digest,
                result=SignerResult.SIGNED.value,
                code=None,
            )

        write_cold_acceptances_record(self.config.pub_dir, signed_entries)
        self.keystore.save_state()

    def start(self) -> None:
        """Run PQ self-test, initialize keys/acceptances/audit log, and bind ``cold.sock``."""
        run_selftest()

        self.keystore = ColdKeyStore(
            self.config.keys_dir,
            self.config.owners,
            pub_dir=self.config.pub_dir,
        )
        audit_path = self.config.audit_log or (self.config.keys_dir / "cold_audit.jsonl")
        self.audit = AuditLog(audit_path)
        self._ensure_genesis_acceptances()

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
                parsed = _loads_canonical_object(raw_body)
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
            admitted = admit_cold(parsed)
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

    def _verify_approval_binding(
        self,
        *,
        op: SignerOp,
        owner: str,
        m: Mapping[str, Any],
        payload_type: str,
        payload: Mapping[str, Any],
        expected_digest: str,
        approval_code: str,
        approval_binding: dict[str, str] | None,
    ) -> str | None:
        """Verify Finding 22 binding from the request alone; return ``binding_digest`` or ``None``."""
        assert self.keystore is not None
        if approval_binding is None:
            return None
        binding_digest = approval_binding["binding_digest"]
        if self.keystore.is_approval_code_used(binding_digest):
            return None
        if approval_binding["account_id"] != owner:
            return None
        if approval_binding["payload_digest"] != expected_digest:
            return None

        payload_account = (
            payload.get("principal_id")
            if payload_type == "auth.mandate"
            else payload.get("account_id")
        )
        if payload_account != owner:
            return None

        kind = approval_binding["kind"]
        expected_spec = _KIND_TO_COLD_SPEC.get(kind)
        if expected_spec is None:
            return None
        exp_op, exp_purpose, exp_payload_type = expected_spec
        if op is not exp_op or m["purpose"] != exp_purpose or payload_type != exp_payload_type:
            return None

        if payload_type == "spine.owner_approval":
            if (
                payload.get("kind") != kind
                or payload.get("node_id") != approval_binding["node_id"]
                or m["audience"] != approval_binding["node_id"]
            ):
                return None

        try:
            computed = compute_approval_binding_digest(
                approval_code=approval_code,
                account_id=approval_binding["account_id"],
                node_id=approval_binding["node_id"],
                kind=kind,
                payload_digest=approval_binding["payload_digest"],
            )
        except ValueError:
            return None
        if not hmac.compare_digest(binding_digest, computed):
            return None
        return binding_digest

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
        approval_binding: dict[str, str] | None = core.get("approval_binding")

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

        if m["account_id"] != owner or m["authority_id"] != owner:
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
        expected_digest = digest_text(record_digest(payload_type, payload))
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

        verified_binding_digest = self._verify_approval_binding(
            op=op,
            owner=owner,
            m=m,
            payload_type=payload_type,
            payload=payload,
            expected_digest=expected_digest,
            approval_code=approval_code,
            approval_binding=approval_binding,
        )
        if verified_binding_digest is None:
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

        preimage = dumps(m)
        signature = pq_sign(SUITE_SLH_DSA_128S, key.secret_key, preimage)
        self.keystore.mark_approval_code_used(code_digest)
        self.keystore.mark_approval_code_used(verified_binding_digest)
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

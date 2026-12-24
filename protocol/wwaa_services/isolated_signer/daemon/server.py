"""Isolated signer Unix-socket daemon (delegate, adjudicator, KEM).

Serves three AF_UNIX stream sockets (``delegate.sock``, ``adjudicator.sock``,
``kem.sock``) with mode ``0660`` and ``SO_PEERCRED`` peer-uid enforcement on
every accepted connection.

Before listening, the daemon runs ``wwaa_core.crypto_pq.selftest.run_selftest()``
and exits non-zero on failure. It signs ONLY canonical ``signed.context`` bytes
whose purpose is allow-listed for the socket's key role and whose
``payload_digest`` matches the canonical digest of the attached payload record.
Before ``SIGN_DISPATCH`` and ``SIGN_CHILD_MANDATE`` it invokes the configured
stateless re-check hook and fails closed if the hook is missing, raises, or
refuses. ``KEM_DECAPSULATE`` verifies the enclosing signed ``access.release``
envelope before calling ``kem_decapsulate``. ``APPLY_POLICY_UPDATE`` verifies
a signature from the pinned cold root, advances the durable policy epoch, and
subsequent signing requests under older epochs are refused even after a restart.

Single-threaded ``selectors`` loop on the main thread ensures full OS thread
stack availability for liboqs SLH-DSA (review U-04) and eliminates concurrent
state mutation races.
"""

from __future__ import annotations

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

from wwaa_core.broker.effects import AudienceRule, expected_audience_rule
from wwaa_core.canonical import (
    MAX_FRAME_BODY,
    CanonicalError,
    dumps,
    loads_strict,
    parse_index,
)
from wwaa_core.crypto_pq import (
    SUITE_FRODOKEM_640_SHAKE,
    SUITE_SLH_DSA_128F,
    SUITE_SLH_DSA_128S,
)
from wwaa_core.crypto_pq.public import verify as pq_verify
from wwaa_core.crypto_pq.secret import kem_decapsulate
from wwaa_core.crypto_pq.secret import sign as pq_sign
from wwaa_core.crypto_pq.selftest import run_selftest
from wwaa_core.dst import digest_text, object_digest
from wwaa_core.errors import DecisionError, ReasonCode
from wwaa_core.mandates.builder import keyset_commitment, mandate_digest
from wwaa_core.mandates.verify import check_attenuation
from wwaa_core.types import SchemaError, record_digest
from wwaa_core.types.model import ID_PATTERN
from wwaa_core.types.signing import KeyRole, SignerOp, SignerResult, SignPurpose

from wwaa_services.bootstrap.genesis import Genesis, GenesisError
from wwaa_services.bootstrap.genesis import load as load_genesis
from wwaa_services.isolated_signer.daemon.audit import AuditLog
from wwaa_services.isolated_signer.daemon.keystore import (
    STATE_FILENAME,
    SignerKeyStore,
    StoredKey,
)
from wwaa_services.isolated_signer.daemon.recheck import (
    DEFAULT_RECHECK_HOOK,
    deserialize_mandate_chain,
    run_gated_send_recheck,
    run_recheck_hook,
)
from wwaa_services.isolated_signer.protocol import (
    ADJUDICATOR_OPS,
    DELEGATE_OPS,
    KEM_OPS,
    admit_adjudicator,
    admit_delegate,
    admit_kem,
    encode_response,
)

_ID_RE = re.compile(ID_PATTERN)
_SOCKET_ROLES: dict[str, tuple[str, KeyRole]] = {
    "delegate": ("delegate.sock", KeyRole.DELEGATE),
    "adjudicator": ("adjudicator.sock", KeyRole.ADJUDICATOR),
    "kem": ("kem.sock", KeyRole.KEM),
}
_SOCKET_OPS = {
    "delegate": DELEGATE_OPS,
    "adjudicator": ADJUDICATOR_OPS,
    "kem": KEM_OPS,
}
_ADMITTERS = {
    "delegate": admit_delegate,
    "adjudicator": admit_adjudicator,
    "kem": admit_kem,
}


@dataclass(frozen=True)
class IsolatedSignerConfig:
    """Configuration for ``IsolatedSignerDaemon``."""

    socket_dir: Path = Path("/run/wwaa")
    keys_dir: Path = Path("/var/lib/wwaa/keys")
    pub_dir: Path | None = None
    audit_log: Path | None = None
    allowed_uids: frozenset[int] = field(default_factory=lambda: frozenset({10002}))
    recheck_hook: str = DEFAULT_RECHECK_HOOK
    account_id: str | None = None
    pinned_cold_root: dict[str, Any] | None = None
    genesis_path: Path | None = None
    initial_epoch: int = 1
    conn_timeout: float = 5.0
    ready_file: Path | None = None


def _get_peer_uid(conn: socket.socket) -> int | None:
    """Return the peer's kernel-attested UID via ``SO_PEERCRED``, or ``None``.

    Ignores peer PID (arrives as 0 across container PID namespaces; review T-2).
    Callers fail closed when ``None`` is returned.
    """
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


class IsolatedSignerDaemon:
    """Unix-socket isolated signer holding delegate, adjudicator, and KEM keys."""

    def __init__(self, config: IsolatedSignerConfig) -> None:
        self.config = config
        self.keystore: SignerKeyStore | None = None
        self.audit: AuditLog | None = None
        self._selector: selectors.BaseSelector | None = None
        self._listeners: dict[str, tuple[socket.socket, Path]] = {}
        self._running: bool = False

    def _has_persisted_cold_root_pin(self) -> bool:
        state_path = self.config.keys_dir / STATE_FILENAME
        if not state_path.is_file():
            return False
        try:
            raw = loads_strict(state_path.read_bytes(), reject_noncanonical=True)
        except (OSError, CanonicalError):
            return False
        return isinstance(raw, dict) and raw.get("pinned_cold_root") is not None

    @staticmethod
    def _genesis_account_binds_delegate(
        genesis: Genesis,
        account_id: str,
        own_delegate: StoredKey,
    ) -> tuple[dict[str, Any], dict[str, str]] | None:
        """Return ``(cold_root_key_record, delegate_label_bindings)`` if ``account_id`` binds ``own_delegate``.

        Reads genesis strictly through bootstrap's typed accessors
        (``cold_roots_for_account``, ``delegate_keys_by_label``,
        ``delegate_key_id``, ``is_runtime_delegate_key``, ``RuntimeEntry.is_standby``).
        """
        cold_roots = genesis.cold_roots_for_account(account_id)
        if not cold_roots:
            return None
        try:
            labels = genesis.delegate_keys_by_label(account_id)
            bindings = {label: genesis.delegate_key_id(account_id, label) for label in labels}
            all_keys = genesis.all_keys_for_account(account_id)
        except KeyError:
            return None

        own_hex = own_delegate.public_key.hex()
        matched_runtime = any(
            not rt.is_standby
            and rt.owner_account_id == account_id
            and genesis.is_runtime_delegate_key(rt.runtime_id, own_delegate.key_id)
            and rt.delegate_key.suite_id == own_delegate.suite_id
            and rt.delegate_key.public_key_hex == own_hex
            for rt in genesis.runtimes.values()
        )
        matched_label = own_delegate.key_id in bindings.values()
        if not matched_runtime and not matched_label:
            return None

        key_rec = all_keys.get(own_delegate.key_id)
        if (
            key_rec is None
            or key_rec.get("suite_id") != own_delegate.suite_id
            or key_rec.get("public_key") != own_hex
        ):
            return None
        return cold_roots[0].key_record, bindings

    def _ensure_cold_root_pin(
        self,
        request_account_id: str | None = None,
    ) -> tuple[dict[str, Any], str] | None:
        """Return the pinned cold root ``(key_record, key_id)`` or lazily pin from genesis.

        Per Ruling 14 (Finding 6): loads genesis via ``wwaa_services.bootstrap.genesis.load``
        the first time the genesis file exists, verifies that genesis names THIS signer's
        own delegate public key for its account, persists the cold-root pin atomically,
        and returns ``None`` (never pinning) if genesis is absent, invalid, or does not
        bind this signer's delegate key.
        """
        assert self.keystore is not None
        if (
            self.keystore.state.pinned_cold_root is not None
            and self.keystore.state.pinned_cold_root_key_id is not None
        ):
            if (
                (
                    self.keystore.state.pinned_ledger_issuer is None
                    or not self.keystore.state.pinned_delegate_bindings
                )
                and self.config.genesis_path is not None
                and self.config.genesis_path.is_file()
            ):
                self._try_backfill_genesis_metadata(request_account_id)
            return (
                dict(self.keystore.state.pinned_cold_root),
                self.keystore.state.pinned_cold_root_key_id,
            )

        genesis_path = self.config.genesis_path
        if genesis_path is None or not genesis_path.is_file():
            return None

        try:
            genesis = load_genesis(genesis_path)
        except (GenesisError, OSError, ValueError):
            return None

        own_delegate = self.keystore.get_key(KeyRole.DELEGATE)

        target_account_id: str | None = None
        target_cold_record: dict[str, Any] | None = None
        target_bindings: dict[str, str] | None = None

        if self.config.account_id is not None:
            bound = self._genesis_account_binds_delegate(
                genesis, self.config.account_id, own_delegate
            )
            if bound is not None:
                target_account_id = self.config.account_id
                target_cold_record, target_bindings = bound
        else:
            matches: list[tuple[str, dict[str, Any], dict[str, str]]] = []
            for acct_id in genesis.accounts:
                bound = self._genesis_account_binds_delegate(genesis, acct_id, own_delegate)
                if bound is not None:
                    matches.append((acct_id, bound[0], bound[1]))
            if len(matches) == 1:
                if request_account_id is None or matches[0][0] == request_account_id:
                    target_account_id, target_cold_record, target_bindings = matches[0]

        if target_account_id is None or target_cold_record is None or target_bindings is None:
            return None

        try:
            return self.keystore.pin_cold_root(
                target_cold_record,
                account_id=target_account_id,
                ledger_issuer=genesis.ledger_issuer(),
                delegate_bindings=target_bindings,
            )
        except (GenesisError, ValueError, OSError):
            return None

    def _try_backfill_genesis_metadata(self, request_account_id: str | None) -> None:
        """Backfill ``ledger_issuer`` and ``delegate_bindings`` when a cold root was pre-pinned."""
        assert self.keystore is not None
        genesis_path = self.config.genesis_path
        if genesis_path is None or not genesis_path.is_file():
            return
        try:
            genesis = load_genesis(genesis_path)
        except (GenesisError, OSError, ValueError):
            return
        own_delegate = self.keystore.get_key(KeyRole.DELEGATE)
        pinned_kid = self.keystore.state.pinned_cold_root_key_id
        acct_id = self.config.account_id or request_account_id
        if not acct_id:
            return
        cold_roots = genesis.cold_roots_for_account(acct_id)
        if not cold_roots or all(cr.key_id != pinned_kid for cr in cold_roots):
            return
        bound = self._genesis_account_binds_delegate(genesis, acct_id, own_delegate)
        if bound is None:
            return
        cold_record, bindings = bound
        try:
            self.keystore.pin_cold_root(
                cold_record,
                account_id=acct_id,
                ledger_issuer=genesis.ledger_issuer(),
                delegate_bindings=bindings,
            )
        except (GenesisError, ValueError, OSError):
            return

    def start(self) -> None:
        """Validate pin configuration, run PQ self-test, initialize keystore, and bind sockets."""
        if (
            self.config.pinned_cold_root is None
            and self.config.genesis_path is None
            and not self._has_persisted_cold_root_pin()
        ):
            raise ValueError(
                "isolated signer requires either a cold-root pin (persisted or "
                "configured via --cold-root-key-file) or --genesis-path / WWAA_GENESIS_PATH"
            )
        run_selftest()

        self.keystore = SignerKeyStore(
            self.config.keys_dir,
            pub_dir=self.config.pub_dir,
            initial_epoch=self.config.initial_epoch,
            pinned_cold_root=self.config.pinned_cold_root,
        )
        audit_path = self.config.audit_log or (self.config.keys_dir / "audit.jsonl")
        self.audit = AuditLog(audit_path)

        self.config.socket_dir.mkdir(parents=True, exist_ok=True)
        selector = selectors.DefaultSelector()
        try:
            for name, (filename, _role) in _SOCKET_ROLES.items():
                sock_path = self.config.socket_dir / filename
                self._unlink_stale_socket(sock_path)
                srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                old_umask = os.umask(0o117)
                try:
                    srv.bind(str(sock_path))
                finally:
                    os.umask(old_umask)
                os.chmod(sock_path, 0o660)
                srv.listen(16)
                srv.setblocking(False)
                self._listeners[name] = (srv, sock_path)
                selector.register(srv, selectors.EVENT_READ, data=name)
        except BaseException:
            selector.close()
            self._close_listeners()
            raise

        self._selector = selector
        self._running = True
        if self.config.ready_file is not None:
            self.config.ready_file.parent.mkdir(parents=True, exist_ok=True)
            self.config.ready_file.write_text("ready\n", encoding="utf-8")

    @staticmethod
    def _unlink_stale_socket(sock_path: Path) -> None:
        if sock_path.exists() or sock_path.is_symlink():
            sock_path.unlink()

    def _close_listeners(self) -> None:
        for _name, (srv, sock_path) in list(self._listeners.items()):
            try:
                srv.close()
            except OSError:
                pass
            try:
                if sock_path.exists():
                    sock_path.unlink()
            except OSError:
                pass
        self._listeners.clear()

    def stop(self) -> None:
        """Stop the accept loop and clean up listening sockets."""
        self._running = False
        if self._selector is not None:
            self._selector.close()
            self._selector = None
        self._close_listeners()

    def serve_forever(self, *, install_signals: bool = True) -> None:
        """Run the main accept loop until stopped or signalled."""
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
                    socket_name: str = key.data
                    srv: socket.socket = key.fileobj  # type: ignore[assignment]
                    try:
                        conn, _addr = srv.accept()
                    except OSError:
                        continue
                    self._handle_connection(socket_name, conn)
        finally:
            self.stop()

    def _handle_connection(self, socket_name: str, conn: socket.socket) -> None:
        assert self.keystore is not None
        assert self.audit is not None
        counters = self.keystore.state.counters
        counters.accepted_connections += 1
        counters.sockets[socket_name] = counters.sockets.get(socket_name, 0) + 1

        try:
            conn.settimeout(self.config.conn_timeout)
            peer_uid = _get_peer_uid(conn)
            if peer_uid is None or peer_uid not in self.config.allowed_uids:
                response = self._refuse(
                    socket_name=socket_name,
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
                    socket_name=socket_name,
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
                    socket_name=socket_name,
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
                    socket_name=socket_name,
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
                    socket_name=socket_name,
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

            response = self._dispatch(socket_name, peer_uid, parsed)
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
        socket_name: str,
        peer_uid: int | None,
        req_id: str,
        op: str,
        account_id: str | None,
        key_id: str | None,
        purpose: str | None,
        payload_digest: str | None,
        result: SignerResult,
        code: ReasonCode | None,
        count_op_connection: bool = True,
        action_intent_digest: str | None = None,
        mandate_digest: str | None = None,
    ) -> int:
        assert self.keystore is not None
        assert self.audit is not None
        counters = self.keystore.state.counters
        if count_op_connection:
            counters.op_connections += 1
        counters.ops[op] = counters.ops.get(op, 0) + 1
        if result is SignerResult.REFUSED:
            counters.refused_count += 1
        elif result is SignerResult.INDETERMINATE:
            counters.indeterminate_count += 1

        entry = self.audit.append(
            socket_name=socket_name,
            peer_uid=peer_uid,
            req_id=req_id,
            op=op,
            account_id=account_id,
            key_id=key_id,
            purpose=purpose,
            payload_digest=payload_digest,
            result=result.value,
            code=code.value if code is not None else None,
            policy_epoch=str(self.keystore.state.policy_epoch),
            action_intent_digest=action_intent_digest,
            mandate_digest=mandate_digest,
        )
        self.keystore.save_state()
        return int(entry["seq"])

    def _refuse(
        self,
        *,
        socket_name: str,
        peer_uid: int | None,
        req_id: str,
        op: str,
        account_id: str | None,
        key_id: str | None,
        purpose: str | None,
        payload_digest: str | None,
        code: ReasonCode,
        result: SignerResult = SignerResult.REFUSED,
        action_intent_digest: str | None = None,
        mandate_digest: str | None = None,
    ) -> dict[str, Any]:
        seq = self._record_outcome(
            socket_name=socket_name,
            peer_uid=peer_uid,
            req_id=req_id,
            op=op,
            account_id=account_id,
            key_id=key_id,
            purpose=purpose,
            payload_digest=payload_digest,
            result=result,
            code=code,
            action_intent_digest=action_intent_digest,
            mandate_digest=mandate_digest,
        )
        return {
            "schema": "wwaa-poc/signer.response/1",
            "req_id": req_id,
            "result": result.value,
            "code": code.value,
            "key_id": key_id,
            "signature": None,
            "audit_seq": str(seq),
            "shared_secret": None,
            "public_key": None,
        }

    def _dispatch(
        self,
        socket_name: str,
        peer_uid: int,
        parsed: dict[str, Any],
    ) -> dict[str, Any]:
        assert self.keystore is not None
        assert self.audit is not None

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

        # Strip only the fields not yet frozen in wwaa_core.types.signing, then run
        # the frozen socket admission check (validates all Amendment 5 fields + purpose).
        role = _SOCKET_ROLES[socket_name][1]
        active_key = self.keystore.get_key(role)

        try:
            parsed_op = SignerOp(raw_op)
        except ValueError:
            parsed_op = None
        if parsed_op is not None and (
            parsed_op not in _SOCKET_OPS[socket_name] or parsed_op is SignerOp.SIGN_DISPATCH
        ):
            return self._refuse(
                socket_name=socket_name,
                peer_uid=peer_uid,
                req_id=req_id,
                op=raw_op,
                account_id=raw_account,
                key_id=active_key.key_id,
                purpose=raw_purpose,
                payload_digest=raw_pdigest,
                code=ReasonCode.GRANT_RESTRICTED,
            )

        try:
            admitted = _ADMITTERS[socket_name](parsed)
        except DecisionError as exc:
            return self._refuse(
                socket_name=socket_name,
                peer_uid=peer_uid,
                req_id=req_id,
                op=raw_op,
                account_id=raw_account,
                key_id=active_key.key_id,
                purpose=raw_purpose,
                payload_digest=raw_pdigest,
                code=exc.reason_codes[0],
            )
        except SchemaError as exc:
            err_text = str(exc)
            code = (
                ReasonCode.PAYLOAD_DIGEST_MISMATCH
                if "effect_payload_digest" in err_text or "m.payload_digest" in err_text
                else ReasonCode.UNTYPED_PROPOSAL
            )
            return self._refuse(
                socket_name=socket_name,
                peer_uid=peer_uid,
                req_id=req_id,
                op=raw_op,
                account_id=raw_account,
                key_id=active_key.key_id,
                purpose=raw_purpose,
                payload_digest=raw_pdigest,
                code=code,
            )

        op = SignerOp(admitted["type"])
        # Ruling 14: SIGN_DISPATCH and purpose DISPATCH are retired and refused unconditionally.
        if op is SignerOp.SIGN_DISPATCH:
            return self._refuse(
                socket_name=socket_name,
                peer_uid=peer_uid,
                req_id=admitted["req_id"],
                op=op.value,
                account_id=admitted["account_id"],
                key_id=active_key.key_id,
                purpose=raw_purpose,
                payload_digest=raw_pdigest,
                code=ReasonCode.GRANT_RESTRICTED,
            )

        if op is SignerOp.GET_PUBLIC:
            return self._op_get_public(socket_name, peer_uid, admitted, active_key)
        if op is SignerOp.GET_STATS:
            return self._op_get_stats(socket_name, peer_uid, admitted, active_key)
        if op is SignerOp.PREPARE_ROTATION:
            return self._op_prepare_rotation(socket_name, peer_uid, admitted)
        if op is SignerOp.APPLY_POLICY_UPDATE:
            return self._op_apply_policy_update(socket_name, peer_uid, admitted, active_key)
        if op is SignerOp.KEM_DECAPSULATE:
            return self._op_kem_decapsulate(socket_name, peer_uid, admitted, active_key)
        return self._op_sign(socket_name, peer_uid, op, admitted, active_key)

    def _op_get_public(
        self,
        socket_name: str,
        peer_uid: int,
        core: dict[str, Any],
        key: StoredKey,
    ) -> dict[str, Any]:
        seq = self._record_outcome(
            socket_name=socket_name,
            peer_uid=peer_uid,
            req_id=core["req_id"],
            op=SignerOp.GET_PUBLIC.value,
            account_id=core["account_id"],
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

    def _op_get_stats(
        self,
        socket_name: str,
        peer_uid: int,
        core: dict[str, Any],
        key: StoredKey,
    ) -> dict[str, Any]:
        assert self.keystore is not None
        assert self.audit is not None
        seq = self._record_outcome(
            socket_name=socket_name,
            peer_uid=peer_uid,
            req_id=core["req_id"],
            op=SignerOp.GET_STATS.value,
            account_id=core["account_id"],
            key_id=key.key_id,
            purpose=None,
            payload_digest=None,
            result=SignerResult.SIGNED,
            code=None,
            count_op_connection=False,
        )
        counters = self.keystore.state.counters
        stats = {
            "accepted_connections": counters.accepted_connections,
            "op_connections": counters.op_connections,
            "signed_count": counters.signed_count,
            "decapsulated_count": counters.decapsulated_count,
            "refused_count": counters.refused_count,
            "indeterminate_count": counters.indeterminate_count,
            "audit_lines": self.audit.seq,
            "policy_epoch": str(self.keystore.state.policy_epoch),
            "ops": dict(counters.ops),
            "sockets": dict(counters.sockets),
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

    def _op_prepare_rotation(
        self,
        socket_name: str,
        peer_uid: int,
        core: dict[str, Any],
    ) -> dict[str, Any]:
        assert self.keystore is not None
        new_key = self.keystore.prepare_rotation()
        seq = self._record_outcome(
            socket_name=socket_name,
            peer_uid=peer_uid,
            req_id=core["req_id"],
            op=SignerOp.PREPARE_ROTATION.value,
            account_id=core["account_id"],
            key_id=new_key.key_id,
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
            "key_id": new_key.key_id,
            "signature": None,
            "audit_seq": str(seq),
            "shared_secret": None,
            "public_key": new_key.public_key.hex(),
        }

    def _check_account_binding(self, core: dict[str, Any], m: dict[str, Any]) -> bool:
        if core["account_id"] != m["account_id"]:
            return False
        if self.config.account_id is not None and core["account_id"] != self.config.account_id:
            return False
        return True

    def _op_sign(
        self,
        socket_name: str,
        peer_uid: int,
        op: SignerOp,
        core: dict[str, Any],
        key: StoredKey,
    ) -> dict[str, Any]:
        assert self.keystore is not None
        m = core["m"]
        purpose = m["purpose"]
        pdigest = m["payload_digest"]

        if purpose == SignPurpose.DISPATCH.value:
            return self._refuse(
                socket_name=socket_name,
                peer_uid=peer_uid,
                req_id=core["req_id"],
                op=op.value,
                account_id=core["account_id"],
                key_id=key.key_id,
                purpose=purpose,
                payload_digest=pdigest,
                code=ReasonCode.GRANT_RESTRICTED,
            )

        if not self._check_account_binding(core, m):
            return self._refuse(
                socket_name=socket_name,
                peer_uid=peer_uid,
                req_id=core["req_id"],
                op=op.value,
                account_id=core["account_id"],
                key_id=key.key_id,
                purpose=purpose,
                payload_digest=pdigest,
                code=ReasonCode.PRINCIPAL_MISMATCH,
            )

        if m["suite_id"] != key.suite_id:
            return self._refuse(
                socket_name=socket_name,
                peer_uid=peer_uid,
                req_id=core["req_id"],
                op=op.value,
                account_id=core["account_id"],
                key_id=key.key_id,
                purpose=purpose,
                payload_digest=pdigest,
                code=ReasonCode.GRANT_RESTRICTED,
            )

        req_epoch = parse_index(m["policy_epoch"])
        current_epoch = self.keystore.state.policy_epoch
        if req_epoch < current_epoch:
            return self._refuse(
                socket_name=socket_name,
                peer_uid=peer_uid,
                req_id=core["req_id"],
                op=op.value,
                account_id=core["account_id"],
                key_id=key.key_id,
                purpose=purpose,
                payload_digest=pdigest,
                code=ReasonCode.POLICY_EPOCH_SUPERSEDED,
            )
        if req_epoch > current_epoch:
            return self._refuse(
                socket_name=socket_name,
                peer_uid=peer_uid,
                req_id=core["req_id"],
                op=op.value,
                account_id=core["account_id"],
                key_id=key.key_id,
                purpose=purpose,
                payload_digest=pdigest,
                code=ReasonCode.STATUS_WATERMARK_STALE,
                result=SignerResult.INDETERMINATE,
            )

        payload_type: str | None = core.get("payload_type")
        payload: dict[str, Any] | None = core.get("payload")
        if not payload_type or payload is None:
            return self._refuse(
                socket_name=socket_name,
                peer_uid=peer_uid,
                req_id=core["req_id"],
                op=op.value,
                account_id=core["account_id"],
                key_id=key.key_id,
                purpose=purpose,
                payload_digest=pdigest,
                code=(
                    ReasonCode.VERIFICATION_UNAVAILABLE
                    if op is SignerOp.SIGN_WWAP_ENVELOPE
                    else ReasonCode.UNTYPED_PROPOSAL
                ),
            )

        audit_intent_digest: str | None = None
        audit_mandate_digest: str | None = None

        if op is SignerOp.SIGN_WWAP_ENVELOPE:
            evidence = core["evidence"]
            action_intent = evidence.get("action_intent")
            authorization = evidence.get("authorization")
            evidence_chain = evidence.get("mandate_chain") or []
            recheck_ctx = core.get("recheck_context") or {}
            mandate_chain = deserialize_mandate_chain(recheck_ctx.get("mandate_chain"))

            if (
                action_intent is None
                or authorization is None
                or not mandate_chain
                or not evidence_chain
            ):
                return self._refuse(
                    socket_name=socket_name,
                    peer_uid=peer_uid,
                    req_id=core["req_id"],
                    op=op.value,
                    account_id=core["account_id"],
                    key_id=key.key_id,
                    purpose=purpose,
                    payload_digest=pdigest,
                    code=ReasonCode.VERIFICATION_UNAVAILABLE,
                )

            audit_intent_digest = digest_text(record_digest("action_intent", action_intent))
            chain_digests = [mandate_digest(sm.body) for sm in mandate_chain]
            audit_mandate_digest = chain_digests[-1]

            if list(evidence_chain) != chain_digests:
                return self._refuse(
                    socket_name=socket_name,
                    peer_uid=peer_uid,
                    req_id=core["req_id"],
                    op=op.value,
                    account_id=core["account_id"],
                    key_id=key.key_id,
                    purpose=purpose,
                    payload_digest=pdigest,
                    code=ReasonCode.EVIDENCE_SIGNATURE_INVALID,
                    action_intent_digest=audit_intent_digest,
                    mandate_digest=audit_mandate_digest,
                )

            pinned = self._ensure_cold_root_pin(core["account_id"])
            if pinned is None:
                return self._refuse(
                    socket_name=socket_name,
                    peer_uid=peer_uid,
                    req_id=core["req_id"],
                    op=op.value,
                    account_id=core["account_id"],
                    key_id=key.key_id,
                    purpose=purpose,
                    payload_digest=pdigest,
                    code=ReasonCode.VERIFICATION_UNAVAILABLE,
                    action_intent_digest=audit_intent_digest,
                    mandate_digest=audit_mandate_digest,
                )
            pinned_record, pinned_kid = pinned

            # Ruling 16: bind leaf mandate directly via delegate_key_id when present;
            # when absent, bind strictly via the pinned genesis label-to-key mapping.
            leaf_body = mandate_chain[-1].body
            leaf_dkid = leaf_body.get("delegate_key_id")
            if leaf_dkid is not None and leaf_dkid != key.key_id:
                return self._refuse(
                    socket_name=socket_name,
                    peer_uid=peer_uid,
                    req_id=core["req_id"],
                    op=op.value,
                    account_id=core["account_id"],
                    key_id=key.key_id,
                    purpose=purpose,
                    payload_digest=pdigest,
                    code=ReasonCode.KEY_NOT_IN_KEYSET,
                    action_intent_digest=audit_intent_digest,
                    mandate_digest=audit_mandate_digest,
                )

            # Ruling 16: for records whose closed-table audience rule is LEDGER,
            # refuse unless m.audience equals the ledger issuer pinned from genesis.
            aud_rule = expected_audience_rule(action_intent["action_kind"], payload_type)
            if aud_rule is None:
                return self._refuse(
                    socket_name=socket_name,
                    peer_uid=peer_uid,
                    req_id=core["req_id"],
                    op=op.value,
                    account_id=core["account_id"],
                    key_id=key.key_id,
                    purpose=purpose,
                    payload_digest=pdigest,
                    code=ReasonCode.GRANT_RESTRICTED,
                    action_intent_digest=audit_intent_digest,
                    mandate_digest=audit_mandate_digest,
                )
            if aud_rule is AudienceRule.LEDGER:
                ledger_issuer = self.keystore.state.pinned_ledger_issuer
                if not ledger_issuer:
                    return self._refuse(
                        socket_name=socket_name,
                        peer_uid=peer_uid,
                        req_id=core["req_id"],
                        op=op.value,
                        account_id=core["account_id"],
                        key_id=key.key_id,
                        purpose=purpose,
                        payload_digest=pdigest,
                        code=ReasonCode.VERIFICATION_UNAVAILABLE,
                        action_intent_digest=audit_intent_digest,
                        mandate_digest=audit_mandate_digest,
                    )
                if m["audience"] != ledger_issuer:
                    return self._refuse(
                        socket_name=socket_name,
                        peer_uid=peer_uid,
                        req_id=core["req_id"],
                        op=op.value,
                        account_id=core["account_id"],
                        key_id=key.key_id,
                        purpose=purpose,
                        payload_digest=pdigest,
                        code=ReasonCode.RECIPIENT_NOT_ALLOWED,
                        action_intent_digest=audit_intent_digest,
                        mandate_digest=audit_mandate_digest,
                    )

            # Never accept a caller-supplied cold root (128s) or an override of
            # the pinned cold root or this signer's active delegate key.
            merged_public_keys: dict[str, dict[str, Any]] = {}
            for kid, rec in (recheck_ctx.get("public_keys") or {}).items():
                if rec.get("suite_id") == SUITE_SLH_DSA_128S or kid in (pinned_kid, key.key_id):
                    continue
                merged_public_keys[kid] = dict(rec)
            merged_public_keys[key.key_id] = key.public_record()
            merged_public_keys[pinned_kid] = dict(pinned_record)

            hook_result, hook_code = run_gated_send_recheck(
                signed_context=m,
                payload_type=payload_type,
                payload=payload,
                action_intent=action_intent,
                authorization=authorization,
                mandate_chain=mandate_chain,
                public_keys=merged_public_keys,
                cold_root_key_id=pinned_kid,
                signer_delegate_key_id=key.key_id,
                signer_policy_epoch=current_epoch,
                delegate_bindings=dict(self.keystore.state.pinned_delegate_bindings),
                ledger_issuer=self.keystore.state.pinned_ledger_issuer,
                owner_approval=core.get("owner_approval"),
                owner_approval_signature=core.get("owner_approval_signature"),
            )
            if hook_result is not SignerResult.SIGNED:
                return self._refuse(
                    socket_name=socket_name,
                    peer_uid=peer_uid,
                    req_id=core["req_id"],
                    op=op.value,
                    account_id=core["account_id"],
                    key_id=key.key_id,
                    purpose=purpose,
                    payload_digest=pdigest,
                    code=hook_code or ReasonCode.VERIFICATION_UNAVAILABLE,
                    result=hook_result,
                    action_intent_digest=audit_intent_digest,
                    mandate_digest=audit_mandate_digest,
                )

        elif op is SignerOp.SIGN_CHILD_MANDATE:
            pinned = self._ensure_cold_root_pin(core["account_id"])
            if pinned is None:
                return self._refuse(
                    socket_name=socket_name,
                    peer_uid=peer_uid,
                    req_id=core["req_id"],
                    op=op.value,
                    account_id=core["account_id"],
                    key_id=key.key_id,
                    purpose=purpose,
                    payload_digest=pdigest,
                    code=ReasonCode.VERIFICATION_UNAVAILABLE,
                )
            pinned_record, pinned_kid = pinned

            recheck_ctx = core.get("recheck_context") or {}
            mandate_chain = deserialize_mandate_chain(recheck_ctx.get("mandate_chain"))
            evidence_chain = core["evidence"].get("mandate_chain") or []
            if not mandate_chain or not evidence_chain:
                return self._refuse(
                    socket_name=socket_name,
                    peer_uid=peer_uid,
                    req_id=core["req_id"],
                    op=op.value,
                    account_id=core["account_id"],
                    key_id=key.key_id,
                    purpose=purpose,
                    payload_digest=pdigest,
                    code=ReasonCode.VERIFICATION_UNAVAILABLE,
                )

            audit_mandate_digest = mandate_digest(mandate_chain[-1].body)
            merged_public_keys = {}
            for kid, rec in (recheck_ctx.get("public_keys") or {}).items():
                if rec.get("suite_id") == SUITE_SLH_DSA_128S or kid in (pinned_kid, key.key_id):
                    continue
                merged_public_keys[kid] = dict(rec)
            merged_public_keys[key.key_id] = key.public_record()
            merged_public_keys[pinned_kid] = dict(pinned_record)

            hook_result, hook_code = run_recheck_hook(
                self.config.recheck_hook,
                core,
                key.public_record(),
                key_role=key.role,
                allowed_ops=_SOCKET_OPS[socket_name],
                current_epoch=current_epoch,
                policy_epoch=current_epoch,
                payload_type=payload_type,
                payload_body=payload,
                mandate_chain=mandate_chain,
                public_keys=merged_public_keys,
                cold_root_key_id=pinned_kid,
                amount=None,
                fee_amount=None,
                action_kind=None,
                per_action_limits=None,
            )
            if hook_result is not SignerResult.SIGNED:
                return self._refuse(
                    socket_name=socket_name,
                    peer_uid=peer_uid,
                    req_id=core["req_id"],
                    op=op.value,
                    account_id=core["account_id"],
                    key_id=key.key_id,
                    purpose=purpose,
                    payload_digest=pdigest,
                    code=hook_code or ReasonCode.VERIFICATION_UNAVAILABLE,
                    result=hook_result,
                    mandate_digest=audit_mandate_digest,
                )

            attenuation_reasons = check_attenuation(mandate_chain[-1].body, payload)
            if attenuation_reasons:
                return self._refuse(
                    socket_name=socket_name,
                    peer_uid=peer_uid,
                    req_id=core["req_id"],
                    op=op.value,
                    account_id=core["account_id"],
                    key_id=key.key_id,
                    purpose=purpose,
                    payload_digest=pdigest,
                    code=attenuation_reasons[0],
                    mandate_digest=audit_mandate_digest,
                )

        expected_digest = digest_text(record_digest(payload_type, payload))
        if pdigest != expected_digest:
            return self._refuse(
                socket_name=socket_name,
                peer_uid=peer_uid,
                req_id=core["req_id"],
                op=op.value,
                account_id=core["account_id"],
                key_id=key.key_id,
                purpose=purpose,
                payload_digest=pdigest,
                code=ReasonCode.UNTYPED_PROPOSAL,
                action_intent_digest=audit_intent_digest,
                mandate_digest=audit_mandate_digest,
            )

        if op is SignerOp.SIGN_SPINE_DECISION:
            refusal = self._check_spine_decision_approval(core, payload)
            if refusal is not None:
                return self._refuse(
                    socket_name=socket_name,
                    peer_uid=peer_uid,
                    req_id=core["req_id"],
                    op=op.value,
                    account_id=core["account_id"],
                    key_id=key.key_id,
                    purpose=purpose,
                    payload_digest=pdigest,
                    code=refusal,
                )

        preimage = dumps(m)
        signature = pq_sign(key.suite_id, key.secret_key, preimage)
        self.keystore.state.counters.signed_count += 1
        seq = self._record_outcome(
            socket_name=socket_name,
            peer_uid=peer_uid,
            req_id=core["req_id"],
            op=op.value,
            account_id=core["account_id"],
            key_id=key.key_id,
            purpose=purpose,
            payload_digest=pdigest,
            result=SignerResult.SIGNED,
            code=None,
            action_intent_digest=audit_intent_digest,
            mandate_digest=audit_mandate_digest,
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

    def _check_spine_decision_approval(
        self,
        core: dict[str, Any],
        payload: dict[str, Any],
    ) -> ReasonCode | None:
        assert self.keystore is not None
        requires_approval = (
            payload["spine_class"] == "PROCEDURES" and payload["outcome"] == "PROMOTE"
        )
        approval_digest = payload.get("owner_approval_digest")
        owner_approval = core.get("owner_approval")
        approval_sig = core.get("owner_approval_signature")

        if (
            not requires_approval
            and approval_digest is None
            and owner_approval is None
            and approval_sig is None
        ):
            return None

        if approval_digest is None or core["evidence"].get("approval_digest") != approval_digest:
            return ReasonCode.APPROVAL_REQUIRED
        if owner_approval is None or approval_sig is None:
            return ReasonCode.APPROVAL_REQUIRED

        pinned = self._ensure_cold_root_pin(core["account_id"])
        if pinned is None:
            return ReasonCode.VERIFICATION_UNAVAILABLE
        pinned_record, pinned_kid = pinned

        computed_approval_digest = digest_text(record_digest("spine.owner_approval", owner_approval))
        if (
            owner_approval["kind"] != "PROMOTION_APPROVAL"
            or owner_approval["account_id"] != core["account_id"]
            or owner_approval["subject_digest"] != payload["target_revision_digest"]
            or computed_approval_digest != approval_digest
        ):
            return ReasonCode.APPROVAL_REQUIRED

        # Ruling 14 ("Memory"): verify against the owner-console signed-context
        # convention (authority_id == account_id, audience == owner_approval.node_id).
        sig_ctx = approval_sig["ctx"]
        try:
            sig_policy_epoch = parse_index(sig_ctx["policy_epoch"])
        except CanonicalError:
            return ReasonCode.APPROVAL_REQUIRED
        if (
            approval_sig["key_id"] != pinned_kid
            or approval_sig["alg"] != pinned_record["suite_id"]
            or sig_ctx["suite_id"] != pinned_record["suite_id"]
            or sig_ctx["purpose"] != SignPurpose.APPROVAL.value
            or sig_ctx["account_id"] != core["account_id"]
            or sig_ctx["authority_id"] != core["account_id"]
            or sig_ctx["audience"] != owner_approval["node_id"]
            or sig_ctx["payload_digest"] != approval_digest
            or sig_policy_epoch != self.keystore.state.policy_epoch
        ):
            return ReasonCode.APPROVAL_REQUIRED

        ok = pq_verify(
            pinned_record["suite_id"],
            bytes.fromhex(pinned_record["public_key"]),
            dumps(sig_ctx),
            bytes.fromhex(approval_sig["sig"]),
        )
        if not ok:
            return ReasonCode.APPROVAL_REQUIRED
        return None

    def _op_standby_pin_on_rebind(
        self,
        socket_name: str,
        peer_uid: int,
        core: dict[str, Any],
        policy_update: dict[str, Any],
        cold_sig: dict[str, Any],
        key: StoredKey,
    ) -> dict[str, Any]:
        """Ruling 16: pin a standby runtime signer only on a verified ``client.rebind`` naming its key."""
        assert self.keystore is not None
        m = core["m"]
        purpose = m["purpose"]
        pdigest = m["payload_digest"]

        genesis_path = self.config.genesis_path
        if genesis_path is None or not genesis_path.is_file():
            return self._refuse(
                socket_name=socket_name,
                peer_uid=peer_uid,
                req_id=core["req_id"],
                op=SignerOp.APPLY_POLICY_UPDATE.value,
                account_id=core["account_id"],
                key_id=key.key_id,
                purpose=purpose,
                payload_digest=pdigest,
                code=ReasonCode.VERIFICATION_UNAVAILABLE,
            )
        try:
            genesis = load_genesis(genesis_path)
        except (GenesisError, OSError, ValueError):
            return self._refuse(
                socket_name=socket_name,
                peer_uid=peer_uid,
                req_id=core["req_id"],
                op=SignerOp.APPLY_POLICY_UPDATE.value,
                account_id=core["account_id"],
                key_id=key.key_id,
                purpose=purpose,
                payload_digest=pdigest,
                code=ReasonCode.VERIFICATION_UNAVAILABLE,
            )

        own_hex = key.public_key.hex()
        standby_matches = [
            rt
            for rt in genesis.runtimes.values()
            if rt.is_standby
            and genesis.is_runtime_delegate_key(rt.runtime_id, key.key_id)
            and rt.delegate_key.suite_id == key.suite_id
            and rt.delegate_key.public_key_hex == own_hex
        ]
        if len(standby_matches) != 1:
            return self._refuse(
                socket_name=socket_name,
                peer_uid=peer_uid,
                req_id=core["req_id"],
                op=SignerOp.APPLY_POLICY_UPDATE.value,
                account_id=core["account_id"],
                key_id=key.key_id,
                purpose=purpose,
                payload_digest=pdigest,
                code=ReasonCode.VERIFICATION_UNAVAILABLE,
            )
        rt = standby_matches[0]

        if not self._check_account_binding(core, m) or policy_update["account_id"] != core["account_id"]:
            return self._refuse(
                socket_name=socket_name,
                peer_uid=peer_uid,
                req_id=core["req_id"],
                op=SignerOp.APPLY_POLICY_UPDATE.value,
                account_id=core["account_id"],
                key_id=key.key_id,
                purpose=purpose,
                payload_digest=pdigest,
                code=ReasonCode.PRINCIPAL_MISMATCH,
            )

        if policy_update["new_delegate_key_id"] != key.key_id:
            return self._refuse(
                socket_name=socket_name,
                peer_uid=peer_uid,
                req_id=core["req_id"],
                op=SignerOp.APPLY_POLICY_UPDATE.value,
                account_id=core["account_id"],
                key_id=key.key_id,
                purpose=purpose,
                payload_digest=pdigest,
                code=ReasonCode.KEY_NOT_IN_KEYSET,
            )

        target_kem = policy_update.get("target_kem_key_id")
        if target_kem is not None and target_kem != self.keystore.get_key(KeyRole.KEM).key_id:
            return self._refuse(
                socket_name=socket_name,
                peer_uid=peer_uid,
                req_id=core["req_id"],
                op=SignerOp.APPLY_POLICY_UPDATE.value,
                account_id=core["account_id"],
                key_id=key.key_id,
                purpose=purpose,
                payload_digest=pdigest,
                code=ReasonCode.KEY_NOT_IN_KEYSET,
            )

        target_acct_id = policy_update["account_id"]
        cold_roots = genesis.cold_roots_for_account(target_acct_id)
        matched_cold_root = next(
            (cr for cr in cold_roots if cr.key_id == cold_sig["key_id"]),
            None,
        )
        if matched_cold_root is None:
            return self._refuse(
                socket_name=socket_name,
                peer_uid=peer_uid,
                req_id=core["req_id"],
                op=SignerOp.APPLY_POLICY_UPDATE.value,
                account_id=core["account_id"],
                key_id=key.key_id,
                purpose=purpose,
                payload_digest=pdigest,
                code=ReasonCode.POLICY_UPDATE_NOT_COLD_ROOT,
            )

        pinned = matched_cold_root.key_record
        pinned_kid = matched_cold_root.key_id
        update_digest = digest_text(record_digest("client.rebind", policy_update))
        cold_ctx = cold_sig["ctx"]
        if (
            cold_sig["key_id"] != pinned_kid
            or cold_sig["alg"] != pinned["suite_id"]
            or cold_ctx["suite_id"] != pinned["suite_id"]
            or cold_ctx["purpose"] != SignPurpose.POLICY_UPDATE.value
            or cold_ctx["account_id"] != policy_update["account_id"]
            or cold_ctx["payload_digest"] != update_digest
        ):
            return self._refuse(
                socket_name=socket_name,
                peer_uid=peer_uid,
                req_id=core["req_id"],
                op=SignerOp.APPLY_POLICY_UPDATE.value,
                account_id=core["account_id"],
                key_id=key.key_id,
                purpose=purpose,
                payload_digest=pdigest,
                code=ReasonCode.POLICY_UPDATE_NOT_COLD_ROOT,
            )

        cold_ok = pq_verify(
            pinned["suite_id"],
            bytes.fromhex(pinned["public_key"]),
            dumps(cold_ctx),
            bytes.fromhex(cold_sig["sig"]),
        )
        if not cold_ok:
            return self._refuse(
                socket_name=socket_name,
                peer_uid=peer_uid,
                req_id=core["req_id"],
                op=SignerOp.APPLY_POLICY_UPDATE.value,
                account_id=core["account_id"],
                key_id=key.key_id,
                purpose=purpose,
                payload_digest=pdigest,
                code=ReasonCode.POLICY_UPDATE_NOT_COLD_ROOT,
            )

        if pdigest != update_digest:
            return self._refuse(
                socket_name=socket_name,
                peer_uid=peer_uid,
                req_id=core["req_id"],
                op=SignerOp.APPLY_POLICY_UPDATE.value,
                account_id=core["account_id"],
                key_id=key.key_id,
                purpose=purpose,
                payload_digest=pdigest,
                code=ReasonCode.UNTYPED_PROPOSAL,
            )

        expected_epoch = parse_index(policy_update["expected_policy_epoch"])
        new_epoch = parse_index(policy_update["policy_epoch"])
        ack_epoch = parse_index(m["policy_epoch"])
        if expected_epoch < self.keystore.state.policy_epoch or ack_epoch != new_epoch:
            return self._refuse(
                socket_name=socket_name,
                peer_uid=peer_uid,
                req_id=core["req_id"],
                op=SignerOp.APPLY_POLICY_UPDATE.value,
                account_id=core["account_id"],
                key_id=key.key_id,
                purpose=purpose,
                payload_digest=pdigest,
                code=ReasonCode.POLICY_EPOCH_CAS_CONFLICT,
            )

        if m["suite_id"] != SUITE_SLH_DSA_128F:
            return self._refuse(
                socket_name=socket_name,
                peer_uid=peer_uid,
                req_id=core["req_id"],
                op=SignerOp.APPLY_POLICY_UPDATE.value,
                account_id=core["account_id"],
                key_id=key.key_id,
                purpose=purpose,
                payload_digest=pdigest,
                code=ReasonCode.GRANT_RESTRICTED,
            )

        standby_bindings = {
            rt.runtime_id: key.key_id,
            f"delegate-{rt.runtime_id}": key.key_id,
            rt.node_id: key.key_id,
        }
        self.keystore.pin_cold_root(
            pinned,
            account_id=target_acct_id,
            ledger_issuer=genesis.ledger_issuer(),
            delegate_bindings=standby_bindings,
        )
        self.keystore.state.policy_epoch = new_epoch
        self.keystore.state.last_policy_update_digest = update_digest
        self.keystore.save_state()

        signature = pq_sign(key.suite_id, key.secret_key, dumps(m))
        self.keystore.state.counters.signed_count += 1
        seq = self._record_outcome(
            socket_name=socket_name,
            peer_uid=peer_uid,
            req_id=core["req_id"],
            op=SignerOp.APPLY_POLICY_UPDATE.value,
            account_id=core["account_id"],
            key_id=key.key_id,
            purpose=purpose,
            payload_digest=pdigest,
            result=SignerResult.SIGNED,
            code=None,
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

    def _op_apply_policy_update(
        self,
        socket_name: str,
        peer_uid: int,
        core: dict[str, Any],
        key: StoredKey,
    ) -> dict[str, Any]:
        assert self.keystore is not None
        m = core["m"]
        purpose = m["purpose"]
        pdigest = m["payload_digest"]
        policy_update: dict[str, Any] | None = core.get("policy_update")
        cold_sig: dict[str, Any] | None = core.get("cold_root_signature")
        if policy_update is None or cold_sig is None:
            return self._refuse(
                socket_name=socket_name,
                peer_uid=peer_uid,
                req_id=core["req_id"],
                op=SignerOp.APPLY_POLICY_UPDATE.value,
                account_id=core["account_id"],
                key_id=key.key_id,
                purpose=purpose,
                payload_digest=pdigest,
                code=ReasonCode.UNTYPED_PROPOSAL,
            )
        update_type = (
            "client.rebind"
            if policy_update.get("schema") == "wwaa-poc/client.rebind/1"
            else "auth.policy_update"
        )

        pinned_pair = self._ensure_cold_root_pin(core["account_id"])
        if pinned_pair is None:
            if update_type == "client.rebind":
                return self._op_standby_pin_on_rebind(
                    socket_name, peer_uid, core, policy_update, cold_sig, key
                )
            return self._refuse(
                socket_name=socket_name,
                peer_uid=peer_uid,
                req_id=core["req_id"],
                op=SignerOp.APPLY_POLICY_UPDATE.value,
                account_id=core["account_id"],
                key_id=key.key_id,
                purpose=purpose,
                payload_digest=pdigest,
                code=ReasonCode.VERIFICATION_UNAVAILABLE,
            )
        pinned, pinned_kid = pinned_pair

        if not self._check_account_binding(core, m) or policy_update["account_id"] != core["account_id"]:
            return self._refuse(
                socket_name=socket_name,
                peer_uid=peer_uid,
                req_id=core["req_id"],
                op=SignerOp.APPLY_POLICY_UPDATE.value,
                account_id=core["account_id"],
                key_id=key.key_id,
                purpose=purpose,
                payload_digest=pdigest,
                code=ReasonCode.PRINCIPAL_MISMATCH,
            )

        update_digest = digest_text(record_digest(update_type, policy_update))
        cold_ctx = cold_sig["ctx"]
        if (
            cold_sig["key_id"] != pinned_kid
            or cold_sig["alg"] != pinned["suite_id"]
            or cold_ctx["suite_id"] != pinned["suite_id"]
            or cold_ctx["purpose"] != SignPurpose.POLICY_UPDATE.value
            or cold_ctx["account_id"] != policy_update["account_id"]
            or cold_ctx["payload_digest"] != update_digest
        ):
            return self._refuse(
                socket_name=socket_name,
                peer_uid=peer_uid,
                req_id=core["req_id"],
                op=SignerOp.APPLY_POLICY_UPDATE.value,
                account_id=core["account_id"],
                key_id=key.key_id,
                purpose=purpose,
                payload_digest=pdigest,
                code=ReasonCode.POLICY_UPDATE_NOT_COLD_ROOT,
            )

        cold_ok = pq_verify(
            pinned["suite_id"],
            bytes.fromhex(pinned["public_key"]),
            dumps(cold_ctx),
            bytes.fromhex(cold_sig["sig"]),
        )
        if not cold_ok:
            return self._refuse(
                socket_name=socket_name,
                peer_uid=peer_uid,
                req_id=core["req_id"],
                op=SignerOp.APPLY_POLICY_UPDATE.value,
                account_id=core["account_id"],
                key_id=key.key_id,
                purpose=purpose,
                payload_digest=pdigest,
                code=ReasonCode.POLICY_UPDATE_NOT_COLD_ROOT,
            )

        if pdigest != update_digest:
            return self._refuse(
                socket_name=socket_name,
                peer_uid=peer_uid,
                req_id=core["req_id"],
                op=SignerOp.APPLY_POLICY_UPDATE.value,
                account_id=core["account_id"],
                key_id=key.key_id,
                purpose=purpose,
                payload_digest=pdigest,
                code=ReasonCode.UNTYPED_PROPOSAL,
            )

        expected_epoch = parse_index(policy_update["expected_policy_epoch"])
        new_epoch = parse_index(policy_update["policy_epoch"])
        ack_epoch = parse_index(m["policy_epoch"])
        if expected_epoch != self.keystore.state.policy_epoch or ack_epoch != new_epoch:
            return self._refuse(
                socket_name=socket_name,
                peer_uid=peer_uid,
                req_id=core["req_id"],
                op=SignerOp.APPLY_POLICY_UPDATE.value,
                account_id=core["account_id"],
                key_id=key.key_id,
                purpose=purpose,
                payload_digest=pdigest,
                code=ReasonCode.POLICY_EPOCH_CAS_CONFLICT,
            )

        if m["suite_id"] != SUITE_SLH_DSA_128F:
            return self._refuse(
                socket_name=socket_name,
                peer_uid=peer_uid,
                req_id=core["req_id"],
                op=SignerOp.APPLY_POLICY_UPDATE.value,
                account_id=core["account_id"],
                key_id=key.key_id,
                purpose=purpose,
                payload_digest=pdigest,
                code=ReasonCode.GRANT_RESTRICTED,
            )

        # Only what the owner signed names the key. No field that the node alone fills in can choose one.
        named: list[str] = []
        if update_type == "client.rebind":
            named = [policy_update["new_delegate_key_id"]]
            needs_key = bool(core.get("activate_pending_key", False))
        else:
            new_keyset: dict[str, Any] | None = core.get("new_keyset")
            if new_keyset is not None and keyset_commitment(new_keyset) == policy_update["keyset_commitment"]:
                named = new_keyset["delegate_key_ids"]
            needs_key = True
        remains = key.key_id in named
        activate = None if remains else next((kid for kid in self.keystore.staged_delegates() if kid in named), None)

        if needs_key and activate is None and not remains:
            return self._refuse(
                socket_name=socket_name,
                peer_uid=peer_uid,
                req_id=core["req_id"],
                op=SignerOp.APPLY_POLICY_UPDATE.value,
                account_id=core["account_id"],
                key_id=key.key_id,
                purpose=purpose,
                payload_digest=pdigest,
                code=ReasonCode.KEY_NOT_IN_KEYSET,
            )
        active_key = self.keystore.advance_policy(
            policy_epoch=new_epoch,
            update_digest=update_digest,
            active_policy_root=policy_update.get("active_policy_root"),
            activate_key_id=activate,
        )

        signature = pq_sign(active_key.suite_id, active_key.secret_key, dumps(m))
        self.keystore.state.counters.signed_count += 1
        seq = self._record_outcome(
            socket_name=socket_name,
            peer_uid=peer_uid,
            req_id=core["req_id"],
            op=SignerOp.APPLY_POLICY_UPDATE.value,
            account_id=core["account_id"],
            key_id=active_key.key_id,
            purpose=purpose,
            payload_digest=pdigest,
            result=SignerResult.SIGNED,
            code=None,
        )
        return {
            "schema": "wwaa-poc/signer.response/1",
            "req_id": core["req_id"],
            "result": SignerResult.SIGNED.value,
            "code": None,
            "key_id": active_key.key_id,
            "signature": signature.hex(),
            "audit_seq": str(seq),
            "shared_secret": None,
            "public_key": None,
        }

    def _op_kem_decapsulate(
        self,
        socket_name: str,
        peer_uid: int,
        core: dict[str, Any],
        kem_key: StoredKey,
    ) -> dict[str, Any]:
        assert self.keystore is not None
        envelope: dict[str, Any] | None = core.get("envelope")
        sender_key: dict[str, Any] | None = core.get("sender_key")
        if envelope is None or sender_key is None or not envelope.get("att"):
            return self._refuse(
                socket_name=socket_name,
                peer_uid=peer_uid,
                req_id=core["req_id"],
                op=SignerOp.KEM_DECAPSULATE.value,
                account_id=core["account_id"],
                key_id=kem_key.key_id,
                purpose=None,
                payload_digest=None,
                code=ReasonCode.UNTYPED_PROPOSAL,
            )
        access_release: dict[str, Any] = envelope["payload"]
        ct_hex: str = core["kem_ciphertext"]

        if self.config.account_id is not None and core["account_id"] != self.config.account_id:
            return self._refuse(
                socket_name=socket_name,
                peer_uid=peer_uid,
                req_id=core["req_id"],
                op=SignerOp.KEM_DECAPSULATE.value,
                account_id=core["account_id"],
                key_id=kem_key.key_id,
                purpose=None,
                payload_digest=None,
                code=ReasonCode.PRINCIPAL_MISMATCH,
            )

        if access_release["kem_ciphertext"] != ct_hex:
            return self._refuse(
                socket_name=socket_name,
                peer_uid=peer_uid,
                req_id=core["req_id"],
                op=SignerOp.KEM_DECAPSULATE.value,
                account_id=core["account_id"],
                key_id=kem_key.key_id,
                purpose=None,
                payload_digest=None,
                code=ReasonCode.UNTYPED_PROPOSAL,
            )

        if access_release["recipient_authority_id"] != core["account_id"]:
            return self._refuse(
                socket_name=socket_name,
                peer_uid=peer_uid,
                req_id=core["req_id"],
                op=SignerOp.KEM_DECAPSULATE.value,
                account_id=core["account_id"],
                key_id=kem_key.key_id,
                purpose=None,
                payload_digest=None,
                code=ReasonCode.PRINCIPAL_MISMATCH,
            )

        sig_block = envelope["att"][0]
        sig_ctx = sig_block["ctx"]
        sender_key_id = digest_text(record_digest("key", sender_key))

        access_digest = digest_text(record_digest("access.release", access_release))
        env_body_digest = digest_text(
            object_digest(
                "wwap.envelope",
                {
                    "schema": envelope["schema"],
                    "v": envelope["v"],
                    "type": envelope["type"],
                    "payload": access_release,
                },
            )
        )

        if (
            sig_block["key_id"] != sender_key_id
            or sig_block["alg"] != sender_key["suite_id"]
            or sig_ctx["suite_id"] != sender_key["suite_id"]
            or sig_ctx["purpose"] != SignPurpose.WWAP_ENVELOPE.value
            or sig_ctx["audience"] != core["account_id"]
            or sig_ctx["payload_digest"] not in (access_digest, env_body_digest)
        ):
            return self._refuse(
                socket_name=socket_name,
                peer_uid=peer_uid,
                req_id=core["req_id"],
                op=SignerOp.KEM_DECAPSULATE.value,
                account_id=core["account_id"],
                key_id=kem_key.key_id,
                purpose=sig_ctx.get("purpose"),
                payload_digest=sig_ctx.get("payload_digest"),
                code=ReasonCode.EVIDENCE_SIGNATURE_INVALID,
            )

        verified = pq_verify(
            sender_key["suite_id"],
            bytes.fromhex(sender_key["public_key"]),
            dumps(sig_ctx),
            bytes.fromhex(sig_block["sig"]),
        )
        if not verified:
            return self._refuse(
                socket_name=socket_name,
                peer_uid=peer_uid,
                req_id=core["req_id"],
                op=SignerOp.KEM_DECAPSULATE.value,
                account_id=core["account_id"],
                key_id=kem_key.key_id,
                purpose=sig_ctx["purpose"],
                payload_digest=sig_ctx["payload_digest"],
                code=ReasonCode.EVIDENCE_SIGNATURE_INVALID,
            )

        shared_secret = kem_decapsulate(
            SUITE_FRODOKEM_640_SHAKE,
            kem_key.secret_key,
            bytes.fromhex(ct_hex),
        )
        self.keystore.state.counters.decapsulated_count += 1
        seq = self._record_outcome(
            socket_name=socket_name,
            peer_uid=peer_uid,
            req_id=core["req_id"],
            op=SignerOp.KEM_DECAPSULATE.value,
            account_id=core["account_id"],
            key_id=kem_key.key_id,
            purpose=None,
            payload_digest=access_digest,
            result=SignerResult.SIGNED,
            code=None,
        )
        return {
            "schema": "wwaa-poc/signer.response/1",
            "req_id": core["req_id"],
            "result": SignerResult.SIGNED.value,
            "code": None,
            "key_id": kem_key.key_id,
            "signature": None,
            "audit_seq": str(seq),
            "shared_secret": shared_secret.hex(),
            "public_key": None,
        }


__all__ = ["IsolatedSignerConfig", "IsolatedSignerDaemon"]

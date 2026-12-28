"""Single-writer SQLite persistence layer for an owner's agent node.

All mutations run under a re-entrant lock inside ``BEGIN IMMEDIATE``
transactions with WAL and ``PRAGMA synchronous = FULL``. Evidence tables
(``flow_log``, ``events``, ``operation_history``, ``hook_log``) are strictly
append-only at the SQLite trigger layer.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
from collections.abc import Iterator, Mapping, Sequence
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from wwaa_core.broker.budget import BudgetKey, BudgetLedger, BudgetReservation
from wwaa_core.canonical import dumps, loads_strict
from wwaa_core.dst import digest, digest_text, tag_for

from wwaa_services.agent_node.store.schema import ALL_TABLES, NODE_SCHEMA_SQL


class IdempotencyConflictError(Exception):
    """Raised when an idempotency key is reused with a different canonical request body."""


_NONCE_TABLES = frozenset({"border_nonces"})


class SQLiteNonceStore:
    """Durable ``wwaa_core.wwap.NonceStore`` backed by the node's SQLite database."""

    def __init__(
        self,
        store: NodeStore,
        default_expires_at: int = 0,
        *,
        table: str = "border_nonces",
    ) -> None:
        if table not in _NONCE_TABLES:
            raise ValueError(f"unsupported nonce table: {table!r}")
        self._store = store
        self._default_expires_at = default_expires_at
        self._table = table

    def seen(self, signer_key_id: str, nonce: str) -> bool:
        """Return True if ``(signer_key_id, nonce)`` was already admitted."""
        return self._store.nonce_seen(signer_key_id, nonce, table=self._table)

    def remember(self, signer_key_id: str, nonce: str) -> bool:
        """Record ``(signer_key_id, nonce)``; return True if new, False if replayed."""
        return self._store.nonce_remember(
            signer_key_id,
            nonce,
            self._default_expires_at,
            table=self._table,
        )


class NodeStore:
    """Durable SQLite state store for one owner's agent node."""

    def __init__(self, path: str | Path = ":memory:") -> None:
        self._path = str(path)
        if self._path != ":memory:":
            Path(self._path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(self._path, isolation_level=None, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA foreign_keys = ON")
        self._conn.execute("PRAGMA journal_mode = WAL")
        self._conn.execute("PRAGMA synchronous = FULL")
        self._conn.executescript(NODE_SCHEMA_SQL)
        if self._missing_columns():
            with self.write_tx():  # Two processes may open the same older database at once.
                for table, column, kind in self._missing_columns():
                    self._conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {kind}")

    def _missing_columns(self) -> list[tuple[str, str, str]]:
        """Name what a database of an earlier version lacks. Only then does the start need the write lock."""
        wanted = (
            ("events", "dispute_json", "TEXT"),
            ("operations", "dispatched_evidence_json", "TEXT"),
            ("operations", "draft_expires_at", "INTEGER"),
        )
        with self._lock:
            present = {
                (table, str(row["name"]))
                for table in ("events", "operations")
                for row in self._conn.execute(f"PRAGMA table_info({table})").fetchall()
            }
        return [entry for entry in wanted if entry[:2] not in present]

    def close(self) -> None:
        """Close the underlying SQLite connection."""
        with self._lock:
            self._conn.close()

    def __enter__(self) -> NodeStore:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    @contextmanager
    def write_tx(self) -> Iterator[None]:
        """Execute a block inside an exclusive SQLite write transaction."""
        with self._lock:
            if self._conn.in_transaction:
                yield
                return
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                yield
            except BaseException:
                self._conn.execute("ROLLBACK")
                raise
            else:
                self._conn.execute("COMMIT")

    def state_digest(self) -> str:
        """Return a deterministic SHAKE256 hex digest over all rows in all tables.

        Used by tests to prove read-only inspection endpoints mutate nothing.
        """
        hasher = hashlib.shake_256()
        with self._lock:
            for table in ALL_TABLES:
                hasher.update(table.encode("ascii") + b"\x00")
                rows = self._conn.execute(f"SELECT * FROM {table} ORDER BY rowid").fetchall()
                for row in rows:
                    vals = [
                        v.hex() if isinstance(v, (bytes, bytearray)) else v
                        for v in tuple(row)
                    ]
                    hasher.update(json.dumps(vals, sort_keys=True, separators=(",", ":")).encode("utf-8"))
                    hasher.update(b"\n")
        return "s512:" + hasher.hexdigest(64)

    # -- node_meta ------------------------------------------------------------

    def get_meta(self, key: str, default: str | None = None) -> str | None:
        with self._lock:
            row = self._conn.execute("SELECT value FROM node_meta WHERE key = ?", (key,)).fetchone()
            return default if row is None else str(row["value"])

    def set_meta(self, key: str, value: str) -> None:
        with self.write_tx():
            self._conn.execute(
                "INSERT INTO node_meta(key, value) VALUES (?, ?) "
                "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (key, value),
            )

    def get_counter(self, key: str) -> int:
        raw = self.get_meta(key, "0")
        return int(raw) if raw is not None else 0

    def increment_counter(self, key: str, delta: int = 1) -> int:
        with self.write_tx():
            current = self.get_counter(key)
            updated = current + delta
            self.set_meta(key, str(updated))
            return updated

    # -- idempotency ----------------------------------------------------------

    def draft_key(self, operation_id: str) -> str | None:
        """Find the original request key when transferring an active operation."""
        with self._lock:
            row = self._conn.execute(
                "SELECT idem_key FROM idempotency_keys WHERE scope = 'submit_draft' "
                "AND json_extract(response_json, '$.operation_id') = ? ORDER BY rowid LIMIT 1",
                (operation_id,),
            ).fetchone()
            return str(row["idem_key"]) if row else None

    def lookup_idempotency(
        self,
        scope: str,
        idem_key: str,
        body_digest: str,
    ) -> tuple[int, dict[str, Any]] | None:
        """Return cached ``(status_code, response_dict)`` or raise ``IdempotencyConflictError``."""
        with self._lock:
            row = self._conn.execute(
                "SELECT body_digest, status_code, response_json FROM idempotency_keys "
                "WHERE scope = ? AND idem_key = ?",
                (scope, idem_key),
            ).fetchone()
            if row is None:
                return None
            if str(row["body_digest"]) != body_digest:
                raise IdempotencyConflictError(
                    f"idempotency key {idem_key!r} reused with a different request body"
                )
            return int(row["status_code"]), json.loads(str(row["response_json"]))

    def save_idempotency(
        self,
        scope: str,
        idem_key: str,
        body_digest: str,
        status_code: int,
        response: Mapping[str, Any],
    ) -> None:
        with self.write_tx():
            existing = self._conn.execute(
                "SELECT body_digest FROM idempotency_keys WHERE scope = ? AND idem_key = ?",
                (scope, idem_key),
            ).fetchone()
            if existing is not None:
                if str(existing["body_digest"]) != body_digest:
                    raise IdempotencyConflictError(
                        f"idempotency key {idem_key!r} reused with a different request body"
                    )
                return
            self._conn.execute(
                "INSERT INTO idempotency_keys(scope, idem_key, body_digest, status_code, response_json) "
                "VALUES (?, ?, ?, ?, ?)",
                (scope, idem_key, body_digest, status_code, json.dumps(dict(response), sort_keys=True)),
            )

    # -- peers ----------------------------------------------------------------

    def upsert_peer(self, account_id: str, node_id: str, base_url: str) -> None:
        with self.write_tx():
            self._conn.execute(
                "INSERT INTO peers(account_id, node_id, base_url) VALUES (?, ?, ?) "
                "ON CONFLICT(account_id) DO UPDATE SET node_id = excluded.node_id, base_url = excluded.base_url",
                (account_id, node_id, base_url.rstrip("/")),
            )

    def get_peer(self, account_id: str) -> dict[str, str] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT account_id, node_id, base_url FROM peers WHERE account_id = ?",
                (account_id,),
            ).fetchone()
            if row is None:
                return None
            return {
                "account_id": str(row["account_id"]),
                "node_id": str(row["node_id"]),
                "base_url": str(row["base_url"]),
            }

    def list_peers(self) -> list[dict[str, str]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT account_id, node_id, base_url FROM peers ORDER BY account_id"
            ).fetchall()
            return [
                {
                    "account_id": str(r["account_id"]),
                    "node_id": str(r["node_id"]),
                    "base_url": str(r["base_url"]),
                }
                for r in rows
            ]

    # -- app_schemas & pinned_terms -------------------------------------------

    def save_app_schema(self, app_schema_cid: str, schema_doc: Mapping[str, Any], epoch: int) -> None:
        with self.write_tx():
            self._conn.execute(
                "INSERT OR IGNORE INTO app_schemas(app_schema_cid, schema_jcs, recorded_epoch) "
                "VALUES (?, ?, ?)",
                (app_schema_cid, dumps(dict(schema_doc)), epoch),
            )

    def has_app_schema(self, app_schema_cid: str, *, kind: str | None = None) -> bool:
        """Resolve only local registrations, including the document's declared role when requested."""
        with self._lock:
            row = self._conn.execute(
                "SELECT schema_jcs FROM app_schemas WHERE app_schema_cid = ?",
                (app_schema_cid,),
            ).fetchone()
            if row is None:
                return False
            raw = bytes(row["schema_jcs"])
        if digest_text(digest(tag_for("app_schema"), raw)) != app_schema_cid:
            return False
        return kind is None or loads_strict(raw, reject_noncanonical=True).get("kind") == kind

    def save_pinned_terms(
        self,
        *,
        term_cid: str,
        terms: Mapping[str, Any],
        protocol_view: Mapping[str, Any],
        all_in_total: str,
        carry_total: str,
        hold_previews: Sequence[Mapping[str, Any]],
        signed: bool,
        source_account_id: str | None,
        epoch: int,
    ) -> None:
        with self.write_tx():
            self._conn.execute(
                "INSERT OR REPLACE INTO pinned_terms("
                "term_cid, terms_jcs, protocol_view_jcs, all_in_total, carry_total, "
                "hold_previews_jcs, signed, source_account_id, recorded_epoch) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    term_cid,
                    dumps(dict(terms)),
                    dumps(dict(protocol_view)),
                    all_in_total,
                    carry_total,
                    dumps([dict(p) for p in hold_previews]),
                    1 if signed else 0,
                    source_account_id,
                    epoch,
                ),
            )

    def get_pinned_terms(self, term_cid: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM pinned_terms WHERE term_cid = ?",
                (term_cid,),
            ).fetchone()
            if row is None:
                return None
            return {
                "term_cid": str(row["term_cid"]),
                "terms": loads_strict(bytes(row["terms_jcs"]), reject_noncanonical=True),
                "protocol_view": loads_strict(bytes(row["protocol_view_jcs"]), reject_noncanonical=True),
                "all_in_total": str(row["all_in_total"]),
                "carry_total": str(row["carry_total"]),
                "hold_previews": loads_strict(bytes(row["hold_previews_jcs"]), reject_noncanonical=True),
                "signed": bool(row["signed"]),
                "source_account_id": row["source_account_id"],
                "recorded_epoch": int(row["recorded_epoch"]),
            }

    def list_pinned_terms(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute("SELECT term_cid FROM pinned_terms ORDER BY rowid").fetchall()
            out: list[dict[str, Any]] = []
            for row in rows:
                item = self.get_pinned_terms(str(row["term_cid"]))
                if item is not None:
                    out.append(item)
            return out

    # -- mandates & approvals -------------------------------------------------

    def save_mandate(
        self,
        *,
        mandate_digest: str,
        mandate_id: str,
        parent_digest: str | None,
        body: Mapping[str, Any],
        signature: Mapping[str, Any],
        epoch: int,
        active: bool = True,
        ledger_registered: bool = False,
        ledger_registration_status: str = "UNREGISTERED",
        ledger_registration_op_id: str | None = None,
        ledger_registration_reasons: Sequence[str] = (),
    ) -> None:
        with self.write_tx():
            self._conn.execute(
                "INSERT OR REPLACE INTO mandates("
                "mandate_digest, mandate_id, parent_digest, body_jcs, signature_jcs, active, recorded_epoch, "
                "ledger_registered, ledger_registration_status, ledger_registration_op_id, "
                "ledger_registration_reasons_json) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    mandate_digest,
                    mandate_id,
                    parent_digest,
                    dumps(dict(body)),
                    dumps(dict(signature)),
                    1 if active else 0,
                    epoch,
                    1 if ledger_registered else 0,
                    ledger_registration_status,
                    ledger_registration_op_id,
                    json.dumps(list(ledger_registration_reasons)),
                ),
            )

    def update_mandate_registration(
        self,
        *,
        mandate_digest: str,
        ledger_registered: bool,
        ledger_registration_status: str,
        ledger_registration_op_id: str | None = None,
        ledger_registration_reasons: Sequence[str] = (),
    ) -> None:
        with self.write_tx():
            self._conn.execute(
                "UPDATE mandates SET ledger_registered = ?, ledger_registration_status = ?, "
                "ledger_registration_op_id = ?, ledger_registration_reasons_json = ? "
                "WHERE mandate_digest = ?",
                (
                    1 if ledger_registered else 0,
                    ledger_registration_status,
                    ledger_registration_op_id,
                    json.dumps(list(ledger_registration_reasons)),
                    mandate_digest,
                ),
            )

    def get_mandate(self, mandate_digest: str) -> dict[str, Any] | None:
        with self._lock:
            r = self._conn.execute(
                "SELECT * FROM mandates WHERE mandate_digest = ?",
                (mandate_digest,),
            ).fetchone()
            if r is None:
                return None
            return {
                "mandate_digest": str(r["mandate_digest"]),
                "mandate_id": str(r["mandate_id"]),
                "parent_digest": r["parent_digest"],
                "body": loads_strict(bytes(r["body_jcs"]), reject_noncanonical=True),
                "signature": loads_strict(bytes(r["signature_jcs"]), reject_noncanonical=True),
                "active": bool(r["active"]),
                "recorded_epoch": int(r["recorded_epoch"]),
                "ledger_registered": bool(r["ledger_registered"]),
                "ledger_registration_status": str(r["ledger_registration_status"]),
                "ledger_registration_op_id": r["ledger_registration_op_id"],
                "ledger_registration_reasons": json.loads(str(r["ledger_registration_reasons_json"])),
            }

    def list_mandates(self, *, active_only: bool = True, registered_only: bool = False) -> list[dict[str, Any]]:
        with self._lock:
            clauses: list[str] = []
            if active_only:
                clauses.append("active = 1")
            if registered_only:
                clauses.append("ledger_registered = 1")
            sql = "SELECT * FROM mandates"
            if clauses:
                sql += " WHERE " + " AND ".join(clauses)
            sql += " ORDER BY rowid"
            rows = self._conn.execute(sql).fetchall()
            return [
                {
                    "mandate_digest": str(r["mandate_digest"]),
                    "mandate_id": str(r["mandate_id"]),
                    "parent_digest": r["parent_digest"],
                    "body": loads_strict(bytes(r["body_jcs"]), reject_noncanonical=True),
                    "signature": loads_strict(bytes(r["signature_jcs"]), reject_noncanonical=True),
                    "active": bool(r["active"]),
                    "recorded_epoch": int(r["recorded_epoch"]),
                    "ledger_registered": bool(r["ledger_registered"]),
                    "ledger_registration_status": str(r["ledger_registration_status"]),
                    "ledger_registration_op_id": r["ledger_registration_op_id"],
                    "ledger_registration_reasons": json.loads(str(r["ledger_registration_reasons_json"])),
                }
                for r in rows
            ]

    def _load_policy_update_registrations_unlocked(self) -> dict[str, dict[str, Any]]:
        row = self._conn.execute(
            "SELECT value FROM node_meta WHERE key = ?",
            ("policy_update_registrations",),
        ).fetchone()
        if row is None:
            return {}
        data = json.loads(str(row["value"]))
        return data if isinstance(data, dict) else {}

    def _save_policy_update_registrations_unlocked(self, records: Mapping[str, Any]) -> None:
        self._conn.execute(
            "INSERT INTO node_meta(key, value) VALUES (?, ?) "
            "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            ("policy_update_registrations", json.dumps(dict(records), sort_keys=True)),
        )

    def save_policy_update_registration(
        self,
        *,
        update_digest: str,
        record_type: str,
        expected_policy_epoch: str,
        policy_epoch: str,
        ledger_registration_status: str = "UNKNOWN",
        ledger_registration_reasons: Sequence[str] = (),
    ) -> None:
        """Persist ledger registration status for a cold-root policy update."""
        with self.write_tx():
            records = self._load_policy_update_registrations_unlocked()
            records[update_digest] = {
                "update_digest": update_digest,
                "record_type": record_type,
                "expected_policy_epoch": expected_policy_epoch,
                "policy_epoch": policy_epoch,
                "ledger_registration_status": ledger_registration_status,
                "ledger_registration_reasons": list(ledger_registration_reasons),
            }
            self._save_policy_update_registrations_unlocked(records)

    def update_policy_update_registration(
        self,
        *,
        update_digest: str,
        ledger_registration_status: str,
        ledger_registration_reasons: Sequence[str] = (),
    ) -> None:
        """Update the stored ledger registration status for an existing policy update."""
        with self.write_tx():
            records = self._load_policy_update_registrations_unlocked()
            existing = records.get(update_digest)
            if existing is None:
                return
            existing = dict(existing)
            existing["ledger_registration_status"] = ledger_registration_status
            existing["ledger_registration_reasons"] = list(ledger_registration_reasons)
            records[update_digest] = existing
            self._save_policy_update_registrations_unlocked(records)

    def get_policy_update_registration(self, update_digest: str) -> dict[str, Any] | None:
        """Return the tracked policy update registration entry, if present."""
        with self._lock:
            records = self._load_policy_update_registrations_unlocked()
            entry = records.get(update_digest)
            return dict(entry) if isinstance(entry, dict) else None

    def list_policy_update_registrations(self, *, pending_only: bool = False) -> list[dict[str, Any]]:
        """List tracked policy update registration entries."""
        with self._lock:
            records = self._load_policy_update_registrations_unlocked()
            out: list[dict[str, Any]] = []
            for key in sorted(records):
                entry = records[key]
                if not isinstance(entry, dict):
                    continue
                if pending_only and entry.get("ledger_registration_status") not in {"UNKNOWN", "ACCEPTED"}:
                    continue
                out.append(dict(entry))
            return out

    def save_approval_request(
        self,
        *,
        approval_request_digest: str,
        kind: str,
        subject_digest: str,
        status: str,
        expires_at: str,
        card: Mapping[str, Any],
        canonical_payload_b64: str,
        canonical_payload_digest: str,
        epoch: int,
    ) -> None:
        with self.write_tx():
            self._conn.execute(
                "INSERT OR IGNORE INTO approvals("
                "approval_request_digest, kind, subject_digest, status, expires_at, card_jcs, "
                "canonical_payload_b64, canonical_payload_digest, recorded_epoch) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    approval_request_digest,
                    kind,
                    subject_digest,
                    status,
                    expires_at,
                    dumps(dict(card)),
                    canonical_payload_b64,
                    canonical_payload_digest,
                    epoch,
                ),
            )

    def get_approval(self, approval_request_digest: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM approvals WHERE approval_request_digest = ?",
                (approval_request_digest,),
            ).fetchone()
            if row is None:
                return None
            return {
                "approval_request_digest": str(row["approval_request_digest"]),
                "kind": str(row["kind"]),
                "subject_digest": str(row["subject_digest"]),
                "status": str(row["status"]),
                "expires_at": str(row["expires_at"]),
                "card": loads_strict(bytes(row["card_jcs"]), reject_noncanonical=True),
                "canonical_payload_b64": str(row["canonical_payload_b64"]),
                "canonical_payload_digest": str(row["canonical_payload_digest"]),
                "signed_record_type": row["signed_record_type"],
                "signed_record": (
                    loads_strict(bytes(row["signed_record_jcs"]), reject_noncanonical=True)
                    if row["signed_record_jcs"] is not None
                    else None
                ),
                "signature": (
                    loads_strict(bytes(row["signature_jcs"]), reject_noncanonical=True)
                    if row["signature_jcs"] is not None
                    else None
                ),
                "verified_cold_root_key_id": row["verified_cold_root_key_id"],
                "rejection_note": row["rejection_note"],
                "recorded_epoch": int(row["recorded_epoch"]),
            }

    def list_approvals(self, *, status: str | None = None) -> list[dict[str, Any]]:
        with self._lock:
            if status is not None:
                rows = self._conn.execute(
                    "SELECT approval_request_digest FROM approvals WHERE status = ? ORDER BY rowid DESC",
                    (status,),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT approval_request_digest FROM approvals ORDER BY rowid DESC"
                ).fetchall()
            out: list[dict[str, Any]] = []
            for row in rows:
                item = self.get_approval(str(row["approval_request_digest"]))
                if item is not None:
                    out.append(item)
            return out

    def resolve_approval(
        self,
        *,
        approval_request_digest: str,
        status: str,
        signed_record_type: str | None = None,
        signed_record: Mapping[str, Any] | None = None,
        signature: Mapping[str, Any] | None = None,
        verified_cold_root_key_id: str | None = None,
        rejection_note: str | None = None,
    ) -> bool:
        """Transition a ``PENDING`` approval row once; refuse to overwrite resolved rows or wipe evidence."""
        with self.write_tx():
            if status == "REJECTED":
                cur = self._conn.execute(
                    "UPDATE approvals SET status = ?, rejection_note = ? "
                    "WHERE approval_request_digest = ? AND status = 'PENDING'",
                    (status, rejection_note, approval_request_digest),
                )
            else:
                cur = self._conn.execute(
                    "UPDATE approvals SET status = ?, signed_record_type = ?, signed_record_jcs = ?, "
                    "signature_jcs = ?, verified_cold_root_key_id = ?, rejection_note = ? "
                    "WHERE approval_request_digest = ? AND status = 'PENDING'",
                    (
                        status,
                        signed_record_type,
                        None if signed_record is None else dumps(dict(signed_record)),
                        None if signature is None else dumps(dict(signature)),
                        verified_cold_root_key_id,
                        rejection_note,
                        approval_request_digest,
                    ),
                )
            return cur.rowcount == 1

    def ask_again(self, approval_request_digest: str, *, card: Mapping[str, Any], epoch: int) -> None:
        """Open a withdrawn request once more. An answer of the owner is never taken back here."""
        with self.write_tx():
            self._conn.execute(
                "UPDATE approvals SET status = 'PENDING', card_jcs = ?, recorded_epoch = ? "
                "WHERE approval_request_digest = ? AND status = 'EXPIRED'",
                (dumps(dict(card)), epoch, approval_request_digest),
            )

    # -- operations, stage history & flow log ---------------------------------

    _ALLOWED_STAGE_TRANSITIONS: dict[str, frozenset[str]] = {
        "DRAFT": frozenset({"DRAFT", "ELIGIBLE", "RESERVED", "DISPATCHED", "UNKNOWN", "CONFIRMED", "SETTLED", "DENIED"}),
        "ELIGIBLE": frozenset({"ELIGIBLE", "RESERVED", "DISPATCHED", "UNKNOWN", "CONFIRMED", "SETTLED", "DENIED"}),
        "RESERVED": frozenset({"RESERVED", "DISPATCHED", "UNKNOWN", "CONFIRMED", "SETTLED", "DENIED"}),
        "DISPATCHED": frozenset({"DISPATCHED", "UNKNOWN", "CONFIRMED", "SETTLED", "DENIED"}),
        "UNKNOWN": frozenset({"UNKNOWN", "CONFIRMED", "SETTLED", "DENIED"}),
        "CONFIRMED": frozenset({"CONFIRMED", "SETTLED"}),
        "SETTLED": frozenset({"SETTLED"}),
        "DENIED": frozenset({"DENIED"}),
    }

    def save_operation(self, op: Mapping[str, Any]) -> None:
        """Insert or advance an operation row, forbidding stage regression or clearing dispatched envelopes."""
        with self.write_tx():
            existing = self._conn.execute(
                "SELECT stage, dispatched_envelope_jcs FROM operations WHERE operation_id = ?",
                (op["operation_id"],),
            ).fetchone()
            new_stage = str(op["stage"])
            new_env_blob = (
                None if op.get("dispatched_envelope") is None else dumps(dict(op["dispatched_envelope"]))
            )
            if existing is not None:
                old_stage = str(existing["stage"])
                allowed = self._ALLOWED_STAGE_TRANSITIONS.get(old_stage, frozenset())
                if new_stage not in allowed:
                    raise ValueError(
                        f"operation {op['operation_id']!r} cannot transition from {old_stage} to {new_stage}"
                    )
                if existing["dispatched_envelope_jcs"] is not None and new_env_blob is None:
                    raise ValueError(
                        f"operation {op['operation_id']!r} cannot clear persisted dispatched_envelope"
                    )
            self._conn.execute(
                "INSERT INTO operations("
                "operation_id, original_operation_id, proposal_id, action_kind, decision, sub_state, "
                "reason_codes_json, stage, action_intent_digest, term_cid, exposure_json, receipts_json, "
                "approval_json, signer_invoked, reconciled, bom_revision_digest, budget_reservation_json, "
                "dispatched_envelope_jcs, dispatched_evidence_json, target_kind, target_endpoint, "
                "draft_expires_at, recorded_epoch) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
                "ON CONFLICT(operation_id) DO UPDATE SET "
                "decision = excluded.decision, "
                "sub_state = excluded.sub_state, "
                "reason_codes_json = excluded.reason_codes_json, "
                "stage = excluded.stage, "
                # Until something is signed, the last evaluation counts. Then its digest and epoch are fixed.
                "action_intent_digest = CASE WHEN operations.dispatched_envelope_jcs IS NULL "
                "THEN COALESCE(excluded.action_intent_digest, operations.action_intent_digest) "
                "ELSE operations.action_intent_digest END, "
                "recorded_epoch = CASE WHEN operations.dispatched_envelope_jcs IS NULL "
                "THEN excluded.recorded_epoch ELSE operations.recorded_epoch END, "
                "exposure_json = excluded.exposure_json, "
                "receipts_json = excluded.receipts_json, "
                "approval_json = excluded.approval_json, "
                "signer_invoked = excluded.signer_invoked, "
                "reconciled = excluded.reconciled, "
                "bom_revision_digest = excluded.bom_revision_digest, "
                "budget_reservation_json = excluded.budget_reservation_json, "
                "dispatched_envelope_jcs = COALESCE(operations.dispatched_envelope_jcs, excluded.dispatched_envelope_jcs), "
                "dispatched_evidence_json = COALESCE(operations.dispatched_evidence_json, excluded.dispatched_evidence_json), "
                "target_kind = COALESCE(operations.target_kind, excluded.target_kind), "
                "target_endpoint = COALESCE(operations.target_endpoint, excluded.target_endpoint), "
                "draft_expires_at = COALESCE(operations.draft_expires_at, excluded.draft_expires_at)",
                (
                    op["operation_id"],
                    op["original_operation_id"],
                    op["proposal_id"],
                    op["action_kind"],
                    op["decision"],
                    op.get("sub_state"),
                    json.dumps(list(op.get("reason_codes", []))),
                    new_stage,
                    op.get("action_intent_digest"),
                    op.get("term_cid"),
                    json.dumps(list(op.get("exposure", []))),
                    json.dumps(list(op.get("receipts", []))),
                    None if op.get("approval") is None else json.dumps(op["approval"]),
                    1 if op.get("signer_invoked") else 0,
                    1 if op.get("reconciled") else 0,
                    op.get("bom_revision_digest"),
                    (
                        None
                        if op.get("budget_reservation") is None
                        else json.dumps(op["budget_reservation"])
                    ),
                    new_env_blob,
                    (
                        None
                        if op.get("dispatched_evidence") is None
                        else dumps(list(op["dispatched_evidence"]))
                    ),
                    op.get("target_kind"),
                    op.get("target_endpoint"),
                    # A draft may name a larger number than SQLite can hold. No ledger epoch gets that far.
                    None if op.get("draft_expires_at") is None else min(int(op["draft_expires_at"]), 2**63 - 1),
                    int(op["recorded_epoch"]),
                ),
            )

    def _row_to_op(self, row: sqlite3.Row) -> dict[str, Any]:
        return {
            "operation_id": str(row["operation_id"]),
            "original_operation_id": str(row["original_operation_id"]),
            "proposal_id": str(row["proposal_id"]),
            "action_kind": str(row["action_kind"]),
            "decision": str(row["decision"]),
            "sub_state": row["sub_state"],
            "reason_codes": json.loads(str(row["reason_codes_json"])),
            "stage": str(row["stage"]),
            "action_intent_digest": row["action_intent_digest"],
            "term_cid": row["term_cid"],
            "exposure": json.loads(str(row["exposure_json"])),
            "receipts": json.loads(str(row["receipts_json"])),
            "approval": None if row["approval_json"] is None else json.loads(str(row["approval_json"])),
            "signer_invoked": bool(row["signer_invoked"]),
            "reconciled": bool(row["reconciled"]),
            "bom_revision_digest": row["bom_revision_digest"],
            "budget_reservation": (
                None
                if row["budget_reservation_json"] is None
                else json.loads(str(row["budget_reservation_json"]))
            ),
            "dispatched_envelope": (
                None
                if row["dispatched_envelope_jcs"] is None
                else loads_strict(bytes(row["dispatched_envelope_jcs"]), reject_noncanonical=True)
            ),
            "dispatched_evidence": (
                None
                if row["dispatched_evidence_json"] is None
                else loads_strict(bytes(row["dispatched_evidence_json"]), reject_noncanonical=True)
            ),
            "target_kind": row["target_kind"],
            "target_endpoint": row["target_endpoint"],
            "draft_expires_at": row["draft_expires_at"],
            "recorded_epoch": int(row["recorded_epoch"]),
        }

    def get_operation(self, operation_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM operations WHERE operation_id = ?",
                (operation_id,),
            ).fetchone()
            return None if row is None else self._row_to_op(row)

    def list_operations(self, *, stage: str | None = None, limit: int = 50) -> list[dict[str, Any]]:
        with self._lock:
            if stage is not None:
                rows = self._conn.execute(
                    "SELECT * FROM operations WHERE stage = ? ORDER BY rowid DESC LIMIT ?",
                    (stage, limit),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM operations ORDER BY rowid DESC LIMIT ?",
                    (limit,),
                ).fetchall()
            return [self._row_to_op(r) for r in reversed(rows)]

    def reserved_operations_without_envelope(self) -> list[dict[str, Any]]:
        """Every RESERVED operation without signed bytes, the earliest first. Nothing of them was sent."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM operations WHERE stage = 'RESERVED' "
                "AND dispatched_envelope_jcs IS NULL ORDER BY rowid"
            ).fetchall()
            return [self._row_to_op(r) for r in rows]

    def observe_operations_with_envelope(self) -> list[dict[str, Any]]:
        """Every OBSERVE operation with an envelope, the earliest first: own statements and settlements."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM operations WHERE action_kind = 'OBSERVE' "
                "AND dispatched_envelope_jcs IS NOT NULL ORDER BY rowid"
            ).fetchall()
            return [self._row_to_op(r) for r in rows]

    def offer_was_sent_to(self, term_cid: str, account_id: str) -> bool:
        """True if this node signed an offer with these terms for that account."""
        with self._lock:
            return self._conn.execute(
                "SELECT 1 FROM operations WHERE action_kind = 'QUOTE_OFFER' AND term_cid = ? "
                "AND target_endpoint = ? AND dispatched_envelope_jcs IS NOT NULL LIMIT 1",
                (term_cid, account_id),
            ).fetchone() is not None

    def offer_was_accepted_by(self, term_cid: str, account_id: str) -> bool:
        """True if this node sent that account an offer with these terms and the account accepted it."""
        with self._lock:
            accepted = self._conn.execute(
                "SELECT 1 FROM events WHERE kind = 'notice.acceptance' AND term_cid = ? "
                "AND json_extract(verification_json, '$.sender_authority_id') = ? LIMIT 1",
                (term_cid, account_id),
            ).fetchone()
        return accepted is not None and self.offer_was_sent_to(term_cid, account_id)

    def append_operation_history(
        self,
        *,
        operation_id: str,
        from_stage: str | None,
        to_stage: str,
        event_name: str,
        epoch: int,
    ) -> int:
        with self.write_tx():
            cur = self._conn.execute(
                "INSERT INTO operation_history(operation_id, from_stage, to_stage, event_name, recorded_epoch) "
                "VALUES (?, ?, ?, ?, ?)",
                (operation_id, from_stage, to_stage, event_name, epoch),
            )
            return int(cur.lastrowid or 0)

    def get_operation_history(self, operation_id: str) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM operation_history WHERE operation_id = ? ORDER BY seq",
                (operation_id,),
            ).fetchall()
            return [
                {
                    "seq": int(r["seq"]),
                    "operation_id": str(r["operation_id"]),
                    "from_stage": r["from_stage"],
                    "to_stage": str(r["to_stage"]),
                    "event_name": str(r["event_name"]),
                    "recorded_epoch": int(r["recorded_epoch"]),
                }
                for r in rows
            ]

    def append_flow_log(
        self,
        *,
        operation_id: str,
        proposal_id: str,
        action_kind: str,
        decision: str,
        sub_state: str | None,
        reason_codes: Sequence[str],
        stage: str,
        action_intent_digest: str | None,
        term_cid: str | None,
        signer_invoked: bool,
        epoch: int,
    ) -> int:
        with self.write_tx():
            cur = self._conn.execute(
                "INSERT INTO flow_log("
                "operation_id, proposal_id, action_kind, decision, sub_state, reason_codes_json, "
                "stage, action_intent_digest, term_cid, signer_invoked, recorded_epoch) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    operation_id,
                    proposal_id,
                    action_kind,
                    decision,
                    sub_state,
                    json.dumps(list(reason_codes)),
                    stage,
                    action_intent_digest,
                    term_cid,
                    1 if signer_invoked else 0,
                    epoch,
                ),
            )
            return int(cur.lastrowid or 0)

    def list_flow_log(self, *, limit: int = 50) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM flow_log ORDER BY seq DESC LIMIT ?",
                (limit,),
            ).fetchall()
            return [
                {
                    "seq": int(r["seq"]),
                    "operation_id": str(r["operation_id"]),
                    "proposal_id": str(r["proposal_id"]),
                    "action_kind": str(r["action_kind"]),
                    "decision": str(r["decision"]),
                    "sub_state": r["sub_state"],
                    "reason_codes": json.loads(str(r["reason_codes_json"])),
                    "stage": str(r["stage"]),
                    "action_intent_digest": r["action_intent_digest"],
                    "term_cid": r["term_cid"],
                    "signer_invoked": bool(r["signer_invoked"]),
                    "recorded_epoch": int(r["recorded_epoch"]),
                }
                for r in reversed(rows)
            ]

    # -- events (append-only) -------------------------------------------------

    def append_event(
        self,
        *,
        kind: str,
        verification: Mapping[str, Any],
        operation_id: str | None = None,
        episode_id: str | None = None,
        term_cid: str | None = None,
        sealed_id: str | None = None,
        deadline: str | None = None,
        dispute: Mapping[str, Any] | None = None,
        payload: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        with self.write_tx():
            row = self._conn.execute("SELECT COALESCE(MAX(seq), 0) AS m FROM events").fetchone()
            next_seq = int(row["m"]) + 1
            event_id = f"evt-{next_seq}"
            dispute_dict = None if dispute is None else dict(dispute)
            self._conn.execute(
                "INSERT INTO events("
                "seq, event_id, kind, operation_id, episode_id, term_cid, sealed_id, "
                "verification_json, deadline, dispute_json, payload_json) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    next_seq,
                    event_id,
                    kind,
                    operation_id,
                    episode_id,
                    term_cid,
                    sealed_id,
                    json.dumps(dict(verification), sort_keys=True),
                    deadline,
                    None if dispute_dict is None else json.dumps(dispute_dict, sort_keys=True),
                    json.dumps(dict(payload or {}), sort_keys=True),
                ),
            )
            return {
                "seq": str(next_seq),
                "event_id": event_id,
                "kind": kind,
                "operation_id": operation_id,
                "episode_id": episode_id,
                "term_cid": term_cid,
                "sealed_id": sealed_id,
                "verification": dict(verification),
                "deadline": deadline,
                "dispute": dispute_dict,
                "payload": dict(payload or {}),
            }

    def list_events(
        self,
        *,
        after_seq: int = 0,
        limit: int = 50,
        kinds: Sequence[str] | None = None,
    ) -> tuple[list[dict[str, Any]], int, bool]:
        with self._lock:
            params: list[Any] = [after_seq]
            where = "seq > ?"
            if kinds:
                placeholders = ",".join("?" for _ in kinds)
                where += f" AND kind IN ({placeholders})"
                params.extend(kinds)
            params.append(limit + 1)
            rows = self._conn.execute(
                f"SELECT * FROM events WHERE {where} ORDER BY seq ASC LIMIT ?",
                params,
            ).fetchall()
            has_more = len(rows) > limit
            page_rows = rows[:limit]
            items = [
                {
                    "seq": str(r["seq"]),
                    "event_id": str(r["event_id"]),
                    "kind": str(r["kind"]),
                    "operation_id": r["operation_id"],
                    "episode_id": r["episode_id"],
                    "term_cid": r["term_cid"],
                    "sealed_id": r["sealed_id"],
                    "verification": json.loads(str(r["verification_json"])),
                    "deadline": r["deadline"],
                    "dispute": (
                        None if r["dispute_json"] is None else json.loads(str(r["dispute_json"]))
                    ),
                    "payload": json.loads(str(r["payload_json"])),
                }
                for r in page_rows
            ]
            last_seq = int(page_rows[-1]["seq"]) if page_rows else after_seq
            return items, last_seq, has_more

    # -- border nonces & notifications ----------------------------------------

    def nonce_seen(self, signer_key_id: str, nonce: str, *, table: str = "border_nonces") -> bool:
        if table not in _NONCE_TABLES:
            raise ValueError(f"unsupported nonce table: {table!r}")
        with self._lock:
            row = self._conn.execute(
                f"SELECT 1 FROM {table} WHERE signer_key_id = ? AND nonce = ?",
                (signer_key_id, nonce),
            ).fetchone()
            return row is not None

    def nonce_remember(
        self,
        signer_key_id: str,
        nonce: str,
        expires_at: int = 0,
        *,
        table: str = "border_nonces",
    ) -> bool:
        if table not in _NONCE_TABLES:
            raise ValueError(f"unsupported nonce table: {table!r}")
        with self.write_tx():
            row = self._conn.execute(
                f"SELECT 1 FROM {table} WHERE signer_key_id = ? AND nonce = ?",
                (signer_key_id, nonce),
            ).fetchone()
            if row is not None:
                return False
            self._conn.execute(
                f"INSERT INTO {table}(signer_key_id, nonce, expires_at) VALUES (?, ?, ?)",
                (signer_key_id, nonce, expires_at),
            )
            return True

    def append_border_notification(
        self,
        *,
        operation_id: str | None,
        envelope_type: str,
        envelope: Mapping[str, Any],
    ) -> dict[str, Any]:
        with self.write_tx():
            row = self._conn.execute("SELECT COALESCE(MAX(seq), 0) AS m FROM border_notifications").fetchone()
            next_seq = int(row["m"]) + 1
            notif_id = f"notif-{next_seq}"
            self._conn.execute(
                "INSERT INTO border_notifications(seq, notification_id, operation_id, envelope_type, envelope_jcs) "
                "VALUES (?, ?, ?, ?, ?)",
                (next_seq, notif_id, operation_id, envelope_type, dumps(dict(envelope))),
            )
            return {
                "seq": str(next_seq),
                "notification_id": notif_id,
                "operation_id": operation_id,
                "envelope_type": envelope_type,
                "envelope": dict(envelope),
            }

    def list_border_notifications(
        self,
        *,
        after_seq: int = 0,
        limit: int = 50,
    ) -> tuple[list[dict[str, Any]], int, bool]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM border_notifications WHERE seq > ? ORDER BY seq ASC LIMIT ?",
                (after_seq, limit + 1),
            ).fetchall()
            has_more = len(rows) > limit
            page = rows[:limit]
            items = [
                {
                    "seq": str(r["seq"]),
                    "notification_id": str(r["notification_id"]),
                    "operation_id": r["operation_id"],
                    "envelope_type": str(r["envelope_type"]),
                    "envelope": loads_strict(bytes(r["envelope_jcs"]), reject_noncanonical=True),
                }
                for r in page
            ]
            last_seq = int(page[-1]["seq"]) if page else after_seq
            return items, last_seq, has_more

    # -- budgets (backing wwaa_core.broker.BudgetLedger) ----------------------

    def load_budget_ledger(self, principal_id: str) -> BudgetLedger:
        with self._lock:
            spent_rows = self._conn.execute("SELECT * FROM budget_spent").fetchall()
            spent_items: list[tuple[BudgetKey, int]] = []
            confirmed_ids: set[str] = set()
            confirmed_term_cids: set[tuple[BudgetKey, str]] = set()
            for r in spent_rows:
                key = BudgetKey(
                    principal_id=principal_id,
                    budget_authority_id=str(r["budget_authority_id"]),
                    asset_id=str(r["asset_id"]),
                )
                spent_items.append((key, int(str(r["spent_amount"]))))
                confirmed_ids.update(json.loads(str(r["confirmed_ids_json"])))
                for tc in json.loads(str(r["confirmed_term_cids_json"])):
                    confirmed_term_cids.add((key, str(tc)))

            res_rows = self._conn.execute(
                "SELECT * FROM budget_reservations WHERE active = 1 ORDER BY reservation_id"
            ).fetchall()
            reservations: list[tuple[str, BudgetReservation]] = []
            for r in res_rows:
                res_id = str(r["reservation_id"])
                if res_id in confirmed_ids:
                    continue
                res = BudgetReservation(
                    reservation_id=res_id,
                    key=BudgetKey(
                        principal_id=principal_id,
                        budget_authority_id=str(r["budget_authority_id"]),
                        asset_id=str(r["asset_id"]),
                    ),
                    operation_id=str(r["operation_id"]),
                    amount=int(str(r["amount"])),
                    fee_amount=int(str(r["fee_amount"])),
                    term_cid=None if r["term_cid"] is None else str(r["term_cid"]),
                )
                reservations.append((res_id, res))
            return BudgetLedger(
                spent=tuple(spent_items),
                reservations=tuple(reservations),
                confirmed_ids=frozenset(confirmed_ids),
                confirmed_term_cids=frozenset(confirmed_term_cids),
            )

    def save_budget_ledger(self, ledger: BudgetLedger) -> None:
        """Replace the whole budget record. The caller loads, changes and saves it in one ``write_tx()``.

        Every reservation that is not in ``ledger`` ends here. If the caller had loaded the record
        before its transaction, a reservation that another thread made since then would be lost.
        """
        with self._lock:
            if not self._conn.in_transaction:
                raise RuntimeError("load, change and save the budget in one write_tx()")
            # Map confirmed ids and confirmed term_cids onto spent keys for reload completeness.
            confirmed_list = sorted(ledger.confirmed_ids)
            confirmed_by_key: dict[tuple[str, str], list[str]] = {}
            for bkey, tc in ledger.confirmed_term_cids:
                confirmed_by_key.setdefault((bkey.budget_authority_id, bkey.asset_id), []).append(tc)
            for key, amount in ledger.spent:
                tc_list = sorted(confirmed_by_key.get((key.budget_authority_id, key.asset_id), []))
                self._conn.execute(
                    "INSERT INTO budget_spent("
                    "budget_authority_id, asset_id, spent_amount, confirmed_ids_json, confirmed_term_cids_json) "
                    "VALUES (?, ?, ?, ?, ?) "
                    "ON CONFLICT(budget_authority_id, asset_id) DO UPDATE SET "
                    "spent_amount = excluded.spent_amount, "
                    "confirmed_ids_json = excluded.confirmed_ids_json, "
                    "confirmed_term_cids_json = excluded.confirmed_term_cids_json",
                    (
                        key.budget_authority_id,
                        key.asset_id,
                        str(amount),
                        json.dumps(confirmed_list),
                        json.dumps(tc_list),
                    ),
                )
            active_ids = {res_id for res_id, _ in ledger.reservations}
            existing_rows = self._conn.execute("SELECT reservation_id FROM budget_reservations").fetchall()
            for row in existing_rows:
                rid = str(row["reservation_id"])
                if rid not in active_ids:
                    self._conn.execute(
                        "UPDATE budget_reservations SET active = 0 WHERE reservation_id = ?",
                        (rid,),
                    )
            for res_id, res in ledger.reservations:
                self._conn.execute(
                    "INSERT INTO budget_reservations("
                    "reservation_id, budget_authority_id, asset_id, operation_id, amount, fee_amount, term_cid, active) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, 1) "
                    "ON CONFLICT(reservation_id) DO UPDATE SET budget_authority_id = excluded.budget_authority_id, "
                    "asset_id = excluded.asset_id, operation_id = excluded.operation_id, amount = excluded.amount, "
                    "fee_amount = excluded.fee_amount, term_cid = excluded.term_cid, active = 1",
                    (
                        res_id,
                        res.key.budget_authority_id,
                        res.key.asset_id,
                        res.operation_id,
                        str(res.amount),
                        str(res.fee_amount),
                        res.term_cid,
                    ),
                )

    # -- boms, promotions, sealed, observations, quotes, adverts, holds -------

    def save_bom(
        self,
        *,
        bom_revision_digest: str,
        bom_record: Mapping[str, Any],
        api_view: Mapping[str, Any],
        epoch: int,
    ) -> None:
        with self.write_tx():
            self._conn.execute(
                "INSERT OR IGNORE INTO boms(bom_revision_digest, bom_jcs, api_view_json, recorded_epoch) "
                "VALUES (?, ?, ?, ?)",
                (
                    bom_revision_digest,
                    dumps(dict(bom_record)),
                    json.dumps(dict(api_view), sort_keys=True),
                    epoch,
                ),
            )

    def get_bom(self, bom_revision_digest: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM boms WHERE bom_revision_digest = ?",
                (bom_revision_digest,),
            ).fetchone()
            if row is None:
                return None
            return {
                "bom_revision_digest": str(row["bom_revision_digest"]),
                "bom_record": loads_strict(bytes(row["bom_jcs"]), reject_noncanonical=True),
                "api_view": json.loads(str(row["api_view_json"])),
                "recorded_epoch": int(row["recorded_epoch"]),
            }

    def list_boms(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM boms ORDER BY rowid").fetchall()
            return [
                {
                    "bom_revision_digest": str(r["bom_revision_digest"]),
                    "bom_record": loads_strict(bytes(r["bom_jcs"]), reject_noncanonical=True),
                    "api_view": json.loads(str(r["api_view_json"])),
                    "recorded_epoch": int(r["recorded_epoch"]),
                }
                for r in rows
            ]

    def save_promotion_proposal(self, prop: Mapping[str, Any]) -> None:
        with self.write_tx():
            self._conn.execute(
                "INSERT OR REPLACE INTO promotion_proposals("
                "proposal_id, source_revision_digest, target_object_id, target_spine_class, "
                "expected_head_digest, bom_revision_digest, status, approval_request_digest, "
                "reason_codes_json, recorded_epoch) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    prop["proposal_id"],
                    prop["source_revision_digest"],
                    prop["target_object_id"],
                    prop["target_spine_class"],
                    prop.get("expected_head_digest"),
                    prop.get("bom_revision_digest"),
                    prop["status"],
                    prop.get("approval_request_digest"),
                    json.dumps(list(prop.get("reason_codes", []))),
                    int(prop["recorded_epoch"]),
                ),
            )

    def get_promotion_proposal(self, proposal_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM promotion_proposals WHERE proposal_id = ?",
                (proposal_id,),
            ).fetchone()
            if row is None:
                return None
            return {
                "proposal_id": str(row["proposal_id"]),
                "source_revision_digest": str(row["source_revision_digest"]),
                "target_object_id": str(row["target_object_id"]),
                "target_spine_class": str(row["target_spine_class"]),
                "expected_head_digest": row["expected_head_digest"],
                "bom_revision_digest": row["bom_revision_digest"],
                "status": str(row["status"]),
                "approval_request_digest": row["approval_request_digest"],
                "reason_codes": json.loads(str(row["reason_codes_json"])),
                "recorded_epoch": int(row["recorded_epoch"]),
            }

    def find_promotion_by_approval(self, approval_request_digest: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT proposal_id FROM promotion_proposals WHERE approval_request_digest = ?",
                (approval_request_digest,),
            ).fetchone()
            return None if row is None else self.get_promotion_proposal(str(row["proposal_id"]))

    def save_sealed_delivery(
        self,
        *,
        sealed_id: str,
        operation_id: str,
        term_cid: str,
        sender_authority_id: str,
        recipient_authority_id: str,
        episode_digest: str,
        envelope: Mapping[str, Any],
        epoch: int,
    ) -> None:
        """Persist ciphertext-only sealed delivery envelope. Plaintext is never stored."""
        with self.write_tx():
            self._conn.execute(
                "INSERT OR IGNORE INTO sealed_deliveries("
                "sealed_id, operation_id, term_cid, sender_authority_id, recipient_authority_id, "
                "episode_digest, envelope_jcs, opened, recorded_epoch) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?)",
                (
                    sealed_id,
                    operation_id,
                    term_cid,
                    sender_authority_id,
                    recipient_authority_id,
                    episode_digest,
                    dumps(dict(envelope)),
                    epoch,
                ),
            )

    def get_sealed_delivery(self, sealed_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM sealed_deliveries WHERE sealed_id = ?",
                (sealed_id,),
            ).fetchone()
            if row is None:
                return None
            return {
                "sealed_id": str(row["sealed_id"]),
                "operation_id": str(row["operation_id"]),
                "term_cid": str(row["term_cid"]),
                "sender_authority_id": str(row["sender_authority_id"]),
                "recipient_authority_id": str(row["recipient_authority_id"]),
                "episode_digest": str(row["episode_digest"]),
                "envelope": loads_strict(bytes(row["envelope_jcs"]), reject_noncanonical=True),
                "opened": bool(row["opened"]),
                "recorded_epoch": int(row["recorded_epoch"]),
            }

    def mark_sealed_opened(self, sealed_id: str) -> None:
        with self.write_tx():
            self._conn.execute(
                "UPDATE sealed_deliveries SET opened = 1 WHERE sealed_id = ?",
                (sealed_id,),
            )

    def save_quote(
        self,
        *,
        quote_digest: str,
        term_cid: str,
        issuer_account_id: str,
        quote_payload: Mapping[str, Any],
        episode_digest: str | None,
        epoch: int,
    ) -> None:
        with self.write_tx():
            self._conn.execute(
                "INSERT OR REPLACE INTO quotes("
                "quote_digest, term_cid, issuer_account_id, quote_jcs, episode_digest, recorded_epoch) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (
                    quote_digest,
                    term_cid,
                    issuer_account_id,
                    dumps(dict(quote_payload)),
                    episode_digest,
                    epoch,
                ),
            )

    def get_quote_for_terms(self, term_cid: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM quotes WHERE term_cid = ? ORDER BY rowid DESC LIMIT 1",
                (term_cid,),
            ).fetchone()
            if row is None:
                return None
            return {
                "quote_digest": str(row["quote_digest"]),
                "term_cid": str(row["term_cid"]),
                "issuer_account_id": str(row["issuer_account_id"]),
                "quote": loads_strict(bytes(row["quote_jcs"]), reject_noncanonical=True),
                "episode_digest": row["episode_digest"],
                "recorded_epoch": int(row["recorded_epoch"]),
            }

    def find_quote_by_digest(self, quote_digest: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM quotes WHERE quote_digest = ?",
                (quote_digest,),
            ).fetchone()
            if row is None:
                return None
            return {
                "quote_digest": str(row["quote_digest"]),
                "term_cid": str(row["term_cid"]),
                "issuer_account_id": str(row["issuer_account_id"]),
                "quote": loads_strict(bytes(row["quote_jcs"]), reject_noncanonical=True),
                "episode_digest": row["episode_digest"],
                "recorded_epoch": int(row["recorded_epoch"]),
            }

    def list_quotes_for_terms(self, term_cid: str) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM quotes WHERE term_cid = ? ORDER BY rowid DESC",
                (term_cid,),
            ).fetchall()
            return [
                {
                    "quote_digest": str(r["quote_digest"]),
                    "term_cid": str(r["term_cid"]),
                    "issuer_account_id": str(r["issuer_account_id"]),
                    "quote": loads_strict(bytes(r["quote_jcs"]), reject_noncanonical=True),
                    "episode_digest": r["episode_digest"],
                    "recorded_epoch": int(r["recorded_epoch"]),
                }
                for r in rows
            ]

    def save_advert(
        self,
        *,
        advert_id: str,
        term_cid: str | None,
        issuer_account_id: str,
        advert_payload: Mapping[str, Any],
        episode_digest: str | None,
        epoch: int,
    ) -> None:
        with self.write_tx():
            self._conn.execute(
                "INSERT OR REPLACE INTO adverts("
                "advert_id, term_cid, issuer_account_id, advert_jcs, episode_digest, recorded_epoch) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (
                    advert_id,
                    term_cid,
                    issuer_account_id,
                    dumps(dict(advert_payload)),
                    episode_digest,
                    epoch,
                ),
            )

    def list_adverts(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM adverts ORDER BY rowid").fetchall()
            return [
                {
                    "advert_id": str(r["advert_id"]),
                    "term_cid": r["term_cid"],
                    "issuer_account_id": str(r["issuer_account_id"]),
                    "advert": loads_strict(bytes(r["advert_jcs"]), reject_noncanonical=True),
                    "episode_digest": r["episode_digest"],
                    "recorded_epoch": int(r["recorded_epoch"]),
                }
                for r in rows
            ]

    def upsert_observation(
        self,
        *,
        obs_key: str,
        term_cid: str,
        slot: str,
        statement: Mapping[str, Any],
        statement_digest: str,
        signatures: Sequence[Mapping[str, Any]],
        settled: bool,
        epoch: int,
    ) -> None:
        with self.write_tx():
            self._conn.execute(
                "INSERT OR REPLACE INTO observations("
                "obs_key, term_cid, slot, statement_jcs, statement_digest, signatures_json, settled, recorded_epoch) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    obs_key,
                    term_cid,
                    slot,
                    dumps(dict(statement)),
                    statement_digest,
                    json.dumps([dict(s) for s in signatures], sort_keys=True),
                    1 if settled else 0,
                    epoch,
                ),
            )

    def unsettled_cosigned_observation_keys(self) -> list[str]:
        """Name every observation that has two signatures or more and is not settled."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT obs_key FROM observations "
                "WHERE settled = 0 AND json_array_length(signatures_json) >= 2 ORDER BY rowid"
            ).fetchall()
            return [str(row["obs_key"]) for row in rows]

    def get_observation(self, obs_key: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM observations WHERE obs_key = ?",
                (obs_key,),
            ).fetchone()
            if row is None:
                return None
            return {
                "obs_key": str(row["obs_key"]),
                "term_cid": str(row["term_cid"]),
                "slot": str(row["slot"]),
                "statement": loads_strict(bytes(row["statement_jcs"]), reject_noncanonical=True),
                "statement_digest": str(row["statement_digest"]),
                "signatures": json.loads(str(row["signatures_json"])),
                "settled": bool(row["settled"]),
                "recorded_epoch": int(row["recorded_epoch"]),
            }

    def get_known_hold(self, hold_id: str) -> dict[str, Any] | None:
        with self._lock:
            r = self._conn.execute("SELECT * FROM known_holds WHERE hold_id = ?", (hold_id,)).fetchone()
            if r is None:
                return None
            return {
                "hold_id": str(r["hold_id"]),
                "term_cid": str(r["term_cid"]),
                "payer_account_id": str(r["payer_account_id"]),
                "payee_account_id": str(r["payee_account_id"]),
                "asset_id": str(r["asset_id"]),
                "exponent": int(r["exponent"]),
                "principal_amount": str(r["principal_amount"]),
                "carry_amount": str(r["carry_amount"]),
                "locked_amount": str(r["locked_amount"]),
                "max_hold_epochs": str(r["max_hold_epochs"]),
                "release_rule_digest": str(r["release_rule_digest"]),
                "opened_epoch": int(r["opened_epoch"]),
                "settled_at_epoch": (
                    None if r["settled_at_epoch"] is None else int(r["settled_at_epoch"])
                ),
                "state": str(r["state"]),
                "operation_id": r["operation_id"],
                "last_event_state": r["last_event_state"],
            }

    def upsert_known_hold(self, hold: Mapping[str, Any]) -> None:
        with self.write_tx():
            self._conn.execute(
                "INSERT OR REPLACE INTO known_holds("
                "hold_id, term_cid, payer_account_id, payee_account_id, asset_id, exponent, "
                "principal_amount, carry_amount, locked_amount, max_hold_epochs, release_rule_digest, "
                "opened_epoch, settled_at_epoch, state, operation_id, last_event_state) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    hold["hold_id"],
                    hold["term_cid"],
                    hold["payer_account_id"],
                    hold["payee_account_id"],
                    hold["asset_id"],
                    int(hold["exponent"]),
                    hold["principal_amount"],
                    hold["carry_amount"],
                    hold["locked_amount"],
                    hold["max_hold_epochs"],
                    hold["release_rule_digest"],
                    int(hold["opened_epoch"]),
                    hold.get("settled_at_epoch"),
                    hold["state"],
                    hold.get("operation_id"),
                    hold.get("last_event_state"),
                ),
            )

    def list_known_holds(self, *, term_cid: str | None = None) -> list[dict[str, Any]]:
        with self._lock:
            if term_cid is not None:
                rows = self._conn.execute(
                    "SELECT * FROM known_holds WHERE term_cid = ? ORDER BY rowid",
                    (term_cid,),
                ).fetchall()
            else:
                rows = self._conn.execute("SELECT * FROM known_holds ORDER BY rowid").fetchall()
            return [
                {
                    "hold_id": str(r["hold_id"]),
                    "term_cid": str(r["term_cid"]),
                    "payer_account_id": str(r["payer_account_id"]),
                    "payee_account_id": str(r["payee_account_id"]),
                    "asset_id": str(r["asset_id"]),
                    "exponent": int(r["exponent"]),
                    "principal_amount": str(r["principal_amount"]),
                    "carry_amount": str(r["carry_amount"]),
                    "locked_amount": str(r["locked_amount"]),
                    "max_hold_epochs": str(r["max_hold_epochs"]),
                    "release_rule_digest": str(r["release_rule_digest"]),
                    "opened_epoch": int(r["opened_epoch"]),
                    "settled_at_epoch": (
                        None if r["settled_at_epoch"] is None else int(r["settled_at_epoch"])
                    ),
                    "state": str(r["state"]),
                    "operation_id": r["operation_id"],
                    "last_event_state": r["last_event_state"],
                }
                for r in rows
            ]

    # -- demo hook audit log (append-only) ------------------------------------

    def append_hook_log(
        self,
        *,
        hook_kind: str,
        active: bool,
        reason: str | None,
        epoch: int,
    ) -> dict[str, Any]:
        with self.write_tx():
            cur = self._conn.execute(
                "INSERT INTO hook_log(hook_kind, active, reason, recorded_epoch) VALUES (?, ?, ?, ?)",
                (hook_kind, 1 if active else 0, reason, epoch),
            )
            seq = int(cur.lastrowid or 0)
            return {
                "seq": str(seq),
                "hook_kind": hook_kind,
                "active": active,
                "reason": reason,
                "recorded_epoch": str(epoch),
            }

    def list_hook_log(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM hook_log ORDER BY seq ASC").fetchall()
            return [
                {
                    "seq": str(r["seq"]),
                    "hook_kind": str(r["hook_kind"]),
                    "active": bool(r["active"]),
                    "reason": r["reason"],
                    "recorded_epoch": str(r["recorded_epoch"]),
                }
                for r in rows
            ]

    # -- bundles --------------------------------------------------------------

    def save_bundle(self, bundle: Mapping[str, Any]) -> None:
        with self.write_tx():
            self._conn.execute(
                "INSERT OR REPLACE INTO bundles("
                "bundle_id, direction, status, approval_request_digest, bundle_b64, "
                "import_report_json, verify2_report_json, reason_codes_json, recorded_epoch) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    bundle["bundle_id"],
                    bundle["direction"],
                    bundle["status"],
                    bundle.get("approval_request_digest"),
                    bundle.get("bundle_b64"),
                    None if bundle.get("import_report") is None else json.dumps(bundle["import_report"]),
                    None if bundle.get("verify2_report") is None else json.dumps(bundle["verify2_report"]),
                    json.dumps(list(bundle.get("reason_codes", []))),
                    int(bundle["recorded_epoch"]),
                ),
            )

    def get_bundle(self, bundle_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM bundles WHERE bundle_id = ?",
                (bundle_id,),
            ).fetchone()
            if row is None:
                return None
            return {
                "bundle_id": str(row["bundle_id"]),
                "direction": str(row["direction"]),
                "status": str(row["status"]),
                "approval_request_digest": row["approval_request_digest"],
                "bundle_b64": row["bundle_b64"],
                "import_report": (
                    None if row["import_report_json"] is None else json.loads(str(row["import_report_json"]))
                ),
                "verify2_report": (
                    None if row["verify2_report_json"] is None else json.loads(str(row["verify2_report_json"]))
                ),
                "reason_codes": json.loads(str(row["reason_codes_json"])),
                "recorded_epoch": int(row["recorded_epoch"]),
            }

    def list_bundles(
        self,
        *,
        direction: str | None = None,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        with self._lock:
            if direction is not None:
                rows = self._conn.execute(
                    "SELECT bundle_id FROM bundles WHERE direction = ? ORDER BY rowid DESC LIMIT ?",
                    (direction, limit),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT bundle_id FROM bundles ORDER BY rowid DESC LIMIT ?",
                    (limit,),
                ).fetchall()
            out: list[dict[str, Any]] = []
            for row in rows:
                item = self.get_bundle(str(row["bundle_id"]))
                if item is not None:
                    out.append(item)
            return out

    # -- inbound border operation receipts & consumed observations ------------

    def save_inbound_border_op(
        self,
        *,
        operation_id: str,
        sender_account_id: str,
        envelope_type: str,
        stage: str,
        decision: str,
        reason_codes: Sequence[str],
        episode_digest: str | None,
        epoch: int,
    ) -> None:
        with self.write_tx():
            self._conn.execute(
                "INSERT OR IGNORE INTO inbound_border_ops("
                "operation_id, sender_account_id, envelope_type, stage, decision, "
                "reason_codes_json, episode_digest, recorded_epoch) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    operation_id,
                    sender_account_id,
                    envelope_type,
                    stage,
                    decision,
                    json.dumps(list(reason_codes)),
                    episode_digest,
                    epoch,
                ),
            )

    def get_inbound_border_op(self, operation_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM inbound_border_ops WHERE operation_id = ?",
                (operation_id,),
            ).fetchone()
            if row is None:
                return None
            return {
                "operation_id": str(row["operation_id"]),
                "sender_account_id": str(row["sender_account_id"]),
                "envelope_type": str(row["envelope_type"]),
                "stage": str(row["stage"]),
                "decision": str(row["decision"]),
                "reason_codes": json.loads(str(row["reason_codes_json"])),
                "episode_digest": row["episode_digest"],
                "recorded_epoch": int(row["recorded_epoch"]),
            }

    def is_observation_consumed(self, statement_digest: str) -> bool:
        with self._lock:
            row = self._conn.execute(
                "SELECT 1 FROM consumed_observations WHERE statement_digest = ?",
                (statement_digest,),
            ).fetchone()
            return row is not None

    def mark_observation_consumed(
        self,
        *,
        statement_digest: str,
        hold_id: str,
        term_cid: str,
        slot: str,
        epoch: int,
    ) -> None:
        with self.write_tx():
            self._conn.execute(
                "INSERT OR IGNORE INTO consumed_observations("
                "statement_digest, hold_id, term_cid, slot, recorded_epoch) "
                "VALUES (?, ?, ?, ?, ?)",
                (statement_digest, hold_id, term_cid, slot, epoch),
            )

    # -- royalty policies & allocations ---------------------------------------

    def save_royalty_policy(
        self,
        *,
        royalty_policy_digest: str,
        policy: Mapping[str, Any],
        epoch: int,
    ) -> None:
        with self.write_tx():
            self._conn.execute(
                "INSERT OR IGNORE INTO royalty_policies(royalty_policy_digest, policy_json, recorded_epoch) "
                "VALUES (?, ?, ?)",
                (royalty_policy_digest, json.dumps(dict(policy), sort_keys=True), epoch),
            )

    def get_royalty_policy(self, royalty_policy_digest: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT policy_json FROM royalty_policies WHERE royalty_policy_digest = ?",
                (royalty_policy_digest,),
            ).fetchone()
            return None if row is None else json.loads(str(row["policy_json"]))

    def save_royalty_allocation(
        self,
        *,
        allocation_digest: str,
        allocation: Mapping[str, Any],
        epoch: int,
    ) -> None:
        with self.write_tx():
            self._conn.execute(
                "INSERT OR IGNORE INTO royalty_allocations(allocation_digest, allocation_json, recorded_epoch) "
                "VALUES (?, ?, ?)",
                (allocation_digest, json.dumps(dict(allocation), sort_keys=True), epoch),
            )

    def get_royalty_allocation(self, allocation_digest: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT allocation_json FROM royalty_allocations WHERE allocation_digest = ?",
                (allocation_digest,),
            ).fetchone()
            return None if row is None else json.loads(str(row["allocation_json"]))

    def list_royalty_allocations(self) -> list[dict[str, Any]]:
        """Return all stored royalty allocation rows in insertion order."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT allocation_json FROM royalty_allocations ORDER BY rowid ASC"
            ).fetchall()
            return [json.loads(str(r["allocation_json"])) for r in rows]


__all__ = [
    "IdempotencyConflictError",
    "NodeStore",
    "SQLiteNonceStore",
]

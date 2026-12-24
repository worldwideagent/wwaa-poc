"""Durable SQLite metadata store for the keyless ledger sequencer.

Stores ONLY finalised checkpoints, finalised operation responses, inclusion
proof indices, stream events, demo hook logs, replica metadata, and at most one
frozen ``pending_proposal`` awaiting validator quorum. All read routes query
finalised tables only.
"""

from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass
from pathlib import Path
from typing import Any

_SCHEMA = """
CREATE TABLE IF NOT EXISTS checkpoints (
    sequence INTEGER PRIMARY KEY,
    body_digest TEXT NOT NULL,
    checkpoint_json TEXT NOT NULL,
    proposal_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS operations (
    store_key TEXT PRIMARY KEY,
    account_scope TEXT NOT NULL,
    operation_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    idem_store_key TEXT NOT NULL,
    record_digest_key TEXT,
    body_digest TEXT NOT NULL,
    envelope_digest TEXT NOT NULL,
    status TEXT NOT NULL,
    response_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_operations_op_id ON operations(operation_id);
CREATE INDEX IF NOT EXISTS idx_operations_idem ON operations(idem_store_key);
CREATE INDEX IF NOT EXISTS idx_operations_rec_dig ON operations(record_digest_key);

CREATE TABLE IF NOT EXISTS royalty_allocations (
    use_receipt_digest TEXT PRIMARY KEY,
    allocation_digest TEXT NOT NULL,
    allocation_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS policy_updates (
    idempotency_key TEXT PRIMARY KEY,
    body_digest TEXT NOT NULL,
    response_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS clock_hooks (
    idempotency_key TEXT PRIMARY KEY,
    body_digest TEXT NOT NULL,
    response_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS hooks_log (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    hook_kind TEXT NOT NULL,
    active INTEGER NOT NULL,
    hours INTEGER,
    reason TEXT,
    recorded_epoch TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS journal_index (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    tx_id TEXT NOT NULL UNIQUE,
    tx_digest TEXT NOT NULL,
    leaf_hash TEXT NOT NULL,
    checkpoint_seq INTEGER NOT NULL,
    leaf_index INTEGER NOT NULL,
    recorded_epoch INTEGER NOT NULL,
    op TEXT NOT NULL,
    tx_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_journal_tx_digest ON journal_index(tx_digest);
CREATE INDEX IF NOT EXISTS idx_journal_leaf_hash ON journal_index(leaf_hash);
CREATE INDEX IF NOT EXISTS idx_journal_op ON journal_index(op);

CREATE TABLE IF NOT EXISTS stream_events (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    tx_id TEXT,
    checkpoint_seq INTEGER,
    recorded_epoch TEXT NOT NULL,
    payload_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS pending_proposal (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    sequence INTEGER NOT NULL,
    body_digest TEXT NOT NULL,
    bundle_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS pending_final (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    sequence INTEGER NOT NULL,
    body_digest TEXT NOT NULL,
    payload_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS replica_meta (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    meta_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS halted_state (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    sequence INTEGER NOT NULL,
    body_digest TEXT NOT NULL,
    reason_codes_json TEXT NOT NULL,
    detail TEXT NOT NULL
);
"""


@dataclass(frozen=True, slots=True)
class StoredOpRecord:
    """Persisted operation response for idempotent replay and status queries."""

    store_key: str
    account_scope: str
    operation_id: str
    idempotency_key: str
    body_digest: str
    envelope_digest: str
    status: str
    response: dict[str, Any]


@dataclass(frozen=True, slots=True)
class StoredProofIndex:
    """Location of one finalised transaction leaf inside the cumulative Merkle history."""

    tx_id: str
    tx_digest: str
    leaf_hash: str
    checkpoint_seq: int
    leaf_index: int


@dataclass(frozen=True, slots=True)
class StoredJournalRow:
    """One finalised journal entry indexed for paging."""

    seq: int
    checkpoint_seq: int
    recorded_epoch: int
    op: str
    transaction: dict[str, Any]


@dataclass(frozen=True, slots=True)
class StoredStreamRow:
    """One finalised event on ``GET /ledger/v1/stream``."""

    seq: int
    event_id: str
    event_type: str
    tx_id: str | None
    checkpoint_seq: int | None
    recorded_epoch: str
    payload: dict[str, Any]


@dataclass(frozen=True, slots=True)
class StoredPendingProposal:
    """Frozen unfinalised proposal that must be retried identically at the same height."""

    sequence: int
    body_digest: str
    bundle: dict[str, Any]


class SequencerStore:
    """SQLite persistence layer for sequencer finalised state and pending proposal.

    All threads share its connection, and it has no lock of its own. Once it is
    constructed, ``SequencerService`` uses it, and the journal, only under ``_state_lock``.
    """

    def __init__(self, path: Path | str) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(self.path), isolation_level=None, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA synchronous = FULL")
        self._conn.execute("PRAGMA journal_mode = DELETE")
        self._conn.executescript(_SCHEMA)

    def close(self) -> None:
        self._conn.close()

    # -- Checkpoints ---------------------------------------------------------

    def latest_checkpoint(self) -> tuple[int, str, dict[str, Any]] | None:
        row = self._conn.execute(
            "SELECT sequence, body_digest, checkpoint_json FROM checkpoints ORDER BY sequence DESC LIMIT 1"
        ).fetchone()
        if row is None:
            return None
        return int(row["sequence"]), str(row["body_digest"]), json.loads(row["checkpoint_json"])

    def get_checkpoint(self, sequence: int) -> dict[str, Any] | None:
        row = self._conn.execute(
            "SELECT checkpoint_json FROM checkpoints WHERE sequence = ?",
            (sequence,),
        ).fetchone()
        return None if row is None else json.loads(row["checkpoint_json"])

    def get_proposal_archive(self, sequence: int) -> dict[str, Any] | None:
        row = self._conn.execute(
            "SELECT proposal_json FROM checkpoints WHERE sequence = ?",
            (sequence,),
        ).fetchone()
        return None if row is None else json.loads(row["proposal_json"])

    # -- Pending proposal (exact-retry invariant) ----------------------------

    def get_pending_proposal(self) -> StoredPendingProposal | None:
        row = self._conn.execute(
            "SELECT sequence, body_digest, bundle_json FROM pending_proposal WHERE singleton = 1"
        ).fetchone()
        if row is None:
            return None
        return StoredPendingProposal(
            sequence=int(row["sequence"]),
            body_digest=str(row["body_digest"]),
            bundle=json.loads(row["bundle_json"]),
        )

    def save_pending_proposal(self, sequence: int, body_digest: str, bundle: dict[str, Any]) -> None:
        self._conn.execute("BEGIN IMMEDIATE")
        try:
            self._conn.execute(
                """
                INSERT INTO pending_proposal (singleton, sequence, body_digest, bundle_json)
                VALUES (1, ?, ?, ?)
                ON CONFLICT(singleton) DO UPDATE SET
                    sequence = excluded.sequence,
                    body_digest = excluded.body_digest,
                    bundle_json = excluded.bundle_json
                """,
                (sequence, body_digest, json.dumps(bundle, sort_keys=True)),
            )
            self._conn.execute("COMMIT")
        except Exception:
            self._conn.execute("ROLLBACK")
            raise

    def clear_pending_proposal(self) -> None:
        self._conn.execute("BEGIN IMMEDIATE")
        try:
            self._conn.execute("DELETE FROM pending_proposal WHERE singleton = 1")
            self._conn.execute("DELETE FROM halted_state WHERE singleton = 1")
            self._conn.execute("COMMIT")
        except Exception:
            self._conn.execute("ROLLBACK")
            raise

    # -- Halted state on validator refusal (Ruling 18 R6) --------------------

    def get_halted_state(self) -> dict[str, Any] | None:
        row = self._conn.execute(
            "SELECT sequence, body_digest, reason_codes_json, detail "
            "FROM halted_state WHERE singleton = 1"
        ).fetchone()
        if row is None:
            return None
        return {
            "sequence": int(row["sequence"]),
            "body_digest": str(row["body_digest"]),
            "reason_codes": list(json.loads(row["reason_codes_json"])),
            "detail": str(row["detail"]),
        }

    def save_halted_state(
        self,
        *,
        sequence: int,
        body_digest: str,
        reason_codes: list[str],
        detail: str,
    ) -> None:
        self._conn.execute("BEGIN IMMEDIATE")
        try:
            self._conn.execute(
                """
                INSERT INTO halted_state (singleton, sequence, body_digest, reason_codes_json, detail)
                VALUES (1, ?, ?, ?, ?)
                ON CONFLICT(singleton) DO UPDATE SET
                    sequence = excluded.sequence,
                    body_digest = excluded.body_digest,
                    reason_codes_json = excluded.reason_codes_json,
                    detail = excluded.detail
                """,
                (sequence, body_digest, json.dumps(reason_codes), detail),
            )
            self._conn.execute("COMMIT")
        except Exception:
            self._conn.execute("ROLLBACK")
            raise

    def clear_halted_state(self) -> None:
        self._conn.execute("BEGIN IMMEDIATE")
        try:
            self._conn.execute("DELETE FROM halted_state WHERE singleton = 1")
            self._conn.execute("COMMIT")
        except Exception:
            self._conn.execute("ROLLBACK")
            raise

    # -- Pending final write-ahead intent ------------------------------------

    def stage_pending_final(
        self,
        *,
        sequence: int,
        body_digest: str,
        payload: dict[str, Any],
    ) -> None:
        """Persist the finalised block commit payload before backing up ``sequencer.sqlite3``."""
        self._conn.execute("BEGIN IMMEDIATE")
        try:
            self._conn.execute(
                """
                INSERT INTO pending_final (singleton, sequence, body_digest, payload_json)
                VALUES (1, ?, ?, ?)
                ON CONFLICT(singleton) DO UPDATE SET
                    sequence = excluded.sequence,
                    body_digest = excluded.body_digest,
                    payload_json = excluded.payload_json
                """,
                (sequence, body_digest, json.dumps(payload, sort_keys=True)),
            )
            self._conn.execute("COMMIT")
        except Exception:
            self._conn.execute("ROLLBACK")
            raise

    def get_pending_final(self) -> dict[str, Any] | None:
        row = self._conn.execute(
            "SELECT sequence, body_digest, payload_json FROM pending_final WHERE singleton = 1"
        ).fetchone()
        if row is None:
            return None
        return {
            "sequence": int(row["sequence"]),
            "body_digest": str(row["body_digest"]),
            "payload": json.loads(row["payload_json"]),
        }

    def clear_pending_final(self) -> None:
        self._conn.execute("BEGIN IMMEDIATE")
        try:
            self._conn.execute("DELETE FROM pending_final WHERE singleton = 1")
            self._conn.execute("COMMIT")
        except Exception:
            self._conn.execute("ROLLBACK")
            raise

    # -- Finalised block atomic commit ---------------------------------------

    def commit_finalized_block(
        self,
        *,
        sequence: int,
        body_digest: str,
        checkpoint_dict: dict[str, Any],
        proposal_dict: dict[str, Any],
        meta_dict: dict[str, Any],
        journal_rows: list[dict[str, Any]],
        op_records: list[dict[str, Any]],
        policy_records: list[tuple[str, str, dict[str, Any]]],
        clock_records: list[tuple[str, str, dict[str, Any]]],
        hook_entries: list[dict[str, Any]],
        stream_events: list[dict[str, Any]],
    ) -> list[int]:
        """Atomically persist all finalised outputs of one quorum-signed block."""
        self._conn.execute("BEGIN IMMEDIATE")
        try:
            self._conn.execute(
                """
                INSERT INTO checkpoints (sequence, body_digest, checkpoint_json, proposal_json)
                VALUES (?, ?, ?, ?)
                """,
                (
                    sequence,
                    body_digest,
                    json.dumps(checkpoint_dict, sort_keys=True),
                    json.dumps(proposal_dict, sort_keys=True),
                ),
            )
            for row in journal_rows:
                self._conn.execute(
                    """
                    INSERT INTO journal_index (
                        tx_id, tx_digest, leaf_hash, checkpoint_seq, leaf_index,
                        recorded_epoch, op, tx_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        row["tx_id"],
                        row["tx_digest"],
                        row["leaf_hash"],
                        sequence,
                        row["leaf_index"],
                        row["recorded_epoch"],
                        row["op"],
                        json.dumps(row["tx"], sort_keys=True),
                    ),
                )
            for op_rec in op_records:
                allocation = op_rec.get("allocation")
                if allocation is not None:
                    self._conn.execute(
                        "INSERT INTO royalty_allocations VALUES (?, ?, ?)",
                        (
                            allocation["use_receipt_digest"],
                            op_rec["response"]["receipt"]["allocation_digest"],
                            json.dumps(allocation, sort_keys=True),
                        ),
                    )
                self._conn.execute(
                    """
                    INSERT OR REPLACE INTO operations (
                        store_key, account_scope, operation_id, idempotency_key,
                        idem_store_key, record_digest_key, body_digest, envelope_digest,
                        status, response_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        op_rec["store_key"],
                        op_rec["account_scope"],
                        op_rec["operation_id"],
                        op_rec["idempotency_key"],
                        op_rec["idem_store_key"],
                        op_rec.get("record_digest_key"),
                        op_rec["body_digest"],
                        op_rec["envelope_digest"],
                        op_rec["status"],
                        json.dumps(op_rec["response"], sort_keys=True),
                    ),
                )
            for idem_key, req_digest, resp_dict in policy_records:
                self._conn.execute(
                    """
                    INSERT OR REPLACE INTO policy_updates (
                        idempotency_key, body_digest, response_json
                    ) VALUES (?, ?, ?)
                    """,
                    (idem_key, req_digest, json.dumps(resp_dict, sort_keys=True)),
                )
            hook_seqs: list[int] = []
            for entry in hook_entries:
                cur = self._conn.execute(
                    """
                    INSERT INTO hooks_log (hook_kind, active, hours, reason, recorded_epoch)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (
                        entry["hook_kind"],
                        1 if entry.get("active", True) else 0,
                        entry.get("hours"),
                        entry.get("reason"),
                        entry["recorded_epoch"],
                    ),
                )
                assert cur.lastrowid is not None
                hook_seqs.append(int(cur.lastrowid))
            for idx, (idem_key, req_digest, resp_dict) in enumerate(clock_records):
                patched = dict(resp_dict)
                if idx < len(hook_seqs):
                    patched["recorded_seq"] = str(hook_seqs[idx])
                self._conn.execute(
                    """
                    INSERT OR REPLACE INTO clock_hooks (
                        idempotency_key, body_digest, response_json
                    ) VALUES (?, ?, ?)
                    """,
                    (idem_key, req_digest, json.dumps(patched, sort_keys=True)),
                )
            for ev in stream_events:
                self._conn.execute(
                    """
                    INSERT INTO stream_events (
                        event_id, event_type, tx_id, checkpoint_seq, recorded_epoch, payload_json
                    ) VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (
                        ev["event_id"],
                        ev["event_type"],
                        ev.get("tx_id"),
                        ev.get("checkpoint_seq"),
                        ev["recorded_epoch"],
                        json.dumps(ev.get("payload", {}), sort_keys=True),
                    ),
                )
            self._conn.execute(
                """
                INSERT INTO replica_meta (singleton, meta_json) VALUES (1, ?)
                ON CONFLICT(singleton) DO UPDATE SET meta_json = excluded.meta_json
                """,
                (json.dumps(meta_dict, sort_keys=True),),
            )
            self._conn.execute("DELETE FROM pending_final WHERE singleton = 1")
            self._conn.execute("DELETE FROM pending_proposal WHERE singleton = 1")
            self._conn.execute("DELETE FROM halted_state WHERE singleton = 1")
            self._conn.execute("COMMIT")
            return hook_seqs
        except Exception:
            self._conn.execute("ROLLBACK")
            raise

    # -- Metadata & non-block operation records ------------------------------

    def get_royalty_allocation(self, use_receipt_digest: str) -> tuple[str, dict[str, Any]] | None:
        row = self._conn.execute(
            "SELECT allocation_digest, allocation_json FROM royalty_allocations WHERE use_receipt_digest=?",
            (use_receipt_digest,),
        ).fetchone()
        return (row[0], json.loads(row[1])) if row is not None else None

    def load_metadata(self) -> dict[str, Any] | None:
        row = self._conn.execute("SELECT meta_json FROM replica_meta WHERE singleton = 1").fetchone()
        return None if row is None else json.loads(row["meta_json"])

    def save_metadata(self, meta_dict: dict[str, Any]) -> None:
        self._conn.execute("BEGIN IMMEDIATE")
        try:
            self._conn.execute(
                """
                INSERT INTO replica_meta (singleton, meta_json) VALUES (1, ?)
                ON CONFLICT(singleton) DO UPDATE SET meta_json = excluded.meta_json
                """,
                (json.dumps(meta_dict, sort_keys=True),),
            )
            self._conn.execute("COMMIT")
        except Exception:
            self._conn.execute("ROLLBACK")
            raise

    def record_operation(
        self,
        *,
        store_key: str,
        account_scope: str,
        operation_id: str,
        idempotency_key: str,
        idem_store_key: str,
        record_digest_key: str | None,
        body_digest: str,
        envelope_digest: str,
        status: str,
        response: dict[str, Any],
    ) -> None:
        self._conn.execute("BEGIN IMMEDIATE")
        try:
            self._conn.execute(
                """
                INSERT OR REPLACE INTO operations (
                    store_key, account_scope, operation_id, idempotency_key,
                    idem_store_key, record_digest_key, body_digest, envelope_digest,
                    status, response_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    store_key,
                    account_scope,
                    operation_id,
                    idempotency_key,
                    idem_store_key,
                    record_digest_key,
                    body_digest,
                    envelope_digest,
                    status,
                    json.dumps(response, sort_keys=True),
                ),
            )
            self._conn.execute("COMMIT")
        except Exception:
            self._conn.execute("ROLLBACK")
            raise

    @staticmethod
    def _row_to_op(row: sqlite3.Row) -> StoredOpRecord:
        return StoredOpRecord(
            store_key=str(row["store_key"]),
            account_scope=str(row["account_scope"]),
            operation_id=str(row["operation_id"]),
            idempotency_key=str(row["idempotency_key"]),
            body_digest=str(row["body_digest"]),
            envelope_digest=str(row["envelope_digest"]),
            status=str(row["status"]),
            response=json.loads(row["response_json"]),
        )

    def get_operation_by_store_key(self, store_key: str) -> StoredOpRecord | None:
        row = self._conn.execute(
            "SELECT store_key, account_scope, operation_id, idempotency_key, "
            "body_digest, envelope_digest, status, response_json "
            "FROM operations WHERE store_key = ?",
            (store_key,),
        ).fetchone()
        return None if row is None else self._row_to_op(row)

    def get_operation_by_idem_key(self, idem_store_key: str) -> StoredOpRecord | None:
        row = self._conn.execute(
            "SELECT store_key, account_scope, operation_id, idempotency_key, "
            "body_digest, envelope_digest, status, response_json "
            "FROM operations WHERE idem_store_key = ? LIMIT 1",
            (idem_store_key,),
        ).fetchone()
        return None if row is None else self._row_to_op(row)

    def get_operation_by_record_digest_key(self, record_digest_key: str) -> StoredOpRecord | None:
        row = self._conn.execute(
            "SELECT store_key, account_scope, operation_id, idempotency_key, "
            "body_digest, envelope_digest, status, response_json "
            "FROM operations WHERE record_digest_key = ? LIMIT 1",
            (record_digest_key,),
        ).fetchone()
        return None if row is None else self._row_to_op(row)

    def get_operation_by_scope_and_op_id(
        self, account_scope: str, operation_id: str
    ) -> StoredOpRecord | None:
        row = self._conn.execute(
            "SELECT store_key, account_scope, operation_id, idempotency_key, "
            "body_digest, envelope_digest, status, response_json "
            "FROM operations WHERE account_scope = ? AND operation_id = ? LIMIT 1",
            (account_scope, operation_id),
        ).fetchone()
        return None if row is None else self._row_to_op(row)

    def get_operations_by_id(self, operation_id: str) -> list[StoredOpRecord]:
        rows = self._conn.execute(
            "SELECT store_key, account_scope, operation_id, idempotency_key, "
            "body_digest, envelope_digest, status, response_json "
            "FROM operations WHERE operation_id = ? ORDER BY rowid ASC",
            (operation_id,),
        ).fetchall()
        return [self._row_to_op(row) for row in rows]

    def get_operation(self, operation_id: str) -> StoredOpRecord | None:
        row = self._conn.execute(
            "SELECT store_key, account_scope, operation_id, idempotency_key, "
            "body_digest, envelope_digest, status, response_json "
            "FROM operations WHERE operation_id = ? ORDER BY rowid DESC LIMIT 1",
            (operation_id,),
        ).fetchone()
        return None if row is None else self._row_to_op(row)

    def get_policy_update(self, idempotency_key: str) -> tuple[str, dict[str, Any]] | None:
        row = self._conn.execute(
            "SELECT body_digest, response_json FROM policy_updates WHERE idempotency_key = ?",
            (idempotency_key,),
        ).fetchone()
        if row is None:
            return None
        return str(row["body_digest"]), json.loads(row["response_json"])

    def get_clock_hook(self, idempotency_key: str) -> tuple[str, dict[str, Any]] | None:
        row = self._conn.execute(
            "SELECT body_digest, response_json FROM clock_hooks WHERE idempotency_key = ?",
            (idempotency_key,),
        ).fetchone()
        if row is None:
            return None
        return str(row["body_digest"]), json.loads(row["response_json"])

    def list_hooks_log(self) -> list[dict[str, Any]]:
        rows = self._conn.execute(
            "SELECT seq, hook_kind, active, hours, reason, recorded_epoch FROM hooks_log ORDER BY seq ASC"
        ).fetchall()
        return [
            {
                "seq": str(row["seq"]),
                "hook_kind": str(row["hook_kind"]),
                "active": bool(row["active"]),
                "hours": None if row["hours"] is None else int(row["hours"]),
                "reason": row["reason"],
                "recorded_epoch": str(row["recorded_epoch"]),
            }
            for row in rows
        ]

    # -- Proof, journal, and stream queries ----------------------------------

    def find_proof_target(self, leaf_digest: str) -> StoredProofIndex | None:
        row = self._conn.execute(
            """
            SELECT tx_id, tx_digest, leaf_hash, checkpoint_seq, leaf_index
            FROM journal_index
            WHERE tx_digest = ? OR leaf_hash = ?
            LIMIT 1
            """,
            (leaf_digest, leaf_digest),
        ).fetchone()
        if row is None:
            return None
        return StoredProofIndex(
            tx_id=str(row["tx_id"]),
            tx_digest=str(row["tx_digest"]),
            leaf_hash=str(row["leaf_hash"]),
            checkpoint_seq=int(row["checkpoint_seq"]),
            leaf_index=int(row["leaf_index"]),
        )

    def list_journal(
        self,
        *,
        after_seq: int | None = None,
        limit: int = 50,
        op: str | None = None,
    ) -> tuple[list[StoredJournalRow], bool]:
        clauses: list[str] = []
        params: list[Any] = []
        if after_seq is not None:
            clauses.append("seq > ?")
            params.append(after_seq)
        if op is not None:
            clauses.append("op = ?")
            params.append(op)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        rows = self._conn.execute(
            f"""
            SELECT seq, checkpoint_seq, recorded_epoch, op, tx_json
            FROM journal_index
            {where}
            ORDER BY seq ASC
            LIMIT ?
            """,
            (*params, limit + 1),
        ).fetchall()
        has_more = len(rows) > limit
        page = rows[:limit]
        return (
            [
                StoredJournalRow(
                    seq=int(r["seq"]),
                    checkpoint_seq=int(r["checkpoint_seq"]),
                    recorded_epoch=int(r["recorded_epoch"]),
                    op=str(r["op"]),
                    transaction=json.loads(r["tx_json"]),
                )
                for r in page
            ],
            has_more,
        )

    def list_stream(self, *, after_seq: int, limit: int) -> tuple[list[StoredStreamRow], bool]:
        rows = self._conn.execute(
            """
            SELECT seq, event_id, event_type, tx_id, checkpoint_seq, recorded_epoch, payload_json
            FROM stream_events
            WHERE seq > ?
            ORDER BY seq ASC
            LIMIT ?
            """,
            (after_seq, limit + 1),
        ).fetchall()
        has_more = len(rows) > limit
        page = rows[:limit]
        return (
            [
                StoredStreamRow(
                    seq=int(r["seq"]),
                    event_id=str(r["event_id"]),
                    event_type=str(r["event_type"]),
                    tx_id=r["tx_id"],
                    checkpoint_seq=None if r["checkpoint_seq"] is None else int(r["checkpoint_seq"]),
                    recorded_epoch=str(r["recorded_epoch"]),
                    payload=json.loads(r["payload_json"]),
                )
                for r in page
            ],
            has_more,
        )


__all__ = [
    "SequencerStore",
    "StoredJournalRow",
    "StoredOpRecord",
    "StoredPendingProposal",
    "StoredProofIndex",
    "StoredStreamRow",
]

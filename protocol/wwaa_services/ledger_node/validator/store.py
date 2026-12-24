"""Durable anti-equivocation vote store and finalised block archive for one validator.

Every vote intent ``(sequence -> body_digest)`` is persisted and committed to
SQLite with ``PRAGMA synchronous = FULL`` BEFORE any signature is computed.
A second, different ``body_digest`` at a height the validator has already voted
for raises ``EquivocationRefusedError`` so equivocation is impossible without
tampering with the validator's disk.
"""

from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass
from pathlib import Path
from typing import Any

_SCHEMA = """
CREATE TABLE IF NOT EXISTS votes (
    sequence INTEGER PRIMARY KEY,
    body_digest TEXT NOT NULL,
    vote_json TEXT,
    proposal_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS finalized_blocks (
    sequence INTEGER PRIMARY KEY,
    body_digest TEXT NOT NULL,
    issued_at INTEGER NOT NULL,
    finalized_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS replica_meta (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    meta_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS pending_final (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    sequence INTEGER NOT NULL,
    body_digest TEXT NOT NULL,
    issued_at INTEGER NOT NULL,
    finalized_json TEXT NOT NULL,
    meta_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS chain_identity (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    genesis_digest TEXT NOT NULL,
    key_id TEXT NOT NULL
);
"""


class EquivocationRefusedError(Exception):
    """Raised when a validator is asked to vote for a different block at an already-voted height."""

    def __init__(self, sequence: int, existing_digest: str, proposed_digest: str) -> None:
        self.sequence = sequence
        self.existing_digest = existing_digest
        self.proposed_digest = proposed_digest
        super().__init__(
            f"already voted at sequence {sequence} for {existing_digest}; "
            f"refusing conflicting proposal {proposed_digest}"
        )


@dataclass(frozen=True, slots=True)
class StoredVote:
    """Persisted vote record for one height."""

    sequence: int
    body_digest: str
    vote: dict[str, Any] | None
    proposal: dict[str, Any]


@dataclass(frozen=True, slots=True)
class StoredHead:
    """Latest finalised block coordinate stored by this validator."""

    sequence: int
    body_digest: str
    issued_at: int


class ValidatorVoteStore:
    """Durable SQLite store enforcing one-vote-per-height anti-equivocation.

    All threads share its connection, and it has no lock of its own. Once it is
    constructed, ``ValidatorService`` uses it, and the journal, only under ``_state_lock``.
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

    def get_vote(self, sequence: int) -> StoredVote | None:
        row = self._conn.execute(
            "SELECT sequence, body_digest, vote_json, proposal_json FROM votes WHERE sequence = ?",
            (sequence,),
        ).fetchone()
        if row is None:
            return None
        return StoredVote(
            sequence=int(row["sequence"]),
            body_digest=str(row["body_digest"]),
            vote=None if row["vote_json"] is None else json.loads(row["vote_json"]),
            proposal=json.loads(row["proposal_json"]),
        )

    def record_vote_intent(
        self,
        *,
        sequence: int,
        body_digest: str,
        proposal: dict[str, Any],
    ) -> StoredVote | None:
        """Durably commit ``(sequence -> body_digest)`` BEFORE signing.

        Returns the existing ``StoredVote`` if this exact ``(sequence, body_digest)``
        was already recorded (idempotent retry). Raises ``EquivocationRefusedError``
        if a different ``body_digest`` was already recorded at ``sequence``.
        """
        self._conn.execute("BEGIN IMMEDIATE")
        try:
            row = self._conn.execute(
                "SELECT sequence, body_digest, vote_json, proposal_json FROM votes WHERE sequence = ?",
                (sequence,),
            ).fetchone()
            if row is not None:
                existing_digest = str(row["body_digest"])
                if existing_digest != body_digest:
                    self._conn.execute("ROLLBACK")
                    raise EquivocationRefusedError(sequence, existing_digest, body_digest)
                self._conn.execute("COMMIT")
                return StoredVote(
                    sequence=int(row["sequence"]),
                    body_digest=existing_digest,
                    vote=None if row["vote_json"] is None else json.loads(row["vote_json"]),
                    proposal=json.loads(row["proposal_json"]),
                )
            self._conn.execute(
                "INSERT INTO votes (sequence, body_digest, vote_json, proposal_json) VALUES (?, ?, NULL, ?)",
                (sequence, body_digest, json.dumps(proposal, sort_keys=True)),
            )
            self._conn.execute("COMMIT")
            return None
        except EquivocationRefusedError:
            raise
        except Exception:
            self._conn.execute("ROLLBACK")
            raise

    def store_signed_vote(
        self,
        *,
        sequence: int,
        body_digest: str,
        vote: dict[str, Any],
    ) -> None:
        """Persist the completed validator signature for an already-recorded vote intent."""
        self._conn.execute("BEGIN IMMEDIATE")
        try:
            cur = self._conn.execute(
                "UPDATE votes SET vote_json = ? WHERE sequence = ? AND body_digest = ?",
                (json.dumps(vote, sort_keys=True), sequence, body_digest),
            )
            if cur.rowcount != 1:
                raise RuntimeError(f"vote intent missing for sequence={sequence}")
            self._conn.execute("COMMIT")
        except Exception:
            self._conn.execute("ROLLBACK")
            raise

    def head(self) -> StoredHead | None:
        row = self._conn.execute(
            "SELECT sequence, body_digest, issued_at FROM finalized_blocks ORDER BY sequence DESC LIMIT 1"
        ).fetchone()
        if row is None:
            return None
        return StoredHead(
            sequence=int(row["sequence"]),
            body_digest=str(row["body_digest"]),
            issued_at=int(row["issued_at"]),
        )

    def get_finalized(self, sequence: int) -> dict[str, Any] | None:
        row = self._conn.execute(
            "SELECT finalized_json FROM finalized_blocks WHERE sequence = ?",
            (sequence,),
        ).fetchone()
        return None if row is None else json.loads(row["finalized_json"])

    def bind_identity(self, *, genesis_digest: str, key_id: str) -> None:
        """Pin ``(genesis_digest, key_id)`` on first use; refuse any later mismatch."""
        self._conn.execute("BEGIN IMMEDIATE")
        try:
            row = self._conn.execute(
                "SELECT genesis_digest, key_id FROM chain_identity WHERE singleton = 1"
            ).fetchone()
            if row is not None:
                if str(row["genesis_digest"]) != genesis_digest or str(row["key_id"]) != key_id:
                    self._conn.execute("ROLLBACK")
                    raise ValueError(
                        "validator vote store is already bound to a different genesis or key_id"
                    )
                self._conn.execute("COMMIT")
                return
            self._conn.execute(
                "INSERT INTO chain_identity (singleton, genesis_digest, key_id) VALUES (1, ?, ?)",
                (genesis_digest, key_id),
            )
            self._conn.execute("COMMIT")
        except ValueError:
            raise
        except Exception:
            self._conn.execute("ROLLBACK")
            raise

    def stage_pending_final(
        self,
        *,
        sequence: int,
        body_digest: str,
        issued_at: int,
        finalized_dict: dict[str, Any],
        meta_dict: dict[str, Any],
    ) -> None:
        """Persist a write-ahead intent BEFORE committing ``replica.sqlite3`` backup."""
        self._conn.execute("BEGIN IMMEDIATE")
        try:
            self._conn.execute(
                """
                INSERT INTO pending_final (
                    singleton, sequence, body_digest, issued_at, finalized_json, meta_json
                ) VALUES (1, ?, ?, ?, ?, ?)
                ON CONFLICT(singleton) DO UPDATE SET
                    sequence = excluded.sequence,
                    body_digest = excluded.body_digest,
                    issued_at = excluded.issued_at,
                    finalized_json = excluded.finalized_json,
                    meta_json = excluded.meta_json
                """,
                (
                    sequence,
                    body_digest,
                    issued_at,
                    json.dumps(finalized_dict, sort_keys=True),
                    json.dumps(meta_dict, sort_keys=True),
                ),
            )
            self._conn.execute("COMMIT")
        except Exception:
            self._conn.execute("ROLLBACK")
            raise

    def get_pending_final(self) -> dict[str, Any] | None:
        row = self._conn.execute(
            "SELECT sequence, body_digest, issued_at, finalized_json, meta_json "
            "FROM pending_final WHERE singleton = 1"
        ).fetchone()
        if row is None:
            return None
        return {
            "sequence": int(row["sequence"]),
            "body_digest": str(row["body_digest"]),
            "issued_at": int(row["issued_at"]),
            "finalized_dict": json.loads(row["finalized_json"]),
            "meta_dict": json.loads(row["meta_json"]),
        }

    def clear_pending_final(self) -> None:
        self._conn.execute("BEGIN IMMEDIATE")
        try:
            self._conn.execute("DELETE FROM pending_final WHERE singleton = 1")
            self._conn.execute("COMMIT")
        except Exception:
            self._conn.execute("ROLLBACK")
            raise

    def record_finalized(
        self,
        *,
        sequence: int,
        body_digest: str,
        issued_at: int,
        finalized_dict: dict[str, Any],
        meta_dict: dict[str, Any],
    ) -> None:
        """Persist one finalised checkpoint, updated replica metadata, and clear pending intent."""
        self._conn.execute("BEGIN IMMEDIATE")
        try:
            self._conn.execute(
                """
                INSERT OR REPLACE INTO finalized_blocks (sequence, body_digest, issued_at, finalized_json)
                VALUES (?, ?, ?, ?)
                """,
                (sequence, body_digest, issued_at, json.dumps(finalized_dict, sort_keys=True)),
            )
            self._conn.execute(
                """
                INSERT INTO replica_meta (singleton, meta_json) VALUES (1, ?)
                ON CONFLICT(singleton) DO UPDATE SET meta_json = excluded.meta_json
                """,
                (json.dumps(meta_dict, sort_keys=True),),
            )
            self._conn.execute("DELETE FROM pending_final WHERE singleton = 1")
            self._conn.execute("COMMIT")
        except Exception:
            self._conn.execute("ROLLBACK")
            raise

    def load_metadata(self) -> dict[str, Any] | None:
        row = self._conn.execute("SELECT meta_json FROM replica_meta WHERE singleton = 1").fetchone()
        return None if row is None else json.loads(row["meta_json"])


__all__ = [
    "EquivocationRefusedError",
    "StoredHead",
    "StoredVote",
    "ValidatorVoteStore",
]

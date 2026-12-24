"""Single-writer SQLite implementation of the SPINE governed memory store."""

from __future__ import annotations

import sqlite3
import threading
from collections.abc import Callable, Collection, Iterator, Mapping
from contextlib import contextmanager
from copy import deepcopy
from functools import wraps
from pathlib import Path
from typing import Any, Concatenate

from wwaa_core.canonical import dumps, loads_strict, parse_index
from wwaa_core.dst import digest, digest_text, object_digest, parse_digest_text, tag_for
from wwaa_core.errors import ApiErrorCode
from wwaa_core.spine._crypto import SignatureRejected, verify_decision, verify_owner_approval
from wwaa_core.spine._events import GENESIS_SEEDED
from wwaa_core.spine._pending_contract import EVENT_EXPORT_SCHEMA
from wwaa_core.spine.model import (
    ChainHead,
    ChainReport,
    CommitResult,
    Head,
    KeySnapshot,
    MemoryClass,
    MemoryEvent,
    PromotionRequest,
    RequestOutcome,
    Revision,
    RevisionStatus,
)
from wwaa_core.spine.status import derive_status
from wwaa_core.types import validate


class CapabilityError(PermissionError):
    """The caller did not present the ingest capability."""


class RevisionNotFound(LookupError):
    """No revision has the requested content address."""


class RequestNotFound(LookupError):
    """No durable promotion request has the requested id."""


class PromotionError(ValueError):
    """A promotion request or commit is inconsistent with the stored evidence."""


class HeadConflict(PromotionError):
    """The current head differs from the signed expected head."""

    reason_code = ApiErrorCode.REVISION_CONFLICT

    def __init__(self, expected: str | None, actual: str | None, *, recorded_position: int | None = None) -> None:
        self.expected = expected
        self.actual = actual
        self.recorded_position = recorded_position
        super().__init__(f"head conflict: expected {expected}, actual {actual}")


class ChainError(ValueError):
    """The event chain or content-addressed storage failed verification."""


class GenesisSeedError(ValueError):
    """A genesis seed is malformed, non-idempotent, or outside the seed phase."""


_SCHEMA = """
CREATE TABLE IF NOT EXISTS memory_owner (
    singleton INTEGER PRIMARY KEY CHECK(singleton = 1),
    tenant TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS revisions (
    revision_id TEXT PRIMARY KEY,
    object_id TEXT NOT NULL,
    spine_class TEXT NOT NULL,
    header_jcs BLOB NOT NULL,
    payload_jcs BLOB NOT NULL,
    record_position INTEGER NOT NULL UNIQUE
);
CREATE TABLE IF NOT EXISTS genesis_seeds (
    seed_index TEXT PRIMARY KEY,
    revision_id TEXT NOT NULL UNIQUE,
    genesis_digest TEXT NOT NULL,
    position INTEGER NOT NULL UNIQUE
);
CREATE TABLE IF NOT EXISTS requests (
    request_id TEXT PRIMARY KEY,
    source_revision_id TEXT NOT NULL,
    target_revision_id TEXT NOT NULL,
    target_class TEXT NOT NULL,
    object_id TEXT NOT NULL,
    expected_head TEXT,
    target_header_jcs BLOB NOT NULL,
    payload_jcs BLOB NOT NULL,
    request_position INTEGER NOT NULL UNIQUE
);
CREATE TABLE IF NOT EXISTS decisions (
    decision_id TEXT PRIMARY KEY,
    decision_digest TEXT NOT NULL,
    body_jcs BLOB NOT NULL,
    signature_jcs BLOB NOT NULL,
    owner_approval_jcs BLOB,
    owner_signature_jcs BLOB,
    commit_position INTEGER NOT NULL UNIQUE
);
CREATE TABLE IF NOT EXISTS consumed_approvals (
    approval_digest TEXT PRIMARY KEY,
    decision_id TEXT NOT NULL,
    commit_position INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS events (
    position INTEGER PRIMARY KEY,
    event_digest TEXT NOT NULL UNIQUE,
    body_jcs BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS heads (
    spine_class TEXT NOT NULL,
    object_id TEXT NOT NULL,
    revision_id TEXT NOT NULL,
    head_seq INTEGER NOT NULL,
    PRIMARY KEY (spine_class, object_id)
);
CREATE INDEX IF NOT EXISTS revision_key ON revisions(spine_class, object_id);
CREATE TRIGGER IF NOT EXISTS revisions_no_update BEFORE UPDATE ON revisions
BEGIN SELECT RAISE(ABORT, 'revisions are immutable'); END;
CREATE TRIGGER IF NOT EXISTS revisions_no_delete BEFORE DELETE ON revisions
BEGIN SELECT RAISE(ABORT, 'revisions are immutable'); END;
CREATE TRIGGER IF NOT EXISTS genesis_seeds_no_update BEFORE UPDATE ON genesis_seeds
BEGIN SELECT RAISE(ABORT, 'genesis seeds are immutable'); END;
CREATE TRIGGER IF NOT EXISTS genesis_seeds_no_delete BEFORE DELETE ON genesis_seeds
BEGIN SELECT RAISE(ABORT, 'genesis seeds are immutable'); END;
CREATE TRIGGER IF NOT EXISTS requests_no_update BEFORE UPDATE ON requests
BEGIN SELECT RAISE(ABORT, 'requests are immutable'); END;
CREATE TRIGGER IF NOT EXISTS requests_no_delete BEFORE DELETE ON requests
BEGIN SELECT RAISE(ABORT, 'requests are immutable'); END;
CREATE TRIGGER IF NOT EXISTS decisions_no_update BEFORE UPDATE ON decisions
BEGIN SELECT RAISE(ABORT, 'decisions are immutable'); END;
CREATE TRIGGER IF NOT EXISTS decisions_no_delete BEFORE DELETE ON decisions
BEGIN SELECT RAISE(ABORT, 'decisions are immutable'); END;
CREATE TRIGGER IF NOT EXISTS approvals_no_update BEFORE UPDATE ON consumed_approvals
BEGIN SELECT RAISE(ABORT, 'consumed approvals are immutable'); END;
CREATE TRIGGER IF NOT EXISTS approvals_no_delete BEFORE DELETE ON consumed_approvals
BEGIN SELECT RAISE(ABORT, 'consumed approvals are immutable'); END;
CREATE TRIGGER IF NOT EXISTS events_no_update BEFORE UPDATE ON events
BEGIN SELECT RAISE(ABORT, 'events are immutable'); END;
CREATE TRIGGER IF NOT EXISTS events_no_delete BEFORE DELETE ON events
BEGIN SELECT RAISE(ABORT, 'events are immutable'); END;
"""


def _locked[**P, R](fn: Callable[Concatenate[Store, P], R]) -> Callable[Concatenate[Store, P], R]:
    """Let a read wait for the write of another thread.

    All threads share one connection. Without the lock a reader can get a row that another
    thread asked for, or one that is not committed and may be rolled back.
    """

    @wraps(fn)
    def wrapper(self: Store, *args: P.args, **kwargs: P.kwargs) -> R:
        with self._lock:
            return fn(self, *args, **kwargs)

    return wrapper


class Store:
    """A domain-agnostic governed memory authority for one tenant.

    ``capture`` is the public ingress for ordinary outside material and always
    creates an Episode. Authenticated genesis Procedures are the explicit
    exception and use ``load_genesis_seed`` before normal operation. Every
    mutating call uses ``BEGIN IMMEDIATE``. The node
    must still authenticate callers; this core object enforces the explicit
    ``ingest`` capability passed to its ingress methods (spec pp.85 and 101).
    """

    def __init__(
        self, path: str | Path = ":memory:", *, tenant: str = "acct-a",
        legacy_binding: tuple[str, ChainHead] | None = None,
    ) -> None:
        with self._opening(path, tenant, existing=legacy_binding is not None), self._write():
            self._bind_owner(legacy_binding)

    @contextmanager
    def _opening(self, path: str | Path, tenant: str, *, existing: bool = False) -> Iterator[None]:
        """Close on any initialization failure, including a rejected bind or replay."""
        if not isinstance(tenant, str) or not tenant.strip():
            raise ValueError("memory tenant required")
        database = str(path)
        if existing:
            if database == ":memory:" or not Path(path).is_file():
                raise PermissionError("legacy memory requires an existing file")
            # SQLite must not create a replacement if the file disappears before open.
            database = Path(path).absolute().as_uri() + "?mode=rw"
        self._tenant = tenant
        # Public reads, writes, and close share this lock. A private helper relies on the lock of its caller.
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(database, uri=existing, isolation_level=None, check_same_thread=False)
        try:
            self._conn.row_factory = sqlite3.Row
            self._conn.execute("PRAGMA foreign_keys = ON")
            self._conn.execute("PRAGMA journal_mode = WAL")
            self._conn.execute("PRAGMA synchronous = FULL")
            self._conn.executescript(_SCHEMA)
            yield
        except BaseException:
            self._conn.close()
            raise

    @property
    def tenant(self) -> str:
        return self._tenant

    def _bind_owner(self, legacy_binding: tuple[str, ChainHead] | None) -> None:
        """Check or claim ownership under the caller's immediate write transaction."""
        row = self._conn.execute("SELECT tenant FROM memory_owner WHERE singleton = 1").fetchone()
        if row is not None and row["tenant"] != self.tenant:
            raise PermissionError("memory file already bound to another tenant")
        if legacy_binding is not None:
            # A retry may encounter an older but already bound snapshot. Always
            # compare the independently held checkpoint and verify its history.
            if (
                not isinstance(legacy_binding, tuple)
                or len(legacy_binding) != 2
                or legacy_binding[0] != self.tenant
                or not isinstance(legacy_binding[1], ChainHead)
                or type(legacy_binding[1].position) is not int
                or legacy_binding[1].position < 1
                or legacy_binding[1] != self.memory_chain_head()
                or not self.verify_chain().ok
            ):
                raise PermissionError("legacy memory requires verified tenant and chain checkpoint")
            for record in self._conn.execute("SELECT signature_jcs FROM decisions"):
                signature = validate("signature.block", _load(record["signature_jcs"]))
                if signature["ctx"]["account_id"] != self.tenant:
                    raise PermissionError("legacy decisions belong to another tenant")
        elif row is None:
            tables = ("revisions", "genesis_seeds", "requests", "decisions", "consumed_approvals", "events", "heads")
            if any(self._conn.execute(f"SELECT 1 FROM {table} LIMIT 1").fetchone() for table in tables):
                raise PermissionError("legacy memory requires verified tenant and chain checkpoint")
        if row is None:
            self._conn.execute("INSERT INTO memory_owner VALUES(1, ?)", (self.tenant,))

    @_locked
    def close(self) -> None:
        """Close the SQLite connection."""
        self._conn.close()

    def __enter__(self) -> Store:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    @contextmanager
    def _write(self) -> Iterator[None]:
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                yield
            except Exception:
                self._conn.execute("ROLLBACK")
                raise
            else:
                self._conn.execute("COMMIT")

    @staticmethod
    def _require_ingest(capabilities: Collection[str]) -> None:
        if "ingest" not in capabilities:
            raise CapabilityError("ingest capability is required")

    @staticmethod
    def _payload_digest(payload: Mapping[str, Any]) -> str:
        # A separate payload tag is pending in the frozen registry. Keeping the
        # payload digest distinct from the full revision digest avoids conflating
        # opaque content with its governance header.
        return digest_text(digest(tag_for("spine.payload"), dumps(dict(payload))))

    @staticmethod
    def _revision_id(header: Mapping[str, Any]) -> str:
        return digest_text(object_digest("spine.revision", dict(header)))

    @staticmethod
    def _event_digest(body: Mapping[str, Any]) -> str:
        return digest_text(object_digest("spine.memory_event", dict(body)))

    def _last_position(self) -> int:
        row = self._conn.execute("SELECT COALESCE(MAX(position), 0) FROM events").fetchone()
        return int(row[0])

    @_locked
    def chain_head(self) -> str | None:
        """Return the last event digest, or null for an empty store."""
        row = self._conn.execute("SELECT event_digest FROM events ORDER BY position DESC LIMIT 1").fetchone()
        return None if row is None else str(row[0])

    @property
    @_locked
    def position(self) -> int:
        """The current stream watermark."""
        return self._last_position()

    @_locked
    def memory_chain_head(self) -> ChainHead:
        """Return the digest and position for the node state digest and inspector."""
        return ChainHead(self.chain_head(), self.position)

    def _append_event(self, event_type: str, subject_rev: str, decision_id: str | None) -> MemoryEvent:
        position = self._last_position() + 1
        body = {
            "schema": "wwaa-poc/spine.memory_event/1",
            "position": str(position),
            "event_type": event_type,
            "subject_rev": subject_rev,
            "decision_id": decision_id,
            "prev_digest": self.chain_head(),
        }
        body = validate("spine.memory_event", body)
        event_digest = self._event_digest(body)
        self._conn.execute(
            "INSERT INTO events(position, event_digest, body_jcs) VALUES (?, ?, ?)",
            (position, event_digest, dumps(body)),
        )
        return MemoryEvent(body=body, event_digest=event_digest)

    @staticmethod
    def _validate_genesis_event(body: Mapping[str, Any]) -> dict[str, Any]:
        return validate("spine.memory_event", dict(body))

    def _append_genesis_event(
        self,
        revision_id: str,
        genesis_digest: str,
        seed_index: int,
    ) -> MemoryEvent:
        position = self._last_position() + 1
        body = {
            "schema": "wwaa-poc/spine.memory_event/1",
            "position": str(position),
            "event_type": GENESIS_SEEDED,
            "subject_rev": revision_id,
            "decision_id": None,
            "prev_digest": self.chain_head(),
            "genesis_digest": genesis_digest,
            "seed_index": str(seed_index),
        }
        self._validate_genesis_event(body)
        event_digest = self._event_digest(body)
        self._conn.execute(
            "INSERT INTO events(position, event_digest, body_jcs) VALUES (?, ?, ?)",
            (position, event_digest, dumps(body)),
        )
        return MemoryEvent(body=body, event_digest=event_digest)

    def _insert_revision(self, header: Mapping[str, Any], payload: Mapping[str, Any], position: int) -> str:
        header = validate("spine.revision", dict(header))
        revision_id = self._revision_id(header)
        if digest_text(parse_digest_text(header["payload_digest"])) != self._payload_digest(payload):
            raise PromotionError("payload digest does not match payload")
        self._conn.execute(
            "INSERT INTO revisions VALUES (?, ?, ?, ?, ?, ?)",
            (
                revision_id,
                header["object_id"],
                header["spine_class"],
                dumps(header),
                dumps(dict(payload)),
                position,
            ),
        )
        return revision_id

    def _cas_head(
        self,
        spine_class: MemoryClass,
        object_id: str,
        expected: str | None,
        new_revision: str,
    ) -> int:
        row = self._conn.execute(
            "SELECT revision_id, head_seq FROM heads WHERE spine_class = ? AND object_id = ?",
            (spine_class.value, object_id),
        ).fetchone()
        actual = None if row is None else str(row["revision_id"])
        if actual != expected:
            raise HeadConflict(expected, actual)
        if row is None:
            self._conn.execute(
                "INSERT INTO heads VALUES (?, ?, ?, 1)",
                (spine_class.value, object_id, new_revision),
            )
            return 1
        sequence = int(row["head_seq"]) + 1
        changed = self._conn.execute(
            "UPDATE heads SET revision_id = ?, head_seq = ? "
            "WHERE spine_class = ? AND object_id = ? AND revision_id = ? AND head_seq = ?",
            (
                new_revision,
                sequence,
                spine_class.value,
                object_id,
                expected,
                sequence - 1,
            ),
        ).rowcount
        if changed != 1:
            raise HeadConflict(expected, self.head(spine_class, object_id).revision_id)
        return sequence

    def capture(
        self,
        object_id: str,
        payload: Mapping[str, Any],
        *,
        capabilities: Collection[str],
        author_principal: str = "ingress",
        purpose: str = "poc:episode",
        compartment: str = "PRIVATE",
        license_digest: str | None = None,
        policy_revision: str | None = None,
        supersedes: str | None = None,
        valid_from: str = "0",
        valid_to: str | None = None,
    ) -> Revision:
        """Capture opaque outside material as an immutable Episode revision."""
        self._require_ingest(capabilities)
        payload = deepcopy(dict(payload))
        header = {
            "schema": "wwaa-poc/spine.revision/1",
            "object_id": object_id,
            "spine_class": MemoryClass.EPISODES.value,
            "compartment": compartment,
            "purpose": purpose,
            "author_principal": author_principal,
            "license_digest": license_digest,
            "policy_revision": policy_revision,
            "supersedes": supersedes,
            "valid_from": valid_from,
            "valid_to": valid_to,
            "payload_digest": self._payload_digest(payload),
            "source_episode_digest": None,
        }
        revision_id = self._revision_id(validate("spine.revision", header))
        with self._write():
            current = self.head(MemoryClass.EPISODES, object_id)
            position = self._last_position() + 1
            self._insert_revision(header, payload, position)
            self._cas_head(
                MemoryClass.EPISODES,
                object_id,
                None if current is None else current.revision_id,
                revision_id,
            )
            self._append_event("REVISION_APPENDED", revision_id, None)
        return self.revision(revision_id)

    def load_genesis_seed(
        self,
        header: Mapping[str, Any],
        payload: Mapping[str, Any],
        *,
        genesis_digest: str,
        seed_index: int | str,
    ) -> Revision:
        """Load one Procedures revision attested by a genesis document entry.

        Seeds form a prefix of the memory chain. Repeating the same revision,
        genesis digest, and seed index is a no-op; every other reuse of that
        index is refused. No block or promotion decision is created.
        """
        try:
            parse_digest_text(genesis_digest)
            if type(seed_index) is int:
                if seed_index < 0:
                    raise ValueError("negative seed index")
                index = seed_index
            else:
                index = parse_index(seed_index)
            validated_header = validate("spine.revision", dict(header))
        except Exception as exc:
            raise GenesisSeedError("invalid genesis seed header or provenance") from exc
        if validated_header["spine_class"] != MemoryClass.PROCEDURES.value:
            raise GenesisSeedError("genesis seeds are allowed only into PROCEDURES")
        revision_id = self._revision_id(validated_header)
        with self._write():
            existing = self._conn.execute(
                "SELECT * FROM genesis_seeds WHERE seed_index = ?", (str(index),)
            ).fetchone()
            if existing is not None:
                if existing["revision_id"] != revision_id:
                    raise GenesisSeedError("seed index is already bound to a different revision")
                if existing["genesis_digest"] != genesis_digest:
                    raise GenesisSeedError("seed index is already bound to a different genesis digest")
                return self.revision(revision_id)
            if any(event.body["event_type"] != GENESIS_SEEDED for event in self.events()):
                raise GenesisSeedError("cannot load a genesis seed after the first non-genesis event")
            if self._conn.execute(
                "SELECT 1 FROM genesis_seeds WHERE revision_id = ?", (revision_id,)
            ).fetchone():
                raise GenesisSeedError("revision is already bound to another seed index")
            position = self._last_position() + 1
            self._insert_revision(validated_header, payload, position)
            current = self.head(MemoryClass.PROCEDURES, validated_header["object_id"])
            self._cas_head(
                MemoryClass.PROCEDURES,
                validated_header["object_id"],
                None if current is None else current.revision_id,
                revision_id,
            )
            self._append_genesis_event(revision_id, genesis_digest, index)
            self._conn.execute(
                "INSERT INTO genesis_seeds VALUES (?, ?, ?, ?)",
                (str(index), revision_id, genesis_digest, position),
            )
        return self.revision(revision_id)

    def request_promotion(
        self,
        source_revision_id: str,
        target_class: MemoryClass | str,
        request_id: str,
        *,
        capabilities: Collection[str],
        expected_head: str | None = None,
    ) -> PromotionRequest:
        """Durably request promotion of an Episode without changing its target head."""
        self._require_ingest(capabilities)
        target_class = MemoryClass(target_class)
        if target_class is MemoryClass.EPISODES:
            raise PromotionError("new Episodes enter only through capture")
        source = self.revision(source_revision_id)
        if source.spine_class is not MemoryClass.EPISODES:
            raise PromotionError("only an Episode can be a promotion source")
        if source.status not in (RevisionStatus.CAPTURED, RevisionStatus.REJECTED):
            raise PromotionError("only captured or previously rejected evidence can be requested")
        header = deepcopy(source.header)
        header.update(
            spine_class=target_class.value,
            supersedes=expected_head,
            source_episode_digest=source_revision_id,
        )
        target_revision_id = self._revision_id(validate("spine.revision", header))
        request = PromotionRequest(
            request_id=request_id,
            source_revision_id=source_revision_id,
            target_revision_id=target_revision_id,
            target_class=target_class,
            object_id=source.object_id,
            expected_head=expected_head,
        )
        if target_class is MemoryClass.PROCEDURES:
            decision_body(request, outcome="REJECT")
        else:
            decision_body(request)
        with self._write():
            position = self._last_position() + 1
            self._conn.execute(
                "INSERT INTO requests VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    request_id,
                    source_revision_id,
                    target_revision_id,
                    target_class.value,
                    source.object_id,
                    expected_head,
                    dumps(header),
                    dumps(source.payload),
                    position,
                ),
            )
            self._append_event("PROMOTION_REQUESTED", source_revision_id, request_id)
            current = self.head(target_class, source.object_id)
            actual = None if current is None else current.revision_id
            if actual != expected_head:
                self._append_event("PROMOTION_CONFLICT", source_revision_id, request_id)
        return request

    @_locked
    def request(self, request_id: str) -> PromotionRequest:
        """Read a durable promotion request by id."""
        row = self._conn.execute("SELECT * FROM requests WHERE request_id = ?", (request_id,)).fetchone()
        if row is None:
            raise RequestNotFound(request_id)
        return PromotionRequest(
            request_id=request_id,
            source_revision_id=str(row["source_revision_id"]),
            target_revision_id=str(row["target_revision_id"]),
            target_class=MemoryClass(row["target_class"]),
            object_id=str(row["object_id"]),
            expected_head=row["expected_head"],
        )

    def request_outcome(self, request_id: str) -> RequestOutcome | None:
        """Return the latest terminal outcome and frozen reason, if one is recorded."""
        for event in reversed(self.events()):
            body = event.body
            if body["decision_id"] != request_id:
                continue
            if body["event_type"] in ("PROMOTED", "REJECTED", "PROMOTION_CONFLICT"):
                reason = ApiErrorCode.REVISION_CONFLICT if body["event_type"] == "PROMOTION_CONFLICT" else None
                return RequestOutcome(request_id, body["event_type"], event.position, reason)
        return None

    def commit_promotion(
        self,
        decision: Mapping[str, Any],
        signature: Mapping[str, Any],
        snapshot: KeySnapshot,
        *,
        ledger_epoch: int | str,
        owner_approval: Mapping[str, Any] | None = None,
        owner_signature: Mapping[str, Any] | None = None,
    ) -> CommitResult:
        """Verify and commit a decision at ``ledger_epoch``.

        A Procedures commit additionally requires a one-time cold-root approval
        naming the exact target revision. A stale PROMOTE records
        ``PROMOTION_CONFLICT`` before raising ``HeadConflict``; REJECT needs no
        head comparison.
        """
        decision_id = str(decision.get("decision_id", ""))
        conflict: HeadConflict | None = None
        with self._write():
            request = self.request(decision_id)
            if snapshot.keyset["account_id"] != self.tenant:
                raise SignatureRejected("snapshot belongs to another tenant")
            at_position = self._last_position() + 1
            body = verify_decision(decision, signature, snapshot, ledger_epoch=ledger_epoch)
            self._check_decision_request(body, request)
            requires_owner = request.target_class is MemoryClass.PROCEDURES and body["outcome"] == "PROMOTE"
            if requires_owner or body["owner_approval_digest"] is not None:
                if owner_approval is None or owner_signature is None:
                    raise SignatureRejected("this decision requires an owner approval and signature")
                verify_owner_approval(
                    owner_approval,
                    owner_signature,
                    body,
                    snapshot,
                    ledger_epoch=ledger_epoch,
                )
                self._assert_approval_unused(str(body["owner_approval_digest"]))

            current = self.head(request.target_class, request.object_id)
            actual = None if current is None else current.revision_id
            if body["outcome"] == "PROMOTE" and actual != request.expected_head:
                self._insert_decision(body, signature, owner_approval, owner_signature, at_position)
                self._consume_approval(body, at_position)
                event = self._append_event("PROMOTION_CONFLICT", request.source_revision_id, request.request_id)
                conflict = HeadConflict(
                    request.expected_head,
                    actual,
                    recorded_position=event.position,
                )
            else:
                self._insert_decision(body, signature, owner_approval, owner_signature, at_position)
                self._consume_approval(body, at_position)
                if body["outcome"] == "REJECT":
                    event = self._append_event("REJECTED", request.source_revision_id, request.request_id)
                    return CommitResult(
                        request.target_revision_id,
                        event.position,
                        0 if current is None else current.head_seq,
                    )

                row = self._conn.execute(
                    "SELECT target_header_jcs, payload_jcs FROM requests WHERE request_id = ?",
                    (request.request_id,),
                ).fetchone()
                target_header = _load(row["target_header_jcs"])
                payload = _load(row["payload_jcs"])
                self._insert_revision(target_header, payload, at_position)
                self._append_event("REVISION_APPENDED", request.target_revision_id, request.request_id)
                sequence = self._cas_head(
                    request.target_class,
                    request.object_id,
                    request.expected_head,
                    request.target_revision_id,
                )
                event = self._append_event("PROMOTED", request.target_revision_id, request.request_id)
                return CommitResult(request.target_revision_id, event.position, sequence)
        if conflict is not None:
            raise conflict
        raise AssertionError("unreachable promotion outcome")

    @staticmethod
    def _check_decision_request(body: Mapping[str, Any], request: PromotionRequest) -> None:
        expected = {
            "target_revision_digest": request.target_revision_id,
            "expected_head_digest": request.expected_head,
            "spine_class": request.target_class.value,
            "outcome": body["outcome"],
        }
        fields = ("target_revision_digest", "expected_head_digest", "spine_class", "outcome")
        if any(body[field] != expected[field] for field in fields):
            raise PromotionError("decision does not match the durable promotion request")

    def _insert_decision(
        self,
        body: Mapping[str, Any],
        signature: Mapping[str, Any],
        owner_approval: Mapping[str, Any] | None,
        owner_signature: Mapping[str, Any] | None,
        position: int,
    ) -> None:
        decision_digest = digest_text(object_digest("spine.promotion_decision", dict(body)))
        self._conn.execute(
            "INSERT INTO decisions VALUES (?, ?, ?, ?, ?, ?, ?)",
            (
                body["decision_id"],
                decision_digest,
                dumps(dict(body)),
                dumps(dict(signature)),
                None if owner_approval is None else dumps(dict(owner_approval)),
                None if owner_signature is None else dumps(dict(owner_signature)),
                position,
            ),
        )

    def _assert_approval_unused(self, approval_digest: str) -> None:
        row = self._conn.execute(
            "SELECT decision_id FROM consumed_approvals WHERE approval_digest = ?",
            (approval_digest,),
        ).fetchone()
        if row is not None:
            raise SignatureRejected(f"owner approval already consumed by {row['decision_id']}")

    def _consume_approval(self, body: Mapping[str, Any], position: int) -> None:
        approval_digest = body["owner_approval_digest"]
        if approval_digest is None:
            return
        self._conn.execute(
            "INSERT INTO consumed_approvals VALUES (?, ?, ?)",
            (approval_digest, body["decision_id"], position),
        )

    def _event_bodies(self, *, until: int | None = None) -> list[dict[str, Any]]:
        return [event.body for event in self.events(until=until)]

    def _headers(self) -> dict[str, dict[str, Any]]:
        rows = self._conn.execute("SELECT revision_id, header_jcs FROM revisions").fetchall()
        return {str(row["revision_id"]): _load(row["header_jcs"]) for row in rows}

    def _status(self, revision_id: str, as_of: int | None) -> RevisionStatus:
        try:
            return derive_status(revision_id, self._event_bodies(), self._headers(), as_of=as_of)
        except ValueError as exc:
            raise RevisionNotFound(f"revision {revision_id} is not present at position {as_of}") from exc

    @_locked
    def revision(self, revision_id: str, *, as_of: int | None = None) -> Revision:
        """Read one revision with its status derived at a stream position."""
        row = self._conn.execute("SELECT * FROM revisions WHERE revision_id = ?", (revision_id,)).fetchone()
        if row is None or (as_of is not None and int(row["record_position"]) > as_of):
            raise RevisionNotFound(revision_id)
        return Revision(
            header=_load(row["header_jcs"]),
            payload=_load(row["payload_jcs"]),
            revision_id=revision_id,
            status=self._status(revision_id, as_of),
            record_position=int(row["record_position"]),
        )

    @_locked
    def revisions(
        self,
        spine_class: MemoryClass | str | None = None,
        object_id: str | None = None,
        *,
        head_only: bool = False,
        as_of: int | None = None,
    ) -> list[Revision]:
        """Query revisions by class, key, or current head, ordered by record position."""
        clauses: list[str] = []
        args: list[str] = []
        if spine_class is not None:
            clauses.append("spine_class = ?")
            args.append(MemoryClass(spine_class).value)
        if object_id is not None:
            clauses.append("object_id = ?")
            args.append(object_id)
        if head_only:
            clauses.append("revision_id IN (SELECT revision_id FROM heads)")
        where = "" if not clauses else " WHERE " + " AND ".join(clauses)
        rows = self._conn.execute(
            "SELECT revision_id FROM revisions" + where + " ORDER BY record_position",
            args,
        ).fetchall()
        return [self.revision(str(row[0]), as_of=as_of) for row in rows]

    @_locked
    def head(self, spine_class: MemoryClass | str, object_id: str) -> Head | None:
        """Read the current head for one class and key."""
        spine_class = MemoryClass(spine_class)
        row = self._conn.execute(
            "SELECT * FROM heads WHERE spine_class = ? AND object_id = ?",
            (spine_class.value, object_id),
        ).fetchone()
        if row is None:
            return None
        return Head(
            spine_class=spine_class,
            object_id=object_id,
            revision_id=str(row["revision_id"]),
            head_seq=int(row["head_seq"]),
        )

    @_locked
    def events(self, *, after: int = 0, until: int | None = None) -> list[MemoryEvent]:
        """Return the inclusive stream range ``after + 1`` through ``until``."""
        end = self._last_position() if until is None else until
        rows = self._conn.execute(
            "SELECT body_jcs, event_digest FROM events WHERE position > ? AND position <= ? ORDER BY position",
            (after, end),
        ).fetchall()
        return [MemoryEvent(_load(row["body_jcs"]), str(row["event_digest"])) for row in rows]

    @_locked
    def verify_chain(self) -> ChainReport:
        """Check events, revisions, genesis provenance, decisions, and heads.

        Truncation of the tail is not detectable from inside the store when the
        attacker leaves a self-consistent shorter chain. Callers must compare
        ``memory_chain_head()`` with an externally anchored value for that case.
        Cryptographic decision verification is performed by commit and import.
        """
        checked = 0
        previous: str | None = None
        try:
            rows = self._conn.execute("SELECT * FROM events ORDER BY position").fetchall()
            event_by_position: dict[int, dict[str, Any]] = {}
            seen_non_genesis = False
            for expected, row in enumerate(rows, 1):
                if int(row["position"]) != expected:
                    raise ChainError(f"event position gap or reorder at {expected}")
                body = _load(row["body_jcs"])
                if body["event_type"] == GENESIS_SEEDED:
                    if seen_non_genesis:
                        raise ChainError(f"genesis seed follows non-genesis event at {expected}")
                    self._validate_genesis_event(body)
                else:
                    seen_non_genesis = True
                    validate("spine.memory_event", body)
                if body["prev_digest"] != previous:
                    raise ChainError(f"broken predecessor link at position {expected}")
                if self._event_digest(body) != row["event_digest"]:
                    raise ChainError(f"event digest mismatch at position {expected}")
                event_by_position[expected] = body
                previous = str(row["event_digest"])
                checked = expected

            revision_rows = list(self._conn.execute("SELECT * FROM revisions ORDER BY record_position"))
            for row in revision_rows:
                header = _load(row["header_jcs"])
                payload = _load(row["payload_jcs"])
                if self._revision_id(header) != row["revision_id"]:
                    raise ChainError(f"revision id mismatch at position {row['record_position']}")
                if self._payload_digest(payload) != header["payload_digest"]:
                    raise ChainError(f"payload digest mismatch at position {row['record_position']}")
                event = event_by_position.get(int(row["record_position"]))
                if (
                    event is None
                    or event["event_type"] not in ("REVISION_APPENDED", GENESIS_SEEDED)
                    or event["subject_rev"] != row["revision_id"]
                ):
                    raise ChainError(f"revision append missing at position {row['record_position']}")

            decisions: dict[str, tuple[dict[str, Any], int]] = {}
            for row in self._conn.execute("SELECT * FROM decisions"):
                body = validate("spine.promotion_decision", _load(row["body_jcs"]))
                if digest_text(object_digest("spine.promotion_decision", body)) != row["decision_digest"]:
                    raise ChainError(f"decision digest mismatch for {row['decision_id']}")
                decisions[str(row["decision_id"])] = (body, int(row["commit_position"]))
                request = self.request(str(row["decision_id"]))
                self._check_decision_request(body, request)

            for decision_id, (body, position) in decisions.items():
                event = event_by_position.get(position)
                if event is None or event["decision_id"] != decision_id:
                    raise ChainError(f"decision {decision_id} has no outcome event")
                if body["outcome"] == "REJECT":
                    if event["event_type"] != "REJECTED":
                        raise ChainError(f"rejection {decision_id} lacks its REJECTED event")
                elif event["event_type"] == "REVISION_APPENDED":
                    promoted = event_by_position.get(position + 1)
                    if (
                        promoted is None
                        or promoted["event_type"] != "PROMOTED"
                        or promoted["decision_id"] != decision_id
                        or promoted["subject_rev"] != body["target_revision_digest"]
                    ):
                        raise ChainError(f"promotion {decision_id} lacks its PROMOTED event")
                elif event["event_type"] != "PROMOTION_CONFLICT":
                    raise ChainError(f"decision {decision_id} has an invalid outcome event")

            for position, event in event_by_position.items():
                if event["event_type"] not in ("PROMOTED", "REJECTED"):
                    continue
                decision_id = event["decision_id"]
                if decision_id not in decisions:
                    raise ChainError(f"event at {position} has no verifying decision")
                body, decision_position = decisions[decision_id]
                if event["event_type"] == "PROMOTED":
                    if body["outcome"] != "PROMOTE" or body["target_revision_digest"] != event["subject_rev"]:
                        raise ChainError(f"promotion decision mismatch at {position}")
                    if decision_position != position - 1:
                        raise ChainError(f"promotion decision position mismatch at {position}")
                elif body["outcome"] != "REJECT" or decision_position != position:
                    raise ChainError(f"rejection decision mismatch at {position}")

            genesis_rows = list(self._conn.execute("SELECT * FROM genesis_seeds"))
            revision_classes = {str(row["revision_id"]): str(row["spine_class"]) for row in revision_rows}
            for seed in genesis_rows:
                event = event_by_position.get(int(seed["position"]))
                if (
                    event is None
                    or event["event_type"] != GENESIS_SEEDED
                    or event["subject_rev"] != seed["revision_id"]
                    or event["genesis_digest"] != seed["genesis_digest"]
                    or event["seed_index"] != seed["seed_index"]
                    or revision_classes.get(str(seed["revision_id"])) != MemoryClass.PROCEDURES.value
                ):
                    raise ChainError(f"genesis seed provenance mismatch at index {seed['seed_index']}")
            if len(genesis_rows) != sum(
                event["event_type"] == GENESIS_SEEDED for event in event_by_position.values()
            ):
                raise ChainError("genesis event has no matching immutable seed provenance")

            for row in revision_rows:
                if row["spine_class"] == MemoryClass.EPISODES.value:
                    continue
                promoted = [
                    event
                    for event in event_by_position.values()
                    if event["event_type"] == "PROMOTED" and event["subject_rev"] == row["revision_id"]
                ]
                seeded = [
                    event
                    for event in event_by_position.values()
                    if event["event_type"] == GENESIS_SEEDED and event["subject_rev"] == row["revision_id"]
                ]
                if (
                    len(seeded) == 1
                    and not promoted
                    and row["spine_class"] == MemoryClass.PROCEDURES.value
                ):
                    continue
                if len(promoted) == 1 and not seeded and promoted[0]["decision_id"] in decisions:
                    continue
                raise ChainError(f"non-Episode revision {row['revision_id']} lacks valid provenance")

            stored_heads = [
                Head(MemoryClass(row["spine_class"]), row["object_id"], row["revision_id"], int(row["head_seq"]))
                for row in self._conn.execute("SELECT * FROM heads ORDER BY spine_class, object_id")
            ]
            if stored_heads != self._heads_at(checked):
                raise ChainError("stored heads do not match event-derived heads")
            return ChainReport(True, checked, previous)
        except Exception as exc:
            return ChainReport(False, checked, previous, str(exc))

    def assert_chain(self) -> None:
        """Raise ``ChainError`` with the first failed integrity check."""
        report = self.verify_chain()
        if not report.ok:
            raise ChainError(report.error)

    @_locked
    def export_events(self, *, start: int = 1, end: int | None = None) -> dict[str, Any]:
        """Export an event range and the artifacts needed by a state bundle.

        This unsigned PoC export is data for the bundle package, which supplies
        its own authenticated manifest. It contains no signing keys.
        """
        watermark = self._last_position() if end is None else end
        if start < 1 or watermark < start - 1 or watermark > self._last_position():
            raise ValueError("invalid event export range")
        revision_rows = self._conn.execute(
            "SELECT * FROM revisions WHERE record_position <= ? ORDER BY record_position", (watermark,)
        ).fetchall()
        request_rows = self._conn.execute(
            "SELECT * FROM requests WHERE request_position <= ? ORDER BY request_position", (watermark,)
        ).fetchall()
        decision_rows = self._conn.execute(
            "SELECT * FROM decisions WHERE commit_position <= ? ORDER BY commit_position", (watermark,)
        ).fetchall()
        event = self._conn.execute("SELECT event_digest FROM events WHERE position = ?", (watermark,)).fetchone()
        return {
            "schema": EVENT_EXPORT_SCHEMA,
            "tenant": self.tenant,
            "start": str(start),
            "end": str(watermark),
            "chain_head": None if event is None else str(event[0]),
            "events": [
                {"body": item.body, "event_digest": item.event_digest}
                for item in self.events(after=start - 1, until=watermark)
            ],
            "revisions": [
                {
                    "header": _load(row["header_jcs"]),
                    "payload": _load(row["payload_jcs"]),
                    "revision_id": str(row["revision_id"]),
                    "record_position": str(row["record_position"]),
                }
                for row in revision_rows
            ],
            "requests": [
                {
                    "request_id": str(row["request_id"]),
                    "source_revision_id": str(row["source_revision_id"]),
                    "target_revision_id": str(row["target_revision_id"]),
                    "target_class": str(row["target_class"]),
                    "object_id": str(row["object_id"]),
                    "expected_head": row["expected_head"],
                    "target_header": _load(row["target_header_jcs"]),
                    "payload": _load(row["payload_jcs"]),
                    "request_position": str(row["request_position"]),
                }
                for row in request_rows
            ],
            "decisions": [
                {
                    "body": _load(row["body_jcs"]),
                    "signature": _load(row["signature_jcs"]),
                    "owner_approval": _optional_load(row["owner_approval_jcs"]),
                    "owner_signature": _optional_load(row["owner_signature_jcs"]),
                    "commit_position": str(row["commit_position"]),
                }
                for row in decision_rows
            ],
            "heads": [
                {
                    "spine_class": head.spine_class.value,
                    "object_id": head.object_id,
                    "revision_id": head.revision_id,
                    "head_seq": str(head.head_seq),
                }
                for head in self._heads_at(watermark)
            ],
        }

    def _heads_at(self, watermark: int) -> list[Head]:
        headers = self._headers()
        values: dict[tuple[str, str], Head] = {}
        for event in self._event_bodies(until=watermark):
            kind = event["event_type"]
            header = headers.get(event["subject_rev"])
            if header is None:
                continue
            is_capture = kind == "REVISION_APPENDED" and header["spine_class"] == MemoryClass.EPISODES.value
            if not is_capture and kind not in ("PROMOTED", GENESIS_SEEDED):
                continue
            key = (header["spine_class"], header["object_id"])
            previous = values.get(key)
            values[key] = Head(
                MemoryClass(header["spine_class"]),
                header["object_id"],
                event["subject_rev"],
                1 if previous is None else previous.head_seq + 1,
            )
        return sorted(values.values(), key=lambda item: (item.spine_class.value, item.object_id))

    @classmethod
    def from_export(
        cls,
        exported: Mapping[str, Any],
        snapshot_for_epoch: Callable[[str], KeySnapshot],
        *,
        ledger_epoch: int | str,
        path: str | Path = ":memory:",
    ) -> Store:
        """Replay and verify every decision under its attested policy epoch.

        ``snapshot_for_epoch`` receives the signed context's policy epoch and
        must return the key state attested for that epoch. Only a full export
        starting at event 1 can be replayed. Promoted revisions and heads need
        a verifying decision; promoted Procedures also need their one-time
        approval. Genesis-seeded Procedures instead require their matching
        genesis digest and seed index in the chain's genesis-only prefix.
        """
        if exported.get("schema") != EVENT_EXPORT_SCHEMA or exported.get("start") != "1":
            raise ChainError("replay requires the PoC export schema and event 1")
        # Ordinary construction would commit ownership before replay. Keep
        # the binding and every imported record in the same transaction.
        store = cls.__new__(cls)
        with store._opening(path, exported["tenant"]):
            with store._write():
                store._bind_owner(None)
                if store.position:
                    raise ChainError("replay requires an empty memory store")
                for item in exported["revisions"]:
                    store._insert_revision(item["header"], item["payload"], int(item["record_position"]))
                    if store._revision_id(item["header"]) != item["revision_id"]:
                        raise ChainError("exported revision id mismatch")
                for item in exported["requests"]:
                    store._conn.execute(
                        "INSERT INTO requests VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                        (
                            item["request_id"],
                            item["source_revision_id"],
                            item["target_revision_id"],
                            item["target_class"],
                            item["object_id"],
                            item["expected_head"],
                            dumps(item["target_header"]),
                            dumps(item["payload"]),
                            int(item["request_position"]),
                        ),
                    )
                for item in exported["decisions"]:
                    try:
                        policy_epoch = str(item["signature"]["ctx"]["policy_epoch"])
                    except (KeyError, TypeError) as exc:
                        raise SignatureRejected("decision signature has no policy epoch") from exc
                    snapshot = snapshot_for_epoch(policy_epoch)
                    if not isinstance(snapshot, KeySnapshot):
                        raise SignatureRejected("snapshot resolver did not return a KeySnapshot")
                    if snapshot.keyset["account_id"] != store.tenant:
                        raise SignatureRejected("snapshot belongs to another tenant")
                    if snapshot.keyset["policy_epoch"] != policy_epoch:
                        raise SignatureRejected("snapshot resolver returned the wrong policy epoch")
                    at_position = int(item["commit_position"])
                    body = verify_decision(
                        item["body"], item["signature"], snapshot, ledger_epoch=ledger_epoch
                    )
                    store._check_decision_request(body, store.request(body["decision_id"]))
                    requires_owner = (
                        body["spine_class"] == MemoryClass.PROCEDURES.value and body["outcome"] == "PROMOTE"
                    )
                    if requires_owner or body["owner_approval_digest"] is not None:
                        if item["owner_approval"] is None or item["owner_signature"] is None:
                            raise SignatureRejected("promotion decision lacks its owner approval")
                        verify_owner_approval(
                            item["owner_approval"],
                            item["owner_signature"],
                            body,
                            snapshot,
                            ledger_epoch=ledger_epoch,
                        )
                        store._assert_approval_unused(str(body["owner_approval_digest"]))
                    store._insert_decision(
                        body,
                        item["signature"],
                        item["owner_approval"],
                        item["owner_signature"],
                        at_position,
                    )
                    store._consume_approval(body, at_position)
                for item in exported["events"]:
                    body = item["body"]
                    if body["event_type"] == GENESIS_SEEDED:
                        store._validate_genesis_event(body)
                        store._conn.execute(
                            "INSERT INTO genesis_seeds VALUES (?, ?, ?, ?)",
                            (
                                body["seed_index"],
                                body["subject_rev"],
                                body["genesis_digest"],
                                int(body["position"]),
                            ),
                        )
                    store._conn.execute(
                        "INSERT INTO events VALUES (?, ?, ?)",
                        (int(body["position"]), item["event_digest"], dumps(body)),
                    )
                if exported["end"] != str(store.position):
                    raise ChainError("exported end does not match event replay")
                actual_heads = store._heads_at(store.position)
                claimed_heads = [
                    Head(MemoryClass(item["spine_class"]), item["object_id"], item["revision_id"], int(item["head_seq"]))
                    for item in exported["heads"]
                ]
                if actual_heads != claimed_heads:
                    raise ChainError("exported heads do not match event replay")
                store._conn.executemany(
                    "INSERT INTO heads VALUES (?, ?, ?, ?)",
                    [
                        (head.spine_class.value, head.object_id, head.revision_id, head.head_seq)
                        for head in actual_heads
                    ],
                )
                report = store.verify_chain()
                if not report.ok or report.chain_head != exported["chain_head"]:
                    raise ChainError(report.error or "exported chain head mismatch")
            return store


def decision_body(
    request: PromotionRequest,
    owner_approval: Mapping[str, Any] | None = None,
    *,
    outcome: str = "PROMOTE",
) -> dict[str, Any]:
    """Build the frozen unsigned decision body for a durable request."""
    approval_digest = None
    if owner_approval is not None:
        approval = validate("spine.owner_approval", dict(owner_approval))
        approval_digest = digest_text(object_digest("spine.owner_approval", approval))
    return validate(
        "spine.promotion_decision",
        {
            "schema": "wwaa-poc/spine.promotion_decision/1",
            "decision_id": request.request_id,
            "target_revision_digest": request.target_revision_id,
            "expected_head_digest": request.expected_head,
            "spine_class": request.target_class.value,
            "outcome": outcome,
            "owner_approval_digest": approval_digest,
            "bom_digest": None,
        },
    )


def _load(raw: bytes | str) -> dict[str, Any]:
    data = bytes(raw) if isinstance(raw, (bytes, bytearray, memoryview)) else str(raw).encode("utf-8")
    value = loads_strict(data, reject_noncanonical=True)
    if not isinstance(value, dict):
        raise ChainError("stored canonical value is not an object")
    return value


def _optional_load(raw: bytes | None) -> dict[str, Any] | None:
    return None if raw is None else _load(raw)

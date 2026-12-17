"""Single-writer SQLite implementation of the SPINE governed memory store."""

from __future__ import annotations

import sqlite3
import threading
from collections.abc import Collection, Iterator, Mapping
from contextlib import contextmanager
from copy import deepcopy
from pathlib import Path
from typing import Any

from wwaa_core.canonical import dumps, loads_strict
from wwaa_core.dst import digest, digest_text, object_digest, parse_digest_text
from wwaa_core.spine._crypto import SignatureRejected, verify_decision, verify_owner_approval
from wwaa_core.spine._pending_contract import EVENT_EXPORT_SCHEMA, PAYLOAD_TAG, PROMOTION_REQUESTED
from wwaa_core.spine.model import (
    ChainReport,
    CommitResult,
    Head,
    KeySnapshot,
    MemoryClass,
    MemoryEvent,
    PromotionRequest,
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

    def __init__(self, expected: str | None, actual: str | None) -> None:
        self.expected = expected
        self.actual = actual
        super().__init__(f"head conflict: expected {expected}, actual {actual}")


class ChainError(ValueError):
    """The event chain or content-addressed storage failed verification."""


_SCHEMA = """
CREATE TABLE IF NOT EXISTS revisions (
    revision_id TEXT PRIMARY KEY,
    object_id TEXT NOT NULL,
    spine_class TEXT NOT NULL,
    header_jcs BLOB NOT NULL,
    payload_jcs BLOB NOT NULL,
    record_position INTEGER NOT NULL UNIQUE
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
CREATE TRIGGER IF NOT EXISTS requests_no_update BEFORE UPDATE ON requests
BEGIN SELECT RAISE(ABORT, 'requests are immutable'); END;
CREATE TRIGGER IF NOT EXISTS requests_no_delete BEFORE DELETE ON requests
BEGIN SELECT RAISE(ABORT, 'requests are immutable'); END;
CREATE TRIGGER IF NOT EXISTS decisions_no_update BEFORE UPDATE ON decisions
BEGIN SELECT RAISE(ABORT, 'decisions are immutable'); END;
CREATE TRIGGER IF NOT EXISTS decisions_no_delete BEFORE DELETE ON decisions
BEGIN SELECT RAISE(ABORT, 'decisions are immutable'); END;
CREATE TRIGGER IF NOT EXISTS events_no_update BEFORE UPDATE ON events
BEGIN SELECT RAISE(ABORT, 'events are immutable'); END;
CREATE TRIGGER IF NOT EXISTS events_no_delete BEFORE DELETE ON events
BEGIN SELECT RAISE(ABORT, 'events are immutable'); END;
"""


class Store:
    """A domain-agnostic governed memory authority for one tenant.

    ``capture`` is the only public ingress for outside material and always
    creates an Episode. Every mutating call uses ``BEGIN IMMEDIATE``. The node
    must still authenticate callers; this core object enforces the explicit
    ``ingest`` capability passed to its ingress methods (spec pp.85 and 101).
    """

    def __init__(self, path: str | Path = ":memory:", *, tenant: str = "acct-a") -> None:
        self.tenant = tenant
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(str(path), isolation_level=None, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA foreign_keys = ON")
        self._conn.execute("PRAGMA journal_mode = WAL")
        self._conn.execute("PRAGMA synchronous = FULL")
        self._conn.executescript(_SCHEMA)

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
        return digest_text(digest(PAYLOAD_TAG, dumps(dict(payload))))

    @staticmethod
    def _revision_id(header: Mapping[str, Any]) -> str:
        return digest_text(object_digest("spine.revision", dict(header)))

    @staticmethod
    def _event_digest(body: Mapping[str, Any]) -> str:
        return digest_text(object_digest("spine.memory_event", dict(body)))

    def _last_position(self) -> int:
        row = self._conn.execute("SELECT COALESCE(MAX(position), 0) FROM events").fetchone()
        return int(row[0])

    def chain_head(self) -> str | None:
        """Return the last event digest, or null for an empty store."""
        row = self._conn.execute("SELECT event_digest FROM events ORDER BY position DESC LIMIT 1").fetchone()
        return None if row is None else str(row[0])

    @property
    def position(self) -> int:
        """The current stream watermark."""
        return self._last_position()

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
        if event_type != PROMOTION_REQUESTED:
            body = validate("spine.memory_event", body)
        else:
            # PROMOTION_REQUESTED is the one pending event token. The remaining
            # shape is identical to the frozen memory-event record.
            validate("spine.memory_event", {**body, "event_type": "EVALUATED"})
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
        if source.status is not RevisionStatus.CAPTURED:
            raise PromotionError("only captured, otherwise undecided evidence can be requested")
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
            self._append_event(PROMOTION_REQUESTED, source_revision_id, request_id)
        return request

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

    def commit_promotion(
        self,
        decision: Mapping[str, Any],
        signature: Mapping[str, Any],
        snapshot: KeySnapshot,
        *,
        owner_approval: Mapping[str, Any] | None = None,
        owner_signature: Mapping[str, Any] | None = None,
    ) -> CommitResult:
        """Verify and commit the second step of a promotion or rejection.

        A Procedures commit additionally requires a cold-root signature over an
        owner approval naming the exact target revision (design brief; spec
        pp.85 and 87 separates proposal authority from commit authority).
        """
        decision_id = str(decision.get("decision_id", ""))
        with self._write():
            request = self.request(decision_id)
            if snapshot.keyset["account_id"] != self.tenant:
                raise SignatureRejected("snapshot belongs to another tenant")
            at_position = self._last_position() + 1
            body = verify_decision(decision, signature, snapshot, at_position=at_position)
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
                    at_position=at_position,
                )
            current = self.head(request.target_class, request.object_id)
            actual = None if current is None else current.revision_id
            if actual != request.expected_head:
                raise HeadConflict(request.expected_head, actual)
            self._insert_decision(body, signature, owner_approval, owner_signature, at_position)
            if body["outcome"] == "REJECT":
                event = self._append_event("REJECTED", request.source_revision_id, request.request_id)
                return CommitResult(request.target_revision_id, event.position, 0 if current is None else current.head_seq)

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

    def events(self, *, after: int = 0, until: int | None = None) -> list[MemoryEvent]:
        """Return the inclusive stream range ``after + 1`` through ``until``."""
        end = self._last_position() if until is None else until
        rows = self._conn.execute(
            "SELECT body_jcs, event_digest FROM events WHERE position > ? AND position <= ? ORDER BY position",
            (after, end),
        ).fetchall()
        return [MemoryEvent(_load(row["body_jcs"]), str(row["event_digest"])) for row in rows]

    def verify_chain(self) -> ChainReport:
        """Check event order, links, digests, and every content-addressed revision."""
        checked = 0
        previous: str | None = None
        try:
            rows = self._conn.execute("SELECT * FROM events ORDER BY position").fetchall()
            for expected, row in enumerate(rows, 1):
                if int(row["position"]) != expected:
                    raise ChainError(f"event position gap or reorder at {expected}")
                body = _load(row["body_jcs"])
                if body["event_type"] != PROMOTION_REQUESTED:
                    validate("spine.memory_event", body)
                else:
                    validate("spine.memory_event", {**body, "event_type": "EVALUATED"})
                if body["prev_digest"] != previous:
                    raise ChainError(f"broken predecessor link at position {expected}")
                if self._event_digest(body) != row["event_digest"]:
                    raise ChainError(f"event digest mismatch at position {expected}")
                previous = str(row["event_digest"])
                checked = expected
            for row in self._conn.execute("SELECT * FROM revisions ORDER BY record_position"):
                header = _load(row["header_jcs"])
                payload = _load(row["payload_jcs"])
                if self._revision_id(header) != row["revision_id"]:
                    raise ChainError(f"revision id mismatch at position {row['record_position']}")
                if self._payload_digest(payload) != header["payload_digest"]:
                    raise ChainError(f"payload digest mismatch at position {row['record_position']}")
                event = self._conn.execute(
                    "SELECT body_jcs FROM events WHERE position = ?", (row["record_position"],)
                ).fetchone()
                if event is None or _load(event[0])["subject_rev"] != row["revision_id"]:
                    raise ChainError(f"revision append missing at position {row['record_position']}")
            return ChainReport(True, checked, previous)
        except Exception as exc:
            return ChainReport(False, checked, previous, str(exc))

    def assert_chain(self) -> None:
        """Raise ``ChainError`` with the first failed integrity check."""
        report = self.verify_chain()
        if not report.ok:
            raise ChainError(report.error)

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
            if not is_capture and kind != "PROMOTED":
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
        snapshot: KeySnapshot,
        *,
        path: str | Path = ":memory:",
    ) -> Store:
        """Replay a full range into a fresh store and re-verify every decision.

        Only a range starting at event 1 is a complete replay. The resulting
        heads and chain digest must equal the exported claims. This method is a
        deterministic local replay, not a cross-node trust or writer-fence protocol.
        """
        if exported.get("schema") != EVENT_EXPORT_SCHEMA or exported.get("start") != "1":
            raise ChainError("replay requires the PoC export schema and event 1")
        store = cls(path, tenant=str(exported["tenant"]))
        try:
            with store._write():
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
                    at_position = int(item["commit_position"])
                    body = verify_decision(item["body"], item["signature"], snapshot, at_position=at_position)
                    if body["spine_class"] == MemoryClass.PROCEDURES.value and body["outcome"] == "PROMOTE":
                        verify_owner_approval(
                            item["owner_approval"],
                            item["owner_signature"],
                            body,
                            snapshot,
                            at_position=at_position,
                        )
                    store._insert_decision(
                        body,
                        item["signature"],
                        item["owner_approval"],
                        item["owner_signature"],
                        at_position,
                    )
                for item in exported["events"]:
                    body = item["body"]
                    store._conn.execute(
                        "INSERT INTO events VALUES (?, ?, ?)",
                        (int(body["position"]), item["event_digest"], dumps(body)),
                    )
                report = store.verify_chain()
                if not report.ok or report.chain_head != exported["chain_head"]:
                    raise ChainError(report.error or "exported chain head mismatch")
                actual_heads = store._heads_at(int(exported["end"]))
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
            return store
        except Exception:
            store.close()
            raise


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

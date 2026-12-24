"""Local, single-writer WWAP-COMMERCE-CLOSE/1.0 fixture.

A principal's journal and all three effect owners share one SQLite transaction.
Only the owner service can submit a previously prepared instruction. There is
no delegation, external payment, offline execution or imported writer state.
The signing key and test units belong exclusively to this disposable fixture.
"""

from __future__ import annotations

import base64
import hashlib
import json
import sqlite3
import time
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import uuid4

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from wwaa_core.canonical import MAX_SAFE_INTEGER, dumps

PROFILE = "WWAP-COMMERCE-CLOSE/1.0"
DOMAIN = PROFILE.encode() + b"\x00"
ROLES = ("ORDER", "INVENTORY", "PAYMENT")
UNUSED = "FENCED_UNUSED"
FINAL = "EFFECT_FINAL"
REVERSED = "EFFECT_REVERSED"
PENDING = "PENDING"
REPLACEMENT_PRICE = 8
Record = dict[str, Any]


class Conflict(ValueError):
    """Reject a transition without changing an existing reservation.

    ``operation_id`` names the operation that stands in the way, when there is one.
    """

    def __init__(self, message: str, *, operation_id: str | None = None) -> None:
        super().__init__(message)
        self.operation_id = operation_id


def _digest(obj: Any) -> str:
    return "shake256:" + hashlib.shake_256(dumps(obj)).hexdigest(48)


def _time(t: int) -> str:
    return datetime.fromtimestamp(t, UTC).isoformat()


_SCHEMA = """
CREATE TABLE IF NOT EXISTS authority (
    singleton INTEGER PRIMARY KEY CHECK(singleton=1), signer BLOB NOT NULL,
    scope TEXT NOT NULL, budget INTEGER NOT NULL, policy TEXT NOT NULL, stamp TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS witness.head (
    singleton INTEGER PRIMARY KEY CHECK(singleton=1), stamp TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS operations (
    op TEXT PRIMARY KEY, generation INTEGER NOT NULL UNIQUE,
    predecessor TEXT UNIQUE, target TEXT NOT NULL, units INTEGER NOT NULL,
    expires INTEGER NOT NULL, recovery_until INTEGER NOT NULL,
    instruction TEXT NOT NULL, signature TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS decisions (
    op TEXT NOT NULL REFERENCES operations, version INTEGER NOT NULL,
    disposition TEXT NOT NULL, fee INTEGER NOT NULL, stamp INTEGER NOT NULL,
    evidence TEXT NOT NULL, bundle TEXT NOT NULL, PRIMARY KEY(op,version)
);
CREATE TABLE IF NOT EXISTS inventory (
    target TEXT PRIMARY KEY, op TEXT NOT NULL UNIQUE REFERENCES operations
);
CREATE TABLE IF NOT EXISTS journal (
    op TEXT NOT NULL REFERENCES operations, kind TEXT NOT NULL, units INTEGER NOT NULL,
    PRIMARY KEY(op,kind)
);
CREATE TABLE IF NOT EXISTS review (
    op TEXT NOT NULL REFERENCES operations, evidence TEXT NOT NULL, PRIMARY KEY(op,evidence)
);
"""

_COMMANDS = """
CREATE TABLE IF NOT EXISTS commands (
    op TEXT NOT NULL REFERENCES operations, request_id TEXT NOT NULL,
    action TEXT NOT NULL, intent_digest TEXT NOT NULL, version INTEGER NOT NULL,
    PRIMARY KEY(op,request_id), FOREIGN KEY(op,version) REFERENCES decisions
)
"""


_PREPARATIONS = """
CREATE TABLE IF NOT EXISTS preparations (
    request_id TEXT PRIMARY KEY, request_digest TEXT NOT NULL,
    op TEXT NOT NULL UNIQUE REFERENCES operations
)
"""


def _now(sample: int | None) -> int:
    # Calls from the listener sample the clock *after* taking the writer lock.
    return int(time.time()) if sample is None else sample


class LocalCommerce:
    """One exclusive choice, test asset and principal per new fixture file."""

    def __init__(self, path: Path, *, budget: int = 10, policy: str = "net") -> None:
        if policy not in ("net", "gross") or type(budget) is not int or not 0 <= budget <= MAX_SAFE_INTEGER:
            raise ValueError("Invalid mandate")
        self.path = path
        self.witness = path.with_name(path.name + ".writer.sqlite")
        create = not path.exists() and not self.witness.exists()
        if create:
            path.touch(mode=0o600, exist_ok=False)
            self.witness.touch(mode=0o600, exist_ok=False)
        with self.transaction(create=create) as db:
            if create:
                for statement in _SCHEMA.split(";"):
                    db.execute(statement)
                stamp = uuid4().hex
                db.execute(
                    "INSERT INTO authority VALUES (1,?,?,?,?,?)",
                    (Ed25519PrivateKey.generate().private_bytes_raw(), uuid4().hex, budget, policy, stamp),
                )
                db.execute("INSERT INTO witness.head VALUES (1,?)", (stamp,))
            # Existing v5.6 journals keep their signed decisions unchanged.
            db.execute(_COMMANDS)
            db.execute(_PREPARATIONS)
            authority = db.execute("SELECT * FROM authority").fetchone()
            self._key = Ed25519PrivateKey.from_private_bytes(authority["signer"])
            self.public_key = base64.b64encode(self._key.public_key().public_bytes_raw()).decode()
            self.scope = authority["scope"]
            self.budget = authority["budget"]
            self.policy = authority["policy"]

    @contextmanager
    def transaction(self, *, readonly: bool = False, create: bool = False) -> Iterator[sqlite3.Connection]:
        # A separate high-water mark catches a stale primary file. Restoring
        # both files, or allowing execution on clones, is outside this model.
        if not self.path.exists() or not self.witness.exists():
            raise Conflict("Missing writer witness or journal")
        db = sqlite3.connect(self.path.resolve().as_uri() + "?mode=rw", isolation_level=None, uri=True)
        db.row_factory = sqlite3.Row
        try:
            db.execute("ATTACH DATABASE ? AS witness", (self.witness.resolve().as_uri() + "?mode=rw",))
            for store in ("main", "witness"):
                if db.execute(f"PRAGMA {store}.journal_mode").fetchone()[0] != "delete":
                    raise Conflict("The writer requires SQLite rollback journals")
            db.execute("PRAGMA foreign_keys=ON")
            if readonly:
                db.execute("PRAGMA query_only=ON")
            db.execute("BEGIN" if readonly else "BEGIN IMMEDIATE")
            if (
                not create
                and not db.execute("SELECT 1 FROM authority JOIN witness.head USING(stamp)").fetchone()
            ):
                raise Conflict("Stale writer. Recover the current journal before resuming")
            yield db
            if db.total_changes and not create:
                stamp = uuid4().hex
                db.execute("UPDATE authority SET stamp=?", (stamp,))
                db.execute("UPDATE witness.head SET stamp=?", (stamp,))
            db.commit()
        finally:
            db.close()

    def _sign(self, payload: Record, domain: bytes = DOMAIN) -> str:
        return base64.b64encode(self._key.sign(domain + dumps(payload))).decode()

    def _verify(self, payload: Record, signature: str, domain: bytes = DOMAIN) -> None:
        try:
            self._key.public_key().verify(base64.b64decode(signature, validate=True), domain + dumps(payload))
        except (InvalidSignature, ValueError, TypeError) as exc:
            raise Conflict("Unverified evidence") from exc

    def _current(self, db: sqlite3.Connection, op: str) -> sqlite3.Row:
        row = db.execute("SELECT * FROM operations WHERE op=?", (op,)).fetchone()
        if row is None:
            raise Conflict("Unknown operation")
        instruction = json.loads(row["instruction"])
        self._verify(instruction, row["signature"], b"demo-intent\x00")
        binding = {
            "original_operation_id": op,
            "principal_scope": self.scope,
            "provider_id": row["target"],
            "units": row["units"],
            "expires": row["expires"],
            "recovery_until": row["recovery_until"],
            "generation": row["generation"],
            "slice_id": "line-1",
            "term_cid": _digest({"fee": min(2, row["units"]), "asset": "TEST", "policy": self.policy}),
            "quote_digest": _digest(
                {"provider": row["target"], "units": row["units"], "expires": row["expires"]}
            ),
            "owner_set_digest": _digest({"owner": self.public_key, "roles": list(ROLES), "children": []}),
        }
        if "choice_id" in instruction:
            binding.update(choice_id=self.scope, predecessor=row["predecessor"])
        if any(instruction.get(key) != value for key, value in binding.items()):
            raise Conflict("Instruction differs from reserved scope")
        return row

    def _funding(self, db: sqlite3.Connection) -> tuple[int, int]:
        # The owner can release its reservation after the recovery deadline.
        # The broker still has to retain that exposure for supervised review.
        # UNION counts each disputed slot once, even with several contradictions.
        retained, spent = db.execute(
            """WITH disputed AS (
                   SELECT op FROM review UNION
                   SELECT op FROM decisions WHERE json_extract(evidence, '$.recovery')='COVERAGE_BREACH'
               )
               SELECT
                 (SELECT coalesce(sum(units),0) FROM operations WHERE op IN (SELECT op FROM disputed)),
                 (SELECT coalesce(sum(units),0) FROM journal WHERE op NOT IN (SELECT op FROM disputed)
                    AND (kind!='REFUND' OR ?='net'))""",
            (self.policy,),
        ).fetchone()
        return max(0, self.budget - spent - retained), retained

    def prepare(
        self, target: str, now: int | None = None, *, previous: str | None = None,
        previous_generation: int | None = None, confirm_need: bool = False, units: int = REPLACEMENT_PRICE,
        request_id: str | None = None,
    ) -> str:
        """Reserve and sign an independent instruction, never dispatch it.

        The same ``request_id`` with the same request returns the operation that
        the first call created. With a different request it is a ``Conflict``.
        """
        if target not in ("A", "B", "C") or type(units) is not int or not 0 <= units <= self.budget:
            raise Conflict("Invalid offer")
        if request_id is not None and (
            not isinstance(request_id, str) or not request_id.strip() or len(request_id) > 128
        ):
            raise Conflict("Invalid command identifier")
        request_digest = _digest({
            "target": target, "previous": previous, "previous_generation": previous_generation,
            "confirm_need": confirm_need, "units": units,
        })
        with self.transaction() as db:
            now = _now(now)
            made = db.execute("SELECT * FROM preparations WHERE request_id=?", (request_id,)).fetchone()
            if made:
                if made["request_digest"] != request_digest:
                    raise Conflict(
                        "Command identifier already bound to a different request", operation_id=made["op"]
                    )
                return made["op"]
            head = db.execute("SELECT * FROM operations ORDER BY generation DESC LIMIT 1").fetchone()
            if (head["op"] if head else None) != previous:
                raise Conflict("Choice already advanced", operation_id=head["op"] if head else None)
            if head:
                if type(previous_generation) is not int or previous_generation != head["generation"]:
                    raise Conflict("Expected choice generation required")
                if confirm_need is not True:
                    raise Conflict("Confirm the remaining need before replacing")
                if not self._view(db, self._current(db, head["op"]), now)["closed"]:
                    raise Conflict("Existing operation still excludes replacement", operation_id=head["op"])
            elif previous_generation is not None or confirm_need:
                raise Conflict("Initial reservation cannot replace a choice")
            available, retained = self._funding(db)
            if retained or db.execute("SELECT 1 FROM review").fetchone() or available < units:
                raise Conflict("Review pending or insufficient mandate")
            op = uuid4().hex
            generation = head["generation"] + 1 if head else 1
            expires = now + 300
            instruction = {
                "original_operation_id": op,
                "principal_scope": self.scope,
                "choice_id": self.scope,
                "predecessor": previous,
                "provider_id": target,
                "slice_id": "line-1",
                "term_cid": _digest({"fee": min(2, units), "asset": "TEST", "policy": self.policy}),
                "quote_digest": _digest({"provider": target, "units": units, "expires": expires}),
                "owner_set_digest": _digest({"owner": self.public_key, "roles": list(ROLES), "children": []}),
                "expires": expires,
                "recovery_until": now + 3600,
                "units": units,
                "generation": generation,
            }
            db.execute(
                "INSERT INTO operations VALUES (?,?,?,?,?,?,?,?,?)",
                (
                    op,
                    generation,
                    previous,
                    target,
                    units,
                    expires,
                    now + 3600,
                    dumps(instruction).decode(),
                    self._sign(instruction, b"demo-intent\x00"),
                ),
            )
            db.execute("INSERT INTO journal VALUES (?, 'RESERVE', ?)", (op, units))
            if request_id is not None:
                db.execute("INSERT INTO preparations VALUES (?,?,?)", (request_id, request_digest, op))
            return op

    def _receipt_body(self, row: sqlite3.Row, role: str, decision: Record) -> Record:
        op = row["op"]
        action = json.loads(row["instruction"])
        outcome = decision["disposition"]
        issuer = _digest({"owner": self.public_key, "role": role})
        body = {
            "schema": PROFILE,
            "role": role,
            "issuer_id": issuer,
            "owner_operation_id": f"{role}:{op}",
            "owner_epoch": "1",
            "action_intent_digest": _digest(action),
            **{
                k: action[k]
                for k in (
                    "original_operation_id",
                    "principal_scope",
                    "provider_id",
                    "term_cid",
                    "quote_digest",
                    "slice_id",
                    "owner_set_digest",
                )
            },
            "fence_version": str(decision["version"]),
            "effective_at": _time(decision["stamp"]),
            "disposition": outcome,
            "reason": {
                PENDING: "NO_FINAL_RESULT",
                UNUSED: "CLOSED_BEFORE_USE",
                FINAL: "ACCEPTED",
                REVERSED: "COMPENSATED",
            }[outcome],
            "effect_refs": [] if outcome in (PENDING, UNUSED) else [f"{role}:{op}:1"],
            "evidence_digests": [_digest(decision)],
            "child_refs": [],
        }
        if outcome == REVERSED:
            body["effect_refs"].append(f"{role}:{op}:2")
        if outcome == UNUSED or (outcome == REVERSED and "request_id" in decision):
            body["close_request_id"] = decision.get("request_id", f"close:{op}")
        if outcome in (FINAL, REVERSED):
            body["reservation_id"] = f"allocation:{op}"
            body["payment_operation_id"] = f"PAYMENT:{op}"
        return body

    def _receipt(self, row: sqlite3.Row, role: str, decision: Record) -> Record:
        body = self._receipt_body(row, role, decision)
        return {**body, "signature": self._sign(body)}

    def _validate(self, row: sqlite3.Row, bundle: list[Record], decision: Record) -> None:
        if len(bundle) != len(ROLES):
            raise Conflict("Incomplete coverage")
        for role, receipt in zip(ROLES, bundle, strict=True):
            expected = self._receipt_body(row, role, decision)
            body = dict(receipt)
            signature = body.pop("signature", "")
            self._verify(body, signature)
            if dumps(body) != dumps(expected):
                raise Conflict("Evidence differs from the sealed decision")

    def _view(
        self, db: sqlite3.Connection, row: sqlite3.Row, now: int, *, publish: bool = False,
    ) -> Record:
        op = row["op"]
        records = db.execute("SELECT * FROM decisions WHERE op=? ORDER BY version", (op,)).fetchall()
        history = []
        for saved in records:
            decision, bundle = json.loads(saved["evidence"]), json.loads(saved["bundle"])
            version = len(history) + 1
            expected_prior = _digest(history[-1]["decision"]) if history else None
            if (
                saved["version"] != version
                or any(saved[k] != decision.get(k) for k in ("op", "version", "disposition", "fee", "stamp"))
                or decision.get("previous") != expected_prior
                or (version == 1 and saved["disposition"] not in (FINAL, UNUSED))
                or (version > 1 and (version != 2 or saved["disposition"] != REVERSED
                                     or history[-1]["decision"]["disposition"] != FINAL))
            ):
                raise Conflict("Decision history does not match this operation")
            if isinstance(bundle, dict):
                # A crash between commit and delivery leaves a sealed outbox.
                # STATUS can reconstruct identical receipts without a write.
                bodies = [self._receipt_body(row, role, decision) for role in ROLES]
                self._verify({"bodies": bodies}, bundle.get("seal", ""), b"demo-outbox\x00")
                bundle = [self._receipt(row, role, decision) for role in ROLES]
                if publish:
                    db.execute(
                        "UPDATE decisions SET bundle=? WHERE op=? AND version=?",
                        (dumps(bundle).decode(), op, version),
                    )
            self._validate(row, bundle, decision)
            history.append({"decision": decision, "receipts": bundle})
        if not records:
            observation = {"version": 0, "op": op, "stamp": now, "disposition": PENDING}
            history.append(
                {"decision": observation, "receipts": [self._receipt(row, r, observation) for r in ROLES]}
            )
        latest = history[-1]["decision"]
        outcome = latest["disposition"]
        accounting = dict(db.execute("SELECT kind,units FROM journal WHERE op=?", (op,)))
        expected = latest["accounting"] if records else {"RESERVE": row["units"]}
        if accounting != expected:
            raise Conflict("Accounting differs from the reserved or committed amount")
        state = "OK"
        if db.execute("SELECT 1 FROM review").fetchone():
            state = "REVIEW"
        elif latest.get("recovery") == "COVERAGE_BREACH":
            state = "COVERAGE_BREACH"
        elif outcome == PENDING:
            state = "COVERAGE_BREACH" if now >= row["recovery_until"] else "UNRESOLVED"
        available, retained = self._funding(db)
        if state == "COVERAGE_BREACH" and outcome == PENDING:
            retained += row["units"]  # still reserved, already counted in available
        return {
            "operation_id": op,
            "profile": PROFILE,
            "target": row["target"],
            "generation": row["generation"],
            "disposition": outcome,
            "closed": outcome in (UNUSED, REVERSED) and state == "OK",
            "current": not db.execute("SELECT 1 FROM operations WHERE predecessor=?", (op,)).fetchone(),
            "recovery": state,
            "executable": state == "UNRESOLVED" and now < row["expires"],
            "held_for_review": retained,
            "replacement_funded": state == "OK" and available >= REPLACEMENT_PRICE,
            "replacement_price": REPLACEMENT_PRICE,
            "review_evidence": [
                json.loads(r[0]) for r in db.execute("SELECT evidence FROM review WHERE op=? ORDER BY evidence", (op,))
            ],
            "next_check": _time(now + 60) if state != "OK" else None,
            "instruction": json.loads(row["instruction"]),
            "instruction_signature": row["signature"],
            "owner_key": self.public_key,
            "history": history,
            "available": available,
            "intent_digest": _digest(json.loads(row["instruction"])),
            "accounting": accounting,
        }

    def status(self, op: str, now: int) -> Record:
        with self.transaction(readonly=True) as db:
            return self._view(db, self._current(db, op), now)

    def timeline(self, now: int) -> list[Record]:
        with self.transaction(readonly=True) as db:
            return [
                self._view(db, self._current(db, r["op"]), now)
                for r in db.execute("SELECT op FROM operations ORDER BY generation DESC")
            ]

    def submit(
        self, op: str, action: str, now: int | None = None, *,
        intent_digest: str, request_id: str | None = None,
    ) -> Record:
        """Serialize every effect against the owner fence, replying only after commit."""
        if action not in ("EXECUTE", "CLOSE", "REVERSE"):
            raise Conflict("Unsupported action")
        key = f"{action}:{op}" if request_id is None else request_id
        if not isinstance(key, str) or not key.strip() or len(key) > 128:
            raise Conflict("Invalid command identifier")
        with self.transaction() as db:
            now = _now(now)
            row = self._current(db, op)
            if intent_digest != _digest(json.loads(row["instruction"])):
                raise Conflict("Different original intent")
            saved = db.execute("SELECT * FROM commands WHERE op=? AND request_id=?", (op, key)).fetchone()
            if saved and (saved["action"] != action or saved["intent_digest"] != intent_digest):
                raise Conflict("Command identifier already bound to a different request")
            current = self._view(db, row, now, publish=True)
            outcome = current["disposition"]
            if current["recovery"] == "REVIEW":
                raise Conflict("Manual review required")
            if saved:
                return self._ack(current, request_id, saved["version"])
            fee = 0
            units = row["units"]
            if action == "REVERSE":
                if outcome != FINAL:
                    raise Conflict("A remedy requires a confirmed, unreversed effect")
                result = REVERSED
                fee = min(2, units)
                db.execute("DELETE FROM inventory WHERE op=?", (op,))
                db.execute("INSERT INTO journal VALUES (?, 'REFUND', ?)", (op, fee - units))
            elif outcome != PENDING:
                # An old packet can recover the refusal but can never create a new effect.
                version = current["history"][-1]["decision"]["version"]
                db.execute("INSERT INTO commands VALUES (?,?,?,?,?)", (op, key, action, intent_digest, version))
                return self._ack(current, request_id, version)
            elif action == "CLOSE":
                result = UNUSED
            elif action == "EXECUTE" and now < row["expires"]:
                result = FINAL
                db.execute("INSERT INTO inventory VALUES (?,?)", (row["target"], op))
                db.execute("INSERT INTO journal VALUES (?, 'CAPTURE', ?)", (op, units))
            else:
                raise Conflict("No executable authority, reconcile or request closure")
            if outcome == PENDING:
                db.execute("INSERT INTO journal VALUES (?, 'RELEASE', ?)", (op, -units))
            version = 2 if result == REVERSED else 1
            decision = {
                "op": op,
                "request_id": key,
                "version": version,
                "stamp": now,
                "disposition": result,
                "fee": fee,
                "recovery": current["recovery"] if current["recovery"] == "COVERAGE_BREACH" else None,
                "previous": _digest(current["history"][-1]["decision"]) if version == 2 else None,
                "accounting": dict(db.execute("SELECT kind,units FROM journal WHERE op=?", (op,))),
            }
            # Seal the exact response inputs under a private outbox domain.
            # Owner receipts must never be signed before the effect is durable.
            bodies = [self._receipt_body(row, role, decision) for role in ROLES]
            outbox = {"seal": self._sign({"bodies": bodies}, b"demo-outbox\x00")}
            db.execute(
                "INSERT INTO decisions VALUES (?,?,?,?,?,?,?)",
                (
                    op,
                    version,
                    result,
                    fee,
                    now,
                    dumps(decision).decode(),
                    dumps(outbox).decode(),
                ),
            )
            db.execute("INSERT INTO commands VALUES (?,?,?,?,?)", (op, key, action, intent_digest, version))
        with self.transaction() as db:
            view = self._view(db, self._current(db, op), now, publish=True)
        return self._ack(view, request_id, version)

    @staticmethod
    def _ack(view: Record, request_id: str | None, version: int) -> Record:
        # A retry after reversal acknowledges the original version while
        # showing the newer state. Both signed decisions remain in history.
        if request_id is not None:
            view["acknowledgement"] = {"request_id": request_id, "version": version}
        return view

    def compare_export(self, op: str, evidence: list[Record], now: int) -> bool:
        """An import cannot acquire writer rights. Compare with the live owner first."""
        with self.transaction(readonly=True) as db:
            row = self._current(db, op)
            view = self._view(db, row, now)
            if not view["current"] or not view["closed"] or len(evidence) != len(view["history"]):
                return False
            for record, known in zip(evidence, view["history"], strict=True):
                self._validate(row, record["receipts"], known["decision"])
            return dumps(evidence) == dumps(view["history"])

    def report_conflict(self, op: str, receipt: Record, now: int) -> None:
        """Preserve an authenticated same-scope contradiction for manual review."""
        with self.transaction() as db:
            row = self._current(db, op)
            current = self._view(db, row, now)
            body = dict(receipt)
            signature = body.pop("signature", "")
            self._verify(body, signature)
            if body.get("role") not in ROLES:
                raise Conflict("Unknown role")
            expected = current["history"][-1]["receipts"][ROLES.index(body["role"])]
            for key in (
                "schema",
                "issuer_id",
                "provider_id",
                "principal_scope",
                "owner_operation_id",
                "original_operation_id",
                "slice_id",
                "owner_epoch",
                "owner_set_digest",
                "action_intent_digest",
                "quote_digest",
                "term_cid",
            ):
                if body.get(key) != expected[key]:
                    raise Conflict("Different authority or scope")
            # A reversal preserves the original use. Neither a later refund
            # nor the order of the reports can erase an incompatible fence.
            used = (FINAL, REVERSED)
            if not (
                (current["disposition"] == UNUSED and body.get("disposition") in used)
                or (current["disposition"] in used and body.get("disposition") == UNUSED)
            ):
                raise Conflict("No conflicting final effect")
            db.execute("INSERT OR IGNORE INTO review VALUES (?,?)", (op, dumps(receipt).decode()))

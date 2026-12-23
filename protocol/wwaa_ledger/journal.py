"""Append-only double-entry SQLite journal.

One connection is one replica. ``apply`` is the only writer of economic
state. Re-submitting an operation id returns the stored result and inserts
nothing, so a lost acknowledgement is safe to retry (the idempotency rule
cited from the public draft at p.126).

The issuer account stores the positive supply. Every other account stores a
non-negative ``booked`` amount. After every committed operation the two
sides are equal. ``CREDIT`` increases a normal account and ``DEBIT``
increases the issuer; the opposite direction decreases it.
"""

from __future__ import annotations

import sqlite3
from collections import defaultdict
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from wwaa_core.canonical import dumps, loads_strict, parse_amount
from wwaa_core.errors import ReasonCode
from wwaa_core.vouch.holds import HOLD_RULES_VERSION

from wwaa_ledger.sql import SCHEMA_SQL
from wwaa_ledger.sql.effects import (
    AccountDraft,
    BondDraft,
    BudgetDraft,
    Effect,
    HoldDraft,
    PolicyDraft,
    PostingDraft,
    open_claims_wire,
)

_ISSUER = "issuer"
_COMMONS = frozenset({"commons:collector", "commons:reserve"})
_ZERO_POSTING = frozenset({"CLOCK_ADVANCE", "DECISION_RECORD", "POLICY_UPDATE"})
_REQUIRED_TABLES = frozenset(
    {
        "ledger_clock",
        "accounts",
        "transactions",
        "postings",
        "holds",
        "bonds",
        "budgets",
        "policy_state",
        "decisions",
        "sweep_keys",
    }
)
_REQUIRED_INDEXES = frozenset({"postings_by_account"})
_REQUIRED_TRIGGERS = frozenset(
    {
        "transactions_no_update",
        "transactions_no_delete",
        "postings_no_update",
        "postings_no_delete",
    }
)


def budget_authority_key(account_id: str, mandate_digest: str) -> str:
    """Return the account-scoped journal budget row key (Ruling 18 R4)."""
    if not account_id or not mandate_digest:
        raise JournalError("budget account_id and mandate_digest must be non-empty")
    return f"{account_id}:{mandate_digest}"


class JournalError(Exception):
    """The operation was refused. Nothing from it was committed."""

    def __init__(self, message: str, *, reason: ReasonCode | None = None) -> None:
        self.reason = reason
        super().__init__(message)


class IdempotencyConflict(JournalError):
    """The same operation id or idempotency key arrived with a different body.

    The public spelling ``IDEMPOTENCY_KEY_REUSED`` lives on ``ApiErrorCode``,
    not on ``ReasonCode``. This package keeps the exception and leaves
    ``reason`` empty until the two enums agree. See CHANGE REQUESTS.
    """

    def __init__(self, message: str = "operation id was reused with a different body") -> None:
        super().__init__(message, reason=None)


class StalePolicyEpoch(JournalError):
    """The policy update's expected epoch is not the epoch stored now."""

    def __init__(self, message: str = "policy epoch compare-and-swap failed") -> None:
        super().__init__(message, reason=ReasonCode.POLICY_EPOCH_CAS_CONFLICT)


class ClockRejected(JournalError):
    """The clock move is not the next epoch, or a hold is still open at its limit."""


class AccountView(tuple):
    """A stored account. ``version`` is the balance version a sweep must quote."""

    account_ref: str
    asset_id: str
    exponent: int
    kind: str
    booked: int
    ref_epoch: int
    version: int

    def __new__(
        cls,
        account_ref: str,
        asset_id: str,
        exponent: int,
        kind: str,
        booked: int,
        ref_epoch: int,
        version: int,
    ) -> AccountView:
        return tuple.__new__(cls, (account_ref, asset_id, exponent, kind, booked, ref_epoch, version))

    @property
    def account_ref(self) -> str:  # type: ignore[no-redef]
        return self[0]

    @property
    def asset_id(self) -> str:  # type: ignore[no-redef]
        return self[1]

    @property
    def exponent(self) -> int:  # type: ignore[no-redef]
        return self[2]

    @property
    def kind(self) -> str:  # type: ignore[no-redef]
        return self[3]

    @property
    def booked(self) -> int:  # type: ignore[no-redef]
        return self[4]

    @property
    def ref_epoch(self) -> int:  # type: ignore[no-redef]
        return self[5]

    @property
    def version(self) -> int:  # type: ignore[no-redef]
        return self[6]


def _account_view(row: sqlite3.Row) -> AccountView:
    return AccountView(
        row["account_ref"],
        row["asset_id"],
        int(row["exponent"]),
        row["kind"],
        int(row["booked"]),
        int(row["ref_epoch"]),
        int(row["version"]),
    )


def _hold_draft(row: sqlite3.Row) -> HoldDraft:
    return HoldDraft(
        hold_id=row["hold_id"],
        asset_id=row["asset_id"],
        payer_account=row["payer_account"],
        payee_account=row["payee_account"],
        hold_account=row["hold_account"],
        lien_account=row["lien_account"],
        bond_account=row["bond_account"],
        principal=int(row["principal"]),
        carry=int(row["carry"]),
        reference=int(row["reference"]),
        booked=int(row["booked"]),
        ref_epoch=int(row["ref_epoch"]),
        lien_booked=int(row["lien_booked"]),
        lien_ref=int(row["lien_ref"]),
        opened_epoch=int(row["opened_epoch"]),
        limit_epoch=int(row["limit_epoch"]),
        funded_epoch=int(row["funded_epoch"]),
        default_action=row["default_action"],
        frozen_slice=int(row["frozen_slice"]),
        slice_id=row["slice_id"],
        frozen_account=row["frozen_account"],
        status=row["status"],
        term_cid=row["term_cid"],
        dispatch_digest=row["dispatch_digest"],
        budget_authority_id=row["budget_authority_id"],
        bond_lien_released=(
            None if row["bond_lien_released"] is None else int(row["bond_lien_released"])
        ),
        open_claims=tuple(
            (claim["account_ref"], parse_amount(claim["amount"]))
            for claim in loads_strict(row["open_claims"].encode("ascii"), reject_noncanonical=True)
        ),
    )


def _bond_draft(row: sqlite3.Row) -> BondDraft:
    return BondDraft(
        bond_account=row["bond_account"],
        frozen_account=row["frozen_account"],
        terms_digest=row["terms_digest"],
        loss_unit=int(row["loss_unit"]),
        cap_amount=int(row["cap_amount"]),
        response_window=int(row["response_window"]),
        claimant_account=row["claimant_account"],
        free_booked=int(row["free_booked"]),
        free_ref=int(row["free_ref"]),
        frozen_booked=int(row["frozen_booked"]),
        frozen_ref=int(row["frozen_ref"]),
        slashed_findings=int(row["slashed_findings"]),
        freeze_epoch=None if row["freeze_epoch"] is None else int(row["freeze_epoch"]),
        freeze_decision=row["freeze_decision"],
    )


def _budget_draft(row: sqlite3.Row) -> BudgetDraft:
    return BudgetDraft(
        authority_id=row["authority_id"],
        asset_id=row["asset_id"],
        cap=int(row["cap"]),
        held=int(row["held"]),
        carry=int(row["carry"]),
        settled=int(row["settled"]),
        fees=int(row["fees"]),
    )


def _policy_draft(row: sqlite3.Row) -> PolicyDraft:
    return PolicyDraft(
        account_id=row["account_id"],
        policy_epoch=int(row["policy_epoch"]),
        keyset_commitment=row["keyset_commitment"],
        active_policy_root=row["active_policy_root"],
        predecessor_update_digest=row["predecessor_update_digest"],
        checkpoint_digest=row["checkpoint_digest"],
        update_digest=row["update_digest"],
    )


class StoredOperation(tuple):
    """The row written for an operation id, including its canonical result."""

    tx_id: str
    op: str
    principal_id: str
    idem_key: str
    payload_digest: str
    body_digest: str
    ledger_epoch: int
    result_json: str

    def __new__(cls, row: sqlite3.Row) -> StoredOperation:
        return tuple.__new__(
            cls,
            (
                row["tx_id"],
                row["op"],
                row["principal_id"],
                row["idem_key"],
                row["payload_digest"],
                row["body_digest"],
                int(row["ledger_epoch"]),
                row["result_json"],
            ),
        )

    @property
    def tx_id(self) -> str:  # type: ignore[no-redef]
        return self[0]

    @property
    def op(self) -> str:  # type: ignore[no-redef]
        return self[1]

    @property
    def principal_id(self) -> str:  # type: ignore[no-redef]
        return self[2]

    @property
    def idem_key(self) -> str:  # type: ignore[no-redef]
        return self[3]

    @property
    def payload_digest(self) -> str:  # type: ignore[no-redef]
        return self[4]

    @property
    def body_digest(self) -> str:  # type: ignore[no-redef]
        return self[5]

    @property
    def ledger_epoch(self) -> int:  # type: ignore[no-redef]
        return self[6]

    @property
    def result_json(self) -> str:  # type: ignore[no-redef]
        return self[7]


class Journal:
    """One replica of the book. Open a fresh or existing database and apply operations to it."""

    def __init__(
        self,
        connection: sqlite3.Connection,
        *,
        ledger_principal: str | None = None,
    ) -> None:
        self._conn = connection
        self._ledger_principal = ledger_principal

    @property
    def ledger_principal(self) -> str | None:
        """Configured ledger authority principal id, or ``None`` for standalone mode."""
        return self._ledger_principal

    @classmethod
    def open(
        cls,
        path: str | Path = ":memory:",
        *,
        check_same_thread: bool = True,
        ledger_principal: str | None = None,
    ) -> Journal:
        """Open a journal, installing the schema atomically on a fresh database.

        An existing database must have been written under the current hold rules.
        Nothing is migrated: the old rows do not say what the new rules need.
        Every required table, index, append-only trigger, and the
        ``ledger_clock`` singleton row must be present; an incomplete or
        corrupted schema raises ``JournalError`` (Ruling 18 R13).
        """
        connection = sqlite3.connect(
            str(path),
            isolation_level=None,
            check_same_thread=check_same_thread,
        )
        connection.row_factory = sqlite3.Row
        try:
            connection.execute("PRAGMA foreign_keys = ON")
            rows = connection.execute(
                "SELECT type, name FROM sqlite_master "
                "WHERE type IN ('table', 'index', 'trigger') AND name NOT LIKE 'sqlite_%'"
            ).fetchall()
            if not rows:
                try:
                    connection.executescript(
                        f"BEGIN IMMEDIATE;\n{SCHEMA_SQL}\n"
                        f"PRAGMA user_version = {HOLD_RULES_VERSION};\nCOMMIT;"
                    )
                except Exception:
                    if connection.in_transaction:
                        connection.execute("ROLLBACK")
                    raise
            else:
                tables = {str(r["name"]) for r in rows if r["type"] == "table"}
                indexes = {str(r["name"]) for r in rows if r["type"] == "index"}
                triggers = {str(r["name"]) for r in rows if r["type"] == "trigger"}
                missing: list[str] = []
                for name in sorted(_REQUIRED_TABLES - tables):
                    missing.append(f"table:{name}")
                for name in sorted(_REQUIRED_INDEXES - indexes):
                    missing.append(f"index:{name}")
                for name in sorted(_REQUIRED_TRIGGERS - triggers):
                    missing.append(f"trigger:{name}")
                if missing:
                    raise JournalError(
                        "incomplete journal schema: missing " + ", ".join(missing)
                    )
                written = int(connection.execute("PRAGMA user_version").fetchone()[0])
                if written != HOLD_RULES_VERSION:
                    raise JournalError(
                        f"this journal was written under hold rules {f'version {written}' if written else 'without a version'}, "
                        f"this code has version {HOLD_RULES_VERSION}; it cannot be opened or replayed, "
                        "start with fresh volumes"
                    )
                clock_row = connection.execute(
                    "SELECT epoch FROM ledger_clock WHERE singleton = 1"
                ).fetchone()
                if clock_row is None:
                    raise JournalError("incomplete journal schema: ledger_clock row is missing")
        except Exception:
            connection.close()
            raise
        return cls(connection, ledger_principal=ledger_principal)

    def close(self) -> None:
        """Close the connection. Further calls fail."""
        self._conn.close()

    def __enter__(self) -> Journal:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    @property
    def connection(self) -> sqlite3.Connection:
        """The raw connection. Direct UPDATE or DELETE of the journal hits the triggers."""
        return self._conn

    def apply(
        self,
        transaction: Mapping[str, Any],
        payload: Mapping[str, Any],
        supplement: Mapping[str, Any] | None = None,
    ) -> Any:
        """Apply one operation. See ``wwaa_ledger.apply.apply``."""
        from wwaa_ledger.apply import apply as apply_operation

        return apply_operation(self, transaction, payload, supplement)

    @contextmanager
    def _write(self) -> Iterator[sqlite3.Connection]:
        self._conn.execute("BEGIN IMMEDIATE")
        try:
            yield self._conn
        except Exception:
            self._conn.execute("ROLLBACK")
            raise
        else:
            self._conn.execute("COMMIT")

    def clock(self) -> int:
        """The logical epoch. It starts at 0 and moves only forward, one epoch at a time."""
        row = self._conn.execute("SELECT epoch FROM ledger_clock WHERE singleton = 1").fetchone()
        if row is None:
            raise JournalError("ledger clock is missing")
        return int(row["epoch"])

    def account(self, account_ref: str) -> AccountView | None:
        """The stored account, or ``None`` when it has never been posted to."""
        row = self._conn.execute("SELECT * FROM accounts WHERE account_ref = ?", (account_ref,)).fetchone()
        return None if row is None else _account_view(row)

    def accounts(self) -> tuple[AccountView, ...]:
        """Every account, ordered by reference."""
        rows = self._conn.execute("SELECT * FROM accounts ORDER BY account_ref").fetchall()
        return tuple(_account_view(row) for row in rows)

    def hold(self, hold_id: str) -> HoldDraft | None:
        """One hold projection, or ``None``."""
        row = self._conn.execute("SELECT * FROM holds WHERE hold_id = ?", (hold_id,)).fetchone()
        return None if row is None else _hold_draft(row)

    def holds(self) -> tuple[HoldDraft, ...]:
        """Every hold, ordered by id."""
        rows = self._conn.execute("SELECT * FROM holds ORDER BY hold_id").fetchall()
        return tuple(_hold_draft(row) for row in rows)

    def bond(self, bond_account: str) -> BondDraft | None:
        """One bond projection, or ``None``."""
        row = self._conn.execute("SELECT * FROM bonds WHERE bond_account = ?", (bond_account,)).fetchone()
        return None if row is None else _bond_draft(row)

    def bond_by_frozen(self, frozen_account: str) -> BondDraft | None:
        """The bond whose frozen account is ``frozen_account``."""
        row = self._conn.execute(
            "SELECT * FROM bonds WHERE frozen_account = ?",
            (frozen_account,),
        ).fetchone()
        return None if row is None else _bond_draft(row)

    def bonds(self) -> tuple[BondDraft, ...]:
        """Every bond, ordered by the free-cover account."""
        rows = self._conn.execute("SELECT * FROM bonds ORDER BY bond_account").fetchall()
        return tuple(_bond_draft(row) for row in rows)

    def budget(self, authority_id: str) -> BudgetDraft | None:
        """One budget authority row by stored key, or ``None``."""
        row = self._conn.execute("SELECT * FROM budgets WHERE authority_id = ?", (authority_id,)).fetchone()
        return None if row is None else _budget_draft(row)

    def budget_for(self, account_id: str, mandate_digest: str) -> BudgetDraft | None:
        """One account-scoped budget row by ``(account_id, mandate_digest)`` (Ruling 18 R4)."""
        return self.budget(budget_authority_key(account_id, mandate_digest))

    def register_budget(
        self,
        account_id: str,
        mandate_digest: str,
        asset_id: str,
        cap: int,
    ) -> BudgetDraft:
        """Seed or verify an account-scoped budget row before holds bind to it (Ruling 18 R4)."""
        if type(cap) is not int or cap < 0:
            raise JournalError("budget cap must be a non-negative integer")
        scoped_key = budget_authority_key(account_id, mandate_digest)
        existing = self.budget(scoped_key)
        if existing is not None:
            if existing.cap != cap or existing.asset_id != asset_id:
                raise JournalError("budget cap does not match the stored authority")
            return existing
        draft = BudgetDraft(scoped_key, asset_id, cap, 0, 0, 0, 0)
        with self._write():
            self._upsert_budget(draft)
        return draft

    def budgets(self) -> tuple[BudgetDraft, ...]:
        """Every budget authority, ordered by id."""
        rows = self._conn.execute("SELECT * FROM budgets ORDER BY authority_id").fetchall()
        return tuple(_budget_draft(row) for row in rows)

    def policy(self, account_id: str) -> PolicyDraft | None:
        """The attested policy epoch for an account, or ``None`` (treated as epoch 0)."""
        row = self._conn.execute("SELECT * FROM policy_state WHERE account_id = ?", (account_id,)).fetchone()
        return None if row is None else _policy_draft(row)

    def policies(self) -> tuple[PolicyDraft, ...]:
        """Every policy row, ordered by account id."""
        rows = self._conn.execute("SELECT * FROM policy_state ORDER BY account_id").fetchall()
        return tuple(_policy_draft(row) for row in rows)

    def decision(self, decision_digest: str) -> int | None:
        """The valuation epoch of a recorded decision, or ``None``."""
        row = self._conn.execute(
            "SELECT ledger_epoch FROM decisions WHERE decision_digest = ?",
            (decision_digest,),
        ).fetchone()
        return None if row is None else int(row["ledger_epoch"])

    def decisions(self) -> tuple[tuple[str, int], ...]:
        """Recorded decision digests in digest order, each with its valuation epoch."""
        rows = self._conn.execute(
            "SELECT decision_digest, ledger_epoch FROM decisions ORDER BY decision_digest"
        ).fetchall()
        return tuple((row["decision_digest"], int(row["ledger_epoch"])) for row in rows)

    def sweep_known(self, accrual_key: str) -> bool:
        """True when this accrual key has already posted a sweep."""
        row = self._conn.execute("SELECT 1 FROM sweep_keys WHERE accrual_key = ?", (accrual_key,)).fetchone()
        return row is not None

    def operation(self, tx_id: str) -> StoredOperation | None:
        """The stored operation, or ``None``."""
        row = self._conn.execute("SELECT * FROM transactions WHERE tx_id = ?", (tx_id,)).fetchone()
        return None if row is None else StoredOperation(row)

    def paid_to_payer(self, tx_id: str) -> int | None:
        """What this operation gave the payer of its hold; ``None`` if it closed no part of a hold.

        A share of the rights fee that the same account earned is not in it. The postings cannot
        show the difference, because a posting does not say what it is for.
        """
        stored = self.operation(tx_id)
        if stored is None:
            return None
        paid = loads_strict(stored.result_json.encode("utf-8"))["effects"].get("payer_amount")
        return None if paid is None else int(paid)

    def operation_by_idem(self, principal_id: str, op: str, idem_key: str) -> StoredOperation | None:
        """The operation stored under this principal, opcode and idempotency key."""
        row = self._conn.execute(
            "SELECT * FROM transactions WHERE principal_id = ? AND op = ? AND idem_key = ?",
            (principal_id, op, idem_key),
        ).fetchone()
        return None if row is None else StoredOperation(row)

    def operations(self) -> tuple[StoredOperation, ...]:
        """Operations in commit order."""
        rows = self._conn.execute("SELECT * FROM transactions ORDER BY rowid").fetchall()
        return tuple(StoredOperation(row) for row in rows)

    def postings_for(self, tx_id: str) -> tuple[sqlite3.Row, ...]:
        """Postings of one transaction, in ordinal order."""
        return tuple(
            self._conn.execute(
                "SELECT * FROM postings WHERE tx_id = ? ORDER BY ordinal",
                (tx_id,),
            ).fetchall()
        )

    def posting_count(self) -> int:
        """How many posting rows exist. A replay does not change this."""
        row = self._conn.execute("SELECT COUNT(*) AS n FROM postings").fetchone()
        return int(row["n"])

    def transaction_count(self) -> int:
        """How many transactions have been committed."""
        row = self._conn.execute("SELECT COUNT(*) AS n FROM transactions").fetchone()
        return int(row["n"])

    def due_holds(self) -> tuple[HoldDraft, ...]:
        """Open holds whose time limit is the current epoch or already behind it.

        Advancing the clock past that epoch is refused until a terminal
        operation runs. A read does not change the hold.
        """
        epoch = self.clock()
        return tuple(
            hold for hold in self.holds() if hold.status == "open" and hold.limit_epoch <= epoch
        )

    def commit(self, record: Mapping[str, Any], effect: Effect) -> None:
        """Insert one operation. Rolls back unless the postings match the new balances."""
        self._assert_postings(effect)
        try:
            with self._write():
                self._assert_postings(effect)
                self._insert_transaction(record)
                self._insert_postings(str(record["tx_id"]), effect.postings)
                self._upsert_accounts(effect.accounts)
                if effect.hold is not None:
                    self._upsert_hold(effect.hold)
                if effect.bond is not None:
                    self._upsert_bond(effect.bond)
                if effect.budget is not None:
                    self._upsert_budget(effect.budget)
                if effect.policy is not None:
                    self._upsert_policy(effect.policy)
                if effect.decision_digest is not None:
                    self._conn.execute(
                        "INSERT INTO decisions (decision_digest, tx_id, ledger_epoch) VALUES (?, ?, ?)",
                        (effect.decision_digest, record["tx_id"], record["ledger_epoch"]),
                    )
                if effect.sweep_key is not None:
                    self._conn.execute(
                        "INSERT INTO sweep_keys (accrual_key, tx_id) VALUES (?, ?)",
                        (effect.sweep_key, record["tx_id"]),
                    )
                if effect.clock is not None:
                    if effect.clock < self.clock():
                        raise ClockRejected("clock would move backwards")
                    self._conn.execute("UPDATE ledger_clock SET epoch = ? WHERE singleton = 1", (effect.clock,))
                self._assert_conservation()
                self._assert_projections()
        except sqlite3.IntegrityError as exc:
            text = str(exc).lower()
            if "unique" in text:
                raise IdempotencyConflict("operation id or idempotency key collided") from exc
            raise

    def verify_conservation(self) -> None:
        """Raise unless the issuer supply equals the sum of every other booked balance."""
        self._assert_conservation()

    def verify(self) -> None:
        """Replay every posting from an empty book and compare it with the stored accounts.

        Also checks each transaction is balanced, append-only triggers are
        installed, and the hold and bond projections match their accounts.
        """
        self._assert_triggers()
        balances: dict[str, int] = defaultdict(int)
        kinds: dict[str, str] = {}
        for operation in self.operations():
            rows = self.postings_for(operation.tx_id)
            # A slice freeze is a flag and moves no value.
            if operation.op in _ZERO_POSTING or operation.op == "HOLD_FREEZE_SLICE":
                if rows:
                    raise JournalError(f"{operation.tx_id} is a zero-posting operation with postings")
                continue
            if len(rows) < 2:
                raise JournalError(f"{operation.tx_id} has fewer than two postings")
            credit: dict[tuple[str, int], int] = defaultdict(int)
            debit: dict[tuple[str, int], int] = defaultdict(int)
            for row in rows:
                amount = int(row["amount"])
                if amount < 0:
                    raise JournalError("posting amount is negative")
                key = (row["asset_id"], int(row["exponent"]))
                if row["direction"] == "CREDIT":
                    credit[key] += amount
                elif row["direction"] == "DEBIT":
                    debit[key] += amount
                else:
                    raise JournalError("posting direction is not CREDIT or DEBIT")
                sign = 1 if row["direction"] == "CREDIT" else -1
                if row["account_ref"] == _ISSUER:
                    sign = -sign
                balances[row["account_ref"]] += sign * amount
                kinds[row["account_ref"]] = row["account_ref"]
            for key in set(credit) | set(debit):
                if credit[key] != debit[key]:
                    raise JournalError(f"{operation.tx_id} does not balance")
        stored = {row.account_ref: row for row in self.accounts()}
        for ref, booked in balances.items():
            if booked < 0:
                raise JournalError(f"replay produced a negative balance for {ref}")
            row = stored.get(ref)
            if booked == 0 and row is None:
                continue
            if row is None or row.booked != booked:
                raise JournalError(f"replay does not match the stored balance of {ref}")
        for ref, row in stored.items():
            if balances.get(ref, 0) != row.booked:
                raise JournalError(f"stored balance of {ref} has no matching replay")
        self._assert_conservation()
        self._assert_projections()

    def _assert_triggers(self) -> None:
        rows = self._conn.execute(
            "SELECT name FROM sqlite_master WHERE type = 'trigger' ORDER BY name"
        ).fetchall()
        found = {row["name"] for row in rows}
        required = {
            "transactions_no_update",
            "transactions_no_delete",
            "postings_no_update",
            "postings_no_delete",
        }
        if not required <= found:
            raise JournalError("append-only triggers are missing")

    def _assert_conservation(self) -> None:
        issuer = 0
        others = 0
        for row in self.accounts():
            if row.booked < 0:
                raise JournalError("negative booked balance")
            if row.account_ref == _ISSUER:
                issuer += row.booked
            else:
                others += row.booked
        if issuer != others:
            raise JournalError("issued supply does not equal the sum of balances")

    def _assert_projections(self) -> None:
        for hold in self.holds():
            self._assert_match(hold.hold_account, hold.booked, hold.ref_epoch)
            self._assert_match(hold.lien_account, hold.lien_booked, hold.lien_ref)
            if hold.status != "open" and (hold.booked or hold.lien_booked or hold.carry or hold.reference):
                raise JournalError(f"closed hold {hold.hold_id} still has a balance")
        for bond in self.bonds():
            self._assert_match(bond.bond_account, bond.free_booked, bond.free_ref)
            self._assert_match(bond.frozen_account, bond.frozen_booked, bond.frozen_ref)

    def _assert_match(self, account_ref: str, booked: int, ref_epoch: int) -> None:
        row = self.account(account_ref)
        stored_booked = 0 if row is None else row.booked
        stored_ref = ref_epoch if row is None else row.ref_epoch
        if stored_booked != booked or (row is not None and stored_ref != ref_epoch):
            raise JournalError(f"projection for {account_ref} does not match the account")

    def _assert_postings(self, effect: Effect) -> None:
        deltas: dict[str, int] = {}
        credit: dict[tuple[str, int], int] = defaultdict(int)
        debit: dict[tuple[str, int], int] = defaultdict(int)
        for posting in effect.postings:
            if posting.amount < 0:
                raise JournalError("posting amount is negative")
            if posting.direction not in ("CREDIT", "DEBIT"):
                raise JournalError("posting direction is not CREDIT or DEBIT")
            if posting.account_ref in _COMMONS and posting.direction == "DEBIT" and posting.amount:
                raise JournalError("commons accounts are never debited")
            key = (posting.asset_id, posting.exponent)
            if posting.direction == "CREDIT":
                credit[key] += posting.amount
            else:
                debit[key] += posting.amount
            sign = 1 if posting.direction == "CREDIT" else -1
            if posting.account_ref == _ISSUER:
                sign = -sign
            deltas[posting.account_ref] = deltas.get(posting.account_ref, 0) + sign * posting.amount
        for key in set(credit) | set(debit):
            if credit[key] != debit[key]:
                raise JournalError("postings do not sum to zero")
        drafts = {draft.account_ref: draft for draft in effect.accounts}
        for ref, delta in deltas.items():
            current = self.account(ref)
            before = 0 if current is None else current.booked
            after = drafts[ref].booked if ref in drafts else before
            if after != before + delta:
                raise JournalError(f"booked change for {ref} does not match its postings")
        for ref, draft in drafts.items():
            if ref in deltas:
                continue
            current = self.account(ref)
            before = 0 if current is None else current.booked
            if draft.booked != before:
                raise JournalError(f"booked change for {ref} has no posting")
            if draft.booked < 0:
                raise JournalError("negative booked balance")

    def _insert_transaction(self, record: Mapping[str, Any]) -> None:
        self._conn.execute(
            """
            INSERT INTO transactions (
                tx_id, op, idem_key, principal_id, payload_digest, reversal_of,
                decision_ref, ledger_epoch, body_digest, result_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                record["tx_id"],
                record["op"],
                record["idem_key"],
                record["principal_id"],
                record["payload_digest"],
                record["reversal_of"],
                record["decision_ref"],
                record["ledger_epoch"],
                record["body_digest"],
                record["result_json"],
            ),
        )

    def _insert_postings(self, tx_id: str, postings: tuple[PostingDraft, ...]) -> None:
        for ordinal, posting in enumerate(postings):
            if posting.amount == 0:
                raise JournalError("a stored posting must be positive")
            self._conn.execute(
                """
                INSERT INTO postings (
                    tx_id, ordinal, account_ref, asset_id, exponent, direction, amount
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    tx_id,
                    ordinal,
                    posting.account_ref,
                    posting.asset_id,
                    posting.exponent,
                    posting.direction,
                    posting.amount,
                ),
            )

    def _upsert_accounts(self, accounts: tuple[AccountDraft, ...]) -> None:
        for draft in accounts:
            if draft.booked < 0 or draft.ref_epoch < 0:
                raise JournalError("account draft is negative")
            current = self.account(draft.account_ref)
            if current is None:
                self._conn.execute(
                    """
                    INSERT INTO accounts (
                        account_ref, asset_id, exponent, kind, booked, ref_epoch, version
                    ) VALUES (?, ?, ?, ?, ?, ?, 1)
                    """,
                    (
                        draft.account_ref,
                        draft.asset_id,
                        draft.exponent,
                        draft.kind,
                        draft.booked,
                        draft.ref_epoch,
                    ),
                )
                continue
            if current.asset_id != draft.asset_id or current.exponent != draft.exponent:
                raise JournalError(f"asset of {draft.account_ref} changed")
            if current.kind != draft.kind:
                raise JournalError(f"kind of {draft.account_ref} changed")
            self._conn.execute(
                """
                UPDATE accounts
                SET booked = ?, ref_epoch = ?, version = version + 1
                WHERE account_ref = ?
                """,
                (draft.booked, draft.ref_epoch, draft.account_ref),
            )

    def _upsert_hold(self, hold: HoldDraft) -> None:
        self._conn.execute(
            """
            INSERT INTO holds (
                hold_id, asset_id, payer_account, payee_account, hold_account, lien_account,
                bond_account, principal, carry, reference, booked, ref_epoch, lien_booked, lien_ref,
                opened_epoch, limit_epoch, funded_epoch, default_action, frozen_slice, slice_id,
                frozen_account, status, term_cid, dispatch_digest, budget_authority_id,
                bond_lien_released, open_claims
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(hold_id) DO UPDATE SET
                payee_account = excluded.payee_account,
                principal = excluded.principal,
                carry = excluded.carry,
                reference = excluded.reference,
                booked = excluded.booked,
                ref_epoch = excluded.ref_epoch,
                lien_booked = excluded.lien_booked,
                lien_ref = excluded.lien_ref,
                default_action = excluded.default_action,
                frozen_slice = excluded.frozen_slice,
                slice_id = excluded.slice_id,
                frozen_account = excluded.frozen_account,
                status = excluded.status,
                budget_authority_id = excluded.budget_authority_id,
                bond_lien_released = excluded.bond_lien_released,
                open_claims = excluded.open_claims
            """,
            (
                hold.hold_id,
                hold.asset_id,
                hold.payer_account,
                hold.payee_account,
                hold.hold_account,
                hold.lien_account,
                hold.bond_account,
                hold.principal,
                hold.carry,
                hold.reference,
                hold.booked,
                hold.ref_epoch,
                hold.lien_booked,
                hold.lien_ref,
                hold.opened_epoch,
                hold.limit_epoch,
                hold.funded_epoch,
                hold.default_action,
                hold.frozen_slice,
                hold.slice_id,
                hold.frozen_account,
                hold.status,
                hold.term_cid,
                hold.dispatch_digest,
                hold.budget_authority_id,
                hold.bond_lien_released,
                dumps(open_claims_wire(hold.open_claims)).decode("ascii"),
            ),
        )

    def _upsert_bond(self, bond: BondDraft) -> None:
        self._conn.execute(
            """
            INSERT INTO bonds (
                bond_account, frozen_account, terms_digest, loss_unit, cap_amount,
                response_window, claimant_account, free_booked, free_ref, frozen_booked,
                frozen_ref, slashed_findings, freeze_epoch, freeze_decision
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(bond_account) DO UPDATE SET
                free_booked = excluded.free_booked,
                free_ref = excluded.free_ref,
                frozen_booked = excluded.frozen_booked,
                frozen_ref = excluded.frozen_ref,
                slashed_findings = excluded.slashed_findings,
                freeze_epoch = excluded.freeze_epoch,
                freeze_decision = excluded.freeze_decision
            """,
            (
                bond.bond_account,
                bond.frozen_account,
                bond.terms_digest,
                bond.loss_unit,
                bond.cap_amount,
                bond.response_window,
                bond.claimant_account,
                bond.free_booked,
                bond.free_ref,
                bond.frozen_booked,
                bond.frozen_ref,
                bond.slashed_findings,
                bond.freeze_epoch,
                bond.freeze_decision,
            ),
        )

    def _upsert_budget(self, budget: BudgetDraft) -> None:
        self._conn.execute(
            """
            INSERT INTO budgets (
                authority_id, asset_id, cap, held, carry, settled, fees, in_flight, spent
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(authority_id) DO UPDATE SET
                held = excluded.held,
                carry = excluded.carry,
                settled = excluded.settled,
                fees = excluded.fees,
                in_flight = excluded.in_flight,
                spent = excluded.spent
            """,
            (
                budget.authority_id,
                budget.asset_id,
                budget.cap,
                budget.held,
                budget.carry,
                budget.settled,
                budget.fees,
                budget.in_flight,
                budget.spent,
            ),
        )

    def _upsert_policy(self, policy: PolicyDraft) -> None:
        self._conn.execute(
            """
            INSERT INTO policy_state (
                account_id, policy_epoch, keyset_commitment, active_policy_root,
                predecessor_update_digest, checkpoint_digest, update_digest
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(account_id) DO UPDATE SET
                policy_epoch = excluded.policy_epoch,
                keyset_commitment = excluded.keyset_commitment,
                active_policy_root = excluded.active_policy_root,
                predecessor_update_digest = excluded.predecessor_update_digest,
                checkpoint_digest = excluded.checkpoint_digest,
                update_digest = excluded.update_digest
            """,
            (
                policy.account_id,
                policy.policy_epoch,
                policy.keyset_commitment,
                policy.active_policy_root,
                policy.predecessor_update_digest,
                policy.checkpoint_digest,
                policy.update_digest,
            ),
        )

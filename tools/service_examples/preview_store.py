"""One demo quote, one local effect. SQLite's rollback journal covers both files."""

import sqlite3
from contextlib import closing, contextmanager

import wwap_core as core


@contextmanager
def database(folder, *, create=False):
    # Opening an existing provider must never silently create empty books.
    mode = "rwc" if create else "rw"

    def uri(name):
        return (folder / name).resolve().as_uri() + "?mode=" + mode

    with closing(sqlite3.connect(uri("book.db"), uri=True)) as db:
        db.execute("ATTACH DATABASE ? AS note", (uri("note.db"),))
        # SQLite can commit attached files together when neither uses WAL.
        for schema in ("main", "note"):
            if db.execute(f"PRAGMA {schema}.journal_mode").fetchone()[0] != "delete":
                raise core.Refused("BUSY", "expected rollback journals")
            db.execute(f"PRAGMA {schema}.synchronous=FULL")
        db.execute("BEGIN IMMEDIATE")
        with db:
            yield db


def initialize(folder, quote):
    """Explicit provisioning only. Never called on restart."""
    with database(folder, create=True) as db:
        db.execute("CREATE TABLE service (quote BLOB)")
        db.execute("INSERT INTO service VALUES (?)", (core.canonical(quote),))
        db.execute("""CREATE TABLE decisions (
                      provider TEXT, caller TEXT, operation_key TEXT,
                      quote TEXT UNIQUE, acceptance TEXT, response BLOB,
                      PRIMARY KEY (provider, caller, operation_key))""")
        # Append-only, deliberately no uniqueness constraint masking double work.
        db.execute("CREATE TABLE effects (preview BLOB)")
        db.execute("CREATE TABLE questions (caller TEXT, nonce TEXT, PRIMARY KEY (caller, nonce))")
        for schema in ("main", "note"):
            db.execute(f"CREATE TABLE {schema}.latest (number INTEGER, digest TEXT)")
            db.execute(f"INSERT INTO {schema}.latest VALUES (0, ?)", (core.digest(quote),))


def exchange(folder, record, at, calculate):
    """The caller has verified the signature and pinned both parties before entry."""
    asking = record["type"] == "wwap.lookup"
    scope = (record["audience"], record["caller"], record["operation_key"])
    digest = record["acceptance_digest"] if asking else core.digest(record)
    try:
        with database(folder) as db:
            local = db.execute("SELECT * FROM main.latest").fetchone()
            if not local or local != db.execute("SELECT * FROM note.latest").fetchone():
                # All quotes in this one-quote example predate the loss (WIR-053).
                raise core.Refused("BUSY" if asking else "QUOTE_EXPIRED", "incomplete history")
            quote = core.parse(db.execute("SELECT quote FROM service").fetchone()[0])
            if scope[:2] != (quote["issuer"], quote["caller"]):
                raise core.Refused("BINDING_MISMATCH")
            row = db.execute("""SELECT acceptance, response FROM decisions
                                WHERE provider=? AND caller=? AND operation_key=?""", scope).fetchone()
            if asking:
                if abs(core.instant(record["issued_at"]) - core.instant(at)) > core.SKEW:
                    raise core.Refused("NOT_CURRENT")
                try:
                    db.execute("INSERT INTO questions VALUES (?, ?)", (record["caller"], record["nonce"]))
                except sqlite3.IntegrityError as exc:
                    raise core.Refused("NOT_CURRENT") from exc
                event = core.canonical(record)
            elif row:
                if row[0] != digest:
                    raise core.Refused("OPERATION_KEY_CONFLICT")
                return core.parse(row[1])
            else:
                if not core.names(record["quote_digest"], quote):
                    raise core.Refused("BINDING_MISMATCH")
                if db.execute("SELECT 1 FROM decisions WHERE quote=?", (core.digest(quote),)).fetchone():
                    raise core.Refused("OPERATION_KEY_CONFLICT")
                result = calculate(quote)
                event = core.canonical(result)
                db.execute("INSERT INTO effects VALUES (?)", (core.unb64(result["content"]),))
                db.execute("INSERT INTO decisions VALUES (?, ?, ?, ?, ?, ?)",
                           (*scope, core.digest(quote), digest, event))
            # The change note lives outside the file used for backups.
            change = (local[0] + 1, core.raw_digest(local[1].encode() + event))
            for schema in ("main", "note"):
                db.execute(f"UPDATE {schema}.latest SET number=?, digest=?", change)
    except sqlite3.Error as exc:
        raise core.Refused("BUSY", "provider storage unavailable") from exc
    # Even an unanswered authenticated lookup consumes its nonce (WIR-038).
    if not asking:
        return result
    if not row:
        raise core.Refused("OPERATION_NOT_FOUND")
    if row[0] != digest:
        raise core.Refused("OPERATION_KEY_CONFLICT")
    return core.parse(row[1])

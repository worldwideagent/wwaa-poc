"""The application database is separate from the agents. This worker has no SDK dependency."""
import json
import os
import secrets
import sqlite3
import sys
from contextlib import contextmanager
from pathlib import Path

from catalog import BY_SERVICE, CUSTOMER, FULFIL, evidence, refund_units, releases

LOST = 73
REFUSED = 3


class Declined(Exception):
    """The application positively declined the action before committing it."""


def create(path: Path):
    path.touch(mode=0o600, exist_ok=False)
    with connection(path) as db:
        db.executescript("""
            CREATE TABLE bookings(
                id TEXT PRIMARY KEY, provider TEXT NOT NULL, customer TEXT NOT NULL, purchase TEXT NOT NULL,
                service TEXT NOT NULL, state TEXT NOT NULL, proof TEXT,
                refund TEXT NOT NULL DEFAULT 'none' CHECK(refund IN ('none','due','confirmed')),
                UNIQUE(provider, customer, purchase)
            ) STRICT;
            CREATE TABLE occupied(
                provider TEXT NOT NULL, service TEXT NOT NULL, unit TEXT NOT NULL,
                booking TEXT NOT NULL REFERENCES bookings(id), PRIMARY KEY(provider, service, unit)
            ) STRICT;
            CREATE TABLE decisions(
                provider TEXT NOT NULL, customer TEXT NOT NULL, operation TEXT NOT NULL,
                service TEXT NOT NULL, request TEXT NOT NULL, reply TEXT NOT NULL,
                PRIMARY KEY(provider, customer, operation)
            ) STRICT;
        """)


@contextmanager
def connection(path):
    # A missing book must not look like a new business with all its stock available.
    db = sqlite3.connect(Path(path).resolve().as_uri() + "?mode=rw", uri=True, isolation_level=None)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA foreign_keys=ON")
    try:
        yield db
    finally:
        db.close()


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)


def available(path, provider, offer):
    with connection(path) as db:
        db.execute("BEGIN")
        return not any(db.execute("SELECT 1 FROM occupied WHERE provider=? AND service=? AND unit=?",
                                  (provider, offer.service, unit)).fetchone() for unit in offer.slots)


def count_bookings(path, provider):
    with connection(path) as db:
        return db.execute("SELECT COUNT(*) FROM bookings WHERE provider=?", (provider,)).fetchone()[0]


def _decision(db, scope, service, request):
    row = db.execute("SELECT * FROM decisions WHERE provider=? AND customer=? AND operation=?", scope).fetchone()
    if row is None:
        return None
    if row["service"] != service or row["request"] != encode(request):
        raise Declined("The same operation already has different terms")
    return json.loads(row["reply"])


def lookup(path, scope, service, request):
    """Read only. Absence alone cannot prove that a worker will never finish."""
    with connection(path) as db:
        return _decision(db, scope, service, request)


def _reserve(db, scope, offer, request):
    if encode(request) != encode(offer.request):
        raise Declined("This offer is for a different request")
    reference = secrets.token_hex(12)
    db.execute("INSERT INTO bookings(id,provider,customer,purchase,service,state) VALUES (?,?,?,?,?,?)",
               (reference, *scope, offer.service, offer.initial))
    for unit in offer.slots:
        if not db.execute("INSERT INTO occupied VALUES (?,?,?,?) ON CONFLICT DO NOTHING",
                          (scope[0], offer.service, unit, reference)).rowcount:
            raise Declined("Already booked")
    return {"booking": reference, "state": offer.initial, "details": request}


# Read the agreed terms, even when the offer has changed or disappeared.
RESERVATIONS = """
    SELECT b.*, d.request FROM bookings b JOIN decisions d
    ON (d.provider,d.customer,d.operation) = (b.provider,b.customer,b.purchase)
"""


def _booking(db, provider, reference):
    if not isinstance(reference, str):
        raise Declined("Unknown booking")
    row = db.execute(RESERVATIONS + " WHERE b.provider=? AND b.id=?", (provider, reference)).fetchone()
    if row is None:
        raise Declined("Unknown booking")
    return row


def _advance(db, row, action, steps, proof=None):
    if not isinstance(action, str):
        raise Declined("Expected an action")
    new = steps.get((row["service"], row["state"], action))
    if new is None:
        raise Declined("This step is not available")
    if action == "submit" and not proof:
        raise Declined("A submission requires evidence")
    if action in ("approve", "dispute") and row["proof"] != proof:
        raise Declined("The decision must identify the submitted work")
    proof = proof if action == "submit" else row["proof"]
    target = refund_units(row["service"], new, json.loads(row["request"]))
    db.execute("UPDATE bookings SET state=?, proof=?, refund=? WHERE id=?",
               (new, proof, "none" if target == 0 else "due", row["id"]))
    if releases(row["service"], new):
        db.execute("DELETE FROM occupied WHERE booking=?", (row["id"],))
    return {"booking": row["id"], "state": new, "proof": proof}


def fulfil(path, provider, reference, action, content=None):
    """The provider's local console. Never called by the customer endpoint."""
    with connection(path) as db:
        db.execute("BEGIN IMMEDIATE")
        result = _advance(db, _booking(db, provider, reference), action, FULFIL, evidence(content) if content else None)
        db.execute("COMMIT")
        return result


def decide(path, scope, service, request):
    """Commit the effect and its exact answer together, or leave neither."""
    with connection(path) as db:
        db.execute("BEGIN IMMEDIATE")
        result = _decision(db, scope, service, request)
        if result is not None:
            return result
        verb, _, name = service.partition("-")
        if name not in BY_SERVICE or not isinstance(request, dict):
            raise Declined("Unknown offer")
        if verb == "reserve":
            result = _reserve(db, scope, BY_SERVICE[name], request)
        elif verb == "manage":
            row = _booking(db, scope[0], request.get("booking"))
            if (row["customer"] != scope[1] or row["service"] != name or
                    request.keys() - {"booking", "action", "proof"}):
                raise Declined("This booking or command is not available")
            result = _advance(db, row, request.get("action"), CUSTOMER, request.get("proof"))
        else:
            raise Declined("Unknown service")
        db.execute("INSERT INTO decisions VALUES (?,?,?,?,?,?)", (*scope, service, encode(request), encode(result)))
        db.execute("COMMIT")
        return result


def status(path, provider, customer, service, reference):
    with connection(path) as db:
        row = _booking(db, provider, reference)
        if row["customer"] != customer or row["service"] != service:
            raise Declined("Unknown booking")
        return {name: row[name] for name in ("id", "service", "state", "proof", "refund")}


def due(path, provider):
    with connection(path) as db:
        return db.execute(RESERVATIONS + " WHERE b.provider=? AND b.refund='due'", (provider,)).fetchall()


def confirmed(path, provider, reference):
    with connection(path) as db:
        db.execute("UPDATE bookings SET refund='confirmed' WHERE id=? AND provider=? AND refund='due'",
                   (reference, provider))


if __name__ == "__main__":
    # Only the application service supplies the authenticated identities.
    call = json.load(sys.stdin)
    try:
        reply = decide(Path(sys.argv[1]), **call)
    except Declined:
        sys.exit(REFUSED)
    if sys.argv[2] == "lose-reply":
        os._exit(LOST)
    print(encode(reply))

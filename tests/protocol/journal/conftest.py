"""Shared journal fixtures.

Hypothesis must not write its example database: the test mount is read-only.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from hypothesis import settings
from wwaa_core.canonical import format_amount, format_index
from wwaa_core.dst import FIXTURE_ASSET_EXPONENT, FIXTURE_ASSET_ID, digest, digest_text
from wwaa_core.types import record_digest
from wwaa_core.types.ledger import LEDGER_PRINCIPAL
from wwaa_ledger.journal import Journal
from wwaa_ledger.txtypes import PAYLOAD_TYPE, LedgerOp

# Clock, decision, and policy payloads do not carry an asset. Every other
# frozen payload starts with asset_id and exponent (types/ledger.py _head).
_NO_ASSET = frozenset({LedgerOp.CLOCK_ADVANCE, LedgerOp.DECISION_RECORD, LedgerOp.POLICY_UPDATE})
_DECISION_FOLLOWUP = frozenset(
    {
        LedgerOp.DECISION_RECORD,
        LedgerOp.BOND_FREEZE,
        LedgerOp.BOND_SLASH,
        LedgerOp.BOND_UNFREEZE,
    }
)

settings.register_profile("journal", database=None, deadline=None, max_examples=20)
settings.load_profile("journal")

pytestmark = pytest.mark.ledger


@pytest.fixture(scope="session")
def golden() -> dict:
    """The committed money figures. Tests compare against this file, not copies."""
    root = Path(__file__).resolve().parents[3]
    path = root / "tests/fixtures/contract/golden_numbers.json"
    return json.loads(path.read_text(encoding="utf-8"))


@pytest.fixture
def journal() -> Journal:
    """A fresh in-memory replica."""
    book = Journal.open()
    try:
        yield book
    finally:
        book.close()


def marker(label: str) -> str:
    """A real digest used where the payload needs an id and not a signature."""
    return digest_text(digest("wwaa-poc/v1/ledger.ref", label.encode("ascii")))


def pack(
    tx_id: str,
    op: str,
    fields: dict,
    *,
    principal: str | None = None,
    idem: str | None = None,
    decision_ref: str | None = None,
) -> tuple:
    """Build a transaction header and a payload whose digest matches."""
    kind = LedgerOp(op)
    payload = {"schema": f"wwaa-poc/{PAYLOAD_TYPE[kind]}/1", **fields}
    if kind not in _NO_ASSET:
        payload.setdefault("asset_id", FIXTURE_ASSET_ID)
        payload.setdefault("exponent", FIXTURE_ASSET_EXPONENT)
    payload_digest = digest_text(record_digest(PAYLOAD_TYPE[kind], payload))
    resolved_principal = (
        LEDGER_PRINCIPAL
        if principal is None and kind in _DECISION_FOLLOWUP
        else ("principal-1" if principal is None else principal)
    )
    resolved_decision = decision_ref
    if resolved_decision is None and kind in _DECISION_FOLLOWUP:
        resolved_decision = fields.get("decision_record_digest") or fields.get("decision_digest")
    transaction = {
        "schema": "wwaa-poc/ledger.transaction/1",
        "tx_id": tx_id,
        "op": op,
        "idem_key": tx_id if idem is None else idem,
        "principal_id": resolved_principal,
        "payload_digest": payload_digest,
        "reversal_of": None,
        "decision_ref": resolved_decision,
        "postings": [],
    }
    return transaction, payload


class Script:
    """Apply a sequence and check conservation after every operation."""

    def __init__(self, journal: Journal, prefix: str) -> None:
        self.journal = journal
        self.prefix = prefix
        self.n = 0

    def apply(self, op: str, fields: dict, supplement: dict | None = None, tx_id: str | None = None):
        self.n += 1
        tx_id = tx_id or f"{self.prefix}-{self.n:04d}"
        transaction, payload = pack(tx_id, op, fields)
        result = self.journal.apply(transaction, payload, supplement)
        self.journal.verify_conservation()
        return result

    def advance(self, epochs: int) -> None:
        """Move the clock forward one epoch at a time."""
        for _ in range(epochs):
            epoch = self.journal.clock()
            self.apply(
                "CLOCK_ADVANCE",
                {"from_epoch": format_index(epoch), "to_epoch": format_index(epoch + 1)},
            )


def amount(value: int) -> str:
    return format_amount(value)


def index(value: int) -> str:
    return format_index(value)

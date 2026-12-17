"""DECISION_RECORD: remember a decision digest. No signature check, no postings.

Signing and finality belong to another package. A later bond freeze or slash
can cite a digest only after this operation has stored it.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from wwaa_ledger.handlers.context import frame
from wwaa_ledger.journal import JournalError
from wwaa_ledger.sql.effects import Effect


def apply_decision(payload: Mapping[str, Any]) -> Effect:
    """Store ``decision_record_digest`` at the current epoch."""
    digest = str(payload["decision_record_digest"])
    journal = frame().journal
    if journal.decision(digest) is not None:
        raise JournalError("decision is already recorded")
    return Effect((), (), {}, decision_digest=digest)

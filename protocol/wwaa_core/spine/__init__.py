"""Governed, content-addressed memory on SQLite.

The five classes and privileged promotion follow draft WWAA v5.3 pp.85-90 and
pp.328-330. The single-node SQLite writer, hash chain, and bundle representation
are PoC simplifications from the approved design; they are not a distributed
memory service. Status is always folded from events and is never a stored flag.
"""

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
from wwaa_core.spine.store import (
    CapabilityError,
    ChainError,
    GenesisSeedError,
    HeadConflict,
    PromotionError,
    RequestNotFound,
    RevisionNotFound,
    SignatureRejected,
    Store,
    decision_body,
)

__all__ = [
    "CapabilityError",
    "ChainError",
    "ChainHead",
    "ChainReport",
    "CommitResult",
    "GenesisSeedError",
    "Head",
    "HeadConflict",
    "KeySnapshot",
    "MemoryClass",
    "MemoryEvent",
    "PromotionError",
    "PromotionRequest",
    "RequestNotFound",
    "RequestOutcome",
    "Revision",
    "RevisionNotFound",
    "RevisionStatus",
    "SignatureRejected",
    "Store",
    "decision_body",
]

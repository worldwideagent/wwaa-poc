"""Public value types for governed memory."""

from __future__ import annotations

import re
from dataclasses import dataclass
from enum import Enum
from typing import Any

from wwaa_core.dst import digest_text, object_digest, parse_digest_text
from wwaa_core.errors import ApiErrorCode
from wwaa_core.types import validate
from wwaa_core.types.model import ID_PATTERN


class MemoryClass(Enum):
    """The five SPINE classes (draft WWAA v5.3 p.585)."""

    STATE = "STATE"
    PROCEDURES = "PROCEDURES"
    INVARIANTS = "INVARIANTS"
    NOTES = "NOTES"
    EPISODES = "EPISODES"


class RevisionStatus(Enum):
    """A read-time result of folding memory events, never a database column."""

    GENESIS_SEEDED = "GENESIS_SEEDED"
    CAPTURED = "CAPTURED"
    PROMOTION_REQUESTED = "PROMOTION_REQUESTED"
    PROMOTED = "PROMOTED"
    REJECTED = "REJECTED"
    SUPERSEDED = "SUPERSEDED"


@dataclass(frozen=True, slots=True)
class KeySnapshot:
    """Attested public keys and policy data used to authorize promotions.

    The caller obtains this snapshot from its attested account state. This
    package deliberately does not fetch or mutate keysets. ``keyset`` and both
    key records use the frozen ``wwaa_core.types`` representations.
    """

    keyset: dict[str, Any]
    adjudicator_key: dict[str, Any]
    cold_root_key: dict[str, Any]
    execution_domain_digest: str
    node_id: str

    def __post_init__(self) -> None:
        object.__setattr__(self, "keyset", validate("keyset", self.keyset))
        object.__setattr__(self, "adjudicator_key", validate("key", self.adjudicator_key))
        object.__setattr__(self, "cold_root_key", validate("key", self.cold_root_key))
        parse_digest_text(self.execution_domain_digest)
        if re.fullmatch(ID_PATTERN, self.node_id) is None:
            raise ValueError("node_id must be an identifier")
        adjudicator_id = digest_text(object_digest("key", self.adjudicator_key))
        cold_id = digest_text(object_digest("key", self.cold_root_key))
        if adjudicator_id not in self.keyset["adjudicator_key_ids"]:
            raise ValueError("adjudicator key is not in the snapshot keyset")
        if cold_id != self.keyset["cold_root_key_id"]:
            raise ValueError("cold root key does not match the snapshot keyset")


@dataclass(frozen=True, slots=True)
class Revision:
    """An immutable revision header, its opaque payload, and derived status."""

    header: dict[str, Any]
    payload: dict[str, Any]
    revision_id: str
    status: RevisionStatus
    record_position: int

    @property
    def object_id(self) -> str:
        """The stable key shared by revisions of one object."""
        return self.header["object_id"]

    @property
    def spine_class(self) -> MemoryClass:
        """The revision's SPINE class."""
        return MemoryClass(self.header["spine_class"])


@dataclass(frozen=True, slots=True)
class MemoryEvent:
    """One canonical event body and its content address."""

    body: dict[str, Any]
    event_digest: str

    @property
    def position(self) -> int:
        """The contiguous, one-based stream position."""
        return int(self.body["position"])


@dataclass(frozen=True, slots=True)
class PromotionRequest:
    """The durable first step of a promotion."""

    request_id: str
    source_revision_id: str
    target_revision_id: str
    target_class: MemoryClass
    object_id: str
    expected_head: str | None


@dataclass(frozen=True, slots=True)
class Head:
    """The current revision and compare-and-set sequence for one class and key."""

    spine_class: MemoryClass
    object_id: str
    revision_id: str
    head_seq: int


@dataclass(frozen=True, slots=True)
class CommitResult:
    """The promoted revision and the chain position that committed it."""

    revision_id: str
    commit_position: int
    head_seq: int


@dataclass(frozen=True, slots=True)
class ChainHead:
    """The externally publishable memory-chain anchor."""

    digest: str | None
    position: int


@dataclass(frozen=True, slots=True)
class RequestOutcome:
    """A terminal request outcome folded from the event stream."""

    request_id: str
    event_type: str
    position: int
    reason_code: ApiErrorCode | None


@dataclass(frozen=True, slots=True)
class ChainReport:
    """A successful chain check, or the first integrity failure."""

    ok: bool
    checked: int
    chain_head: str | None
    error: str | None = None

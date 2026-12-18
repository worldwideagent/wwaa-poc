"""Pure status folding for SPINE revisions."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any

from wwaa_core.spine._pending_contract import GENESIS_SEEDED
from wwaa_core.spine.model import MemoryClass, RevisionStatus


def derive_status(
    revision_id: str,
    events: Iterable[Mapping[str, Any]],
    revisions: Mapping[str, Mapping[str, Any]],
    *,
    as_of: int | None = None,
) -> RevisionStatus:
    """Fold events in stream order and return one revision's status.

    A later promoted revision of the same non-Episode object supersedes the
    earlier one. A genesis event gives its Procedure a distinct seeded status.
    Promoting a result also marks its source Episode as promoted;
    the link comes from the immutable revision header, not a status column.
    """
    current = revisions[revision_id]
    status: RevisionStatus | None = None
    for event in events:
        if as_of is not None and int(event["position"]) > as_of:
            break
        kind = event["event_type"]
        subject = event["subject_rev"]
        if subject == revision_id:
            if kind == "REVISION_APPENDED":
                status = RevisionStatus.CAPTURED
            elif kind == GENESIS_SEEDED:
                status = RevisionStatus.GENESIS_SEEDED
            elif kind == "PROMOTION_REQUESTED":
                status = RevisionStatus.PROMOTION_REQUESTED
            elif kind in ("REJECTED", "PROMOTION_CONFLICT"):
                status = RevisionStatus.REJECTED
            elif kind == "PROMOTED":
                status = RevisionStatus.PROMOTED
        if kind != "PROMOTED" or subject not in revisions:
            continue
        target = revisions[subject]
        if target.get("source_episode_digest") == revision_id:
            status = RevisionStatus.PROMOTED
        if (
            current["spine_class"] != MemoryClass.EPISODES.value
            and subject != revision_id
            and target["spine_class"] == current["spine_class"]
            and target["object_id"] == current["object_id"]
            and status in (
                RevisionStatus.GENESIS_SEEDED,
                RevisionStatus.PROMOTED,
                RevisionStatus.SUPERSEDED,
            )
        ):
            status = RevisionStatus.SUPERSEDED
    if status is None:
        raise ValueError("revision has no append event in the selected event range")
    return status

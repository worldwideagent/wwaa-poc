"""Authorization, promotion, compare-and-set, and query tests."""

from __future__ import annotations

import sqlite3

import pytest
from conftest import owner_approval, sign_console_approval, sign_decision
from wwaa_core.crypto_pq.secret import KeyPair
from wwaa_core.spine import (
    CapabilityError,
    HeadConflict,
    KeySnapshot,
    MemoryClass,
    PromotionError,
    RevisionStatus,
    SignatureRejected,
    Store,
    decision_body,
)

INGEST = {"ingest"}


def test_capture_is_the_only_ingress_and_requires_capability(snapshot: KeySnapshot) -> None:
    store = Store()
    with pytest.raises(CapabilityError):
        store.capture("object-1", {"value": 1}, capabilities=set())
    episode = store.capture("object-1", {"value": 1}, capabilities=INGEST)
    assert episode.spine_class is MemoryClass.EPISODES
    assert episode.status is RevisionStatus.CAPTURED
    request = store.request_promotion(
        episode.revision_id, MemoryClass.STATE, "request-1", capabilities=INGEST
    )
    assert store.head(MemoryClass.STATE, "object-1") is None
    assert store.revisions(MemoryClass.STATE) == []
    assert store.revisions(MemoryClass.PROCEDURES) == []
    assert store.revisions(MemoryClass.INVARIANTS) == []
    assert store.revision(episode.revision_id).status is RevisionStatus.PROMOTION_REQUESTED
    assert request.expected_head is None
    assert store.verify_chain().ok


def test_valid_promotion_and_queries(adjudicator: KeyPair, snapshot: KeySnapshot) -> None:
    store = Store()
    episode = store.capture("object-1", {"value": 1}, capabilities=INGEST)
    request = store.request_promotion(
        episode.revision_id, MemoryClass.STATE, "request-1", capabilities=INGEST
    )
    decision, signature = sign_decision(request, adjudicator, snapshot)
    result = store.commit_promotion(decision, signature, snapshot, ledger_epoch=10)

    promoted = store.revision(result.revision_id)
    assert promoted.status is RevisionStatus.PROMOTED
    assert promoted.payload == episode.payload
    assert store.revision(episode.revision_id).status is RevisionStatus.PROMOTED
    assert store.head(MemoryClass.STATE, "object-1").revision_id == result.revision_id
    assert store.revisions(object_id="object-1", head_only=True)[-1].revision_id == result.revision_id
    assert [item.revision_id for item in store.revisions(MemoryClass.STATE)] == [result.revision_id]
    assert [event.position for event in store.events(after=1, until=3)] == [2, 3]
    assert result.head_seq == 1


def test_compare_and_set_conflict_leaves_second_source_uncommitted(
    adjudicator: KeyPair, snapshot: KeySnapshot
) -> None:
    store = Store()
    first = store.capture("object-1", {"version": 1}, capabilities=INGEST)
    second = store.capture("object-1", {"version": 2}, capabilities=INGEST)
    first_request = store.request_promotion(
        first.revision_id, MemoryClass.STATE, "request-1", capabilities=INGEST
    )
    second_request = store.request_promotion(
        second.revision_id, MemoryClass.STATE, "request-2", capabilities=INGEST
    )
    first_decision, first_signature = sign_decision(first_request, adjudicator, snapshot)
    committed = store.commit_promotion(first_decision, first_signature, snapshot, ledger_epoch=10)
    second_decision, second_signature = sign_decision(second_request, adjudicator, snapshot)

    with pytest.raises(HeadConflict) as caught:
        store.commit_promotion(second_decision, second_signature, snapshot, ledger_epoch=10)
    assert caught.value.expected is None
    assert caught.value.actual == committed.revision_id
    assert store.head(MemoryClass.STATE, "object-1").revision_id == committed.revision_id
    assert store.revision(second.revision_id).status is RevisionStatus.REJECTED
    assert store.verify_chain().ok


def test_head_advance_supersedes_old_revision(adjudicator: KeyPair, snapshot: KeySnapshot) -> None:
    store = Store()
    first = store.capture("object-1", {"version": 1}, capabilities=INGEST)
    first_request = store.request_promotion(
        first.revision_id, MemoryClass.STATE, "request-1", capabilities=INGEST
    )
    decision, signature = sign_decision(first_request, adjudicator, snapshot)
    first_result = store.commit_promotion(decision, signature, snapshot, ledger_epoch=10)

    second = store.capture("object-1", {"version": 2}, capabilities=INGEST)
    second_request = store.request_promotion(
        second.revision_id,
        MemoryClass.STATE,
        "request-2",
        capabilities=INGEST,
        expected_head=first_result.revision_id,
    )
    decision, signature = sign_decision(second_request, adjudicator, snapshot)
    second_result = store.commit_promotion(decision, signature, snapshot, ledger_epoch=10)

    assert second_result.head_seq == 2
    assert store.revision(first_result.revision_id).status is RevisionStatus.SUPERSEDED
    assert store.revision(second_result.revision_id).status is RevisionStatus.PROMOTED


def test_signed_rejection_is_derived_from_events(adjudicator: KeyPair, snapshot: KeySnapshot) -> None:
    store = Store()
    episode = store.capture("object-1", {"value": 1}, capabilities=INGEST)
    request = store.request_promotion(
        episode.revision_id, MemoryClass.NOTES, "request-1", capabilities=INGEST
    )
    decision, signature = sign_decision(request, adjudicator, snapshot, outcome="REJECT")
    store.commit_promotion(decision, signature, snapshot, ledger_epoch=10)
    assert store.revision(episode.revision_id).status is RevisionStatus.REJECTED
    assert store.head(MemoryClass.NOTES, "object-1") is None


@pytest.mark.parametrize("forged", [False, True], ids=["wrong-key", "forged-signature"])
def test_forged_or_wrong_key_adjudicator_is_rejected(
    adjudicator: KeyPair,
    wrong_adjudicator: KeyPair,
    snapshot: KeySnapshot,
    forged: bool,
) -> None:
    store = Store()
    episode = store.capture("object-1", {"value": 1}, capabilities=INGEST)
    request = store.request_promotion(
        episode.revision_id, MemoryClass.INVARIANTS, "request-1", capabilities=INGEST
    )
    signer = adjudicator if forged else wrong_adjudicator
    decision, signature = sign_decision(request, signer, snapshot)
    if forged:
        raw = bytearray.fromhex(signature["sig"])
        raw[-1] ^= 1
        signature["sig"] = raw.hex()

    with pytest.raises(SignatureRejected):
        store.commit_promotion(decision, signature, snapshot, ledger_epoch=10)
    assert store.head(MemoryClass.INVARIANTS, "object-1") is None
    assert store.revisions(MemoryClass.INVARIANTS) == []
    assert store.revision(episode.revision_id).status is RevisionStatus.PROMOTION_REQUESTED


def test_procedures_without_owner_approval_is_rejected(
    adjudicator: KeyPair, snapshot: KeySnapshot
) -> None:
    store = Store()
    episode = store.capture("procedure-1", {"steps": ["check"]}, capabilities=INGEST)
    request = store.request_promotion(
        episode.revision_id, MemoryClass.PROCEDURES, "request-1", capabilities=INGEST
    )
    with pytest.raises(ValueError):
        decision_body(request)
    approval = owner_approval(request, snapshot)
    decision, signature = sign_decision(request, adjudicator, snapshot, approval=approval)

    with pytest.raises(SignatureRejected, match="requires an owner approval"):
        store.commit_promotion(decision, signature, snapshot, ledger_epoch=10)
    assert store.head(MemoryClass.PROCEDURES, "procedure-1") is None
    assert store.revisions(MemoryClass.PROCEDURES) == []


@pytest.mark.slow
def test_procedures_with_real_cold_root_approval(
    adjudicator: KeyPair, cold_root: KeyPair, snapshot: KeySnapshot
) -> None:
    store = Store()
    episode = store.capture("procedure-1", {"steps": ["check"]}, capabilities=INGEST)
    request = store.request_promotion(
        episode.revision_id, MemoryClass.PROCEDURES, "request-1", capabilities=INGEST
    )
    approval = owner_approval(request, snapshot)
    approval_signature = sign_console_approval(approval, cold_root, snapshot, ledger_epoch=10)
    decision, signature = sign_decision(request, adjudicator, snapshot, approval=approval)
    result = store.commit_promotion(
        decision,
        signature,
        snapshot,
        ledger_epoch=10,
        owner_approval=approval,
        owner_signature=approval_signature,
    )
    assert store.head(MemoryClass.PROCEDURES, "procedure-1").revision_id == result.revision_id
    assert store.revision(result.revision_id).status is RevisionStatus.PROMOTED


def test_immutable_revision_and_event_triggers(tmp_path) -> None:
    path = tmp_path / "memory.sqlite"
    store = Store(path)
    episode = store.capture("object-1", {"value": 1}, capabilities=INGEST)
    store.close()
    connection = sqlite3.connect(path)
    with pytest.raises(sqlite3.IntegrityError, match="revisions are immutable"):
        connection.execute("UPDATE revisions SET object_id = 'changed' WHERE revision_id = ?", (episode.revision_id,))
    with pytest.raises(sqlite3.IntegrityError, match="events are immutable"):
        connection.execute("DELETE FROM events WHERE position = 1")
    connection.close()


def test_request_cannot_target_episodes_or_non_episode_source() -> None:
    store = Store()
    episode = store.capture("object-1", {"value": 1}, capabilities=INGEST)
    with pytest.raises(PromotionError, match="only through capture"):
        store.request_promotion(
            episode.revision_id, MemoryClass.EPISODES, "request-1", capabilities=INGEST
        )

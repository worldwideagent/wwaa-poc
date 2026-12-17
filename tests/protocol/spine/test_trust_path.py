"""Strict reproductions for TRUST-PATH-REVIEW-1 findings assigned to SPINE."""

from __future__ import annotations

import sqlite3

import pytest
from conftest import (
    owner_approval,
    sign_console_approval,
    sign_decision,
    sign_payload,
    snapshot_at_epoch,
)
from wwaa_core.crypto_pq.secret import KeyPair
from wwaa_core.spine import (
    ChainError,
    HeadConflict,
    KeySnapshot,
    MemoryClass,
    RevisionStatus,
    SignatureRejected,
    Store,
)
from wwaa_core.spine_bom import BomError, build
from wwaa_core.types.examples import D

INGEST = {"ingest"}
LIMITS = {"max_depth": 4, "max_nodes": 8, "max_edges": 8}


def _state_promotion(store: Store, adjudicator: KeyPair, snapshot: KeySnapshot, request_id: str = "request-1"):
    episode = store.capture("object-1", {"value": request_id}, capabilities=INGEST)
    request = store.request_promotion(
        episode.revision_id, MemoryClass.STATE, request_id, capabilities=INGEST
    )
    decision, signature = sign_decision(request, adjudicator, snapshot)
    result = store.commit_promotion(decision, signature, snapshot)
    return episode, request, result


@pytest.mark.slow
@pytest.mark.xfail(strict=True, reason="finding 13: console authority and operation id are rejected; approval reuse is unchecked")
def test_finding_13_console_approval_is_accepted_and_consumed_once(
    adjudicator: KeyPair, cold_root: KeyPair, snapshot: KeySnapshot
) -> None:
    store = Store()
    episode = store.capture("procedure-1", {"steps": ["check"]}, capabilities=INGEST)
    request = store.request_promotion(
        episode.revision_id, MemoryClass.PROCEDURES, "request-13", capabilities=INGEST
    )
    approval = owner_approval(request, snapshot)
    approval_signature = sign_console_approval(approval, cold_root, snapshot, ledger_epoch=10)
    decision, signature = sign_decision(request, adjudicator, snapshot, approval=approval)
    store.commit_promotion(
        decision,
        signature,
        snapshot,
        owner_approval=approval,
        owner_signature=approval_signature,
    )
    with pytest.raises(SignatureRejected, match="consumed"):
        store.commit_promotion(
            decision,
            signature,
            snapshot,
            owner_approval=approval,
            owner_signature=approval_signature,
        )


@pytest.mark.xfail(strict=True, reason="finding 14: stale-head conflict is rolled back and the Episode remains stuck")
def test_finding_14_stale_head_records_conflict_and_allows_new_request(
    adjudicator: KeyPair, snapshot: KeySnapshot
) -> None:
    store = Store()
    first = store.capture("object-1", {"version": 1}, capabilities=INGEST)
    second = store.capture("object-1", {"version": 2}, capabilities=INGEST)
    first_request = store.request_promotion(
        first.revision_id, MemoryClass.STATE, "request-14a", capabilities=INGEST
    )
    second_request = store.request_promotion(
        second.revision_id, MemoryClass.STATE, "request-14b", capabilities=INGEST
    )
    decision, signature = sign_decision(first_request, adjudicator, snapshot)
    committed = store.commit_promotion(decision, signature, snapshot)
    decision, signature = sign_decision(second_request, adjudicator, snapshot)
    with pytest.raises(HeadConflict):
        store.commit_promotion(decision, signature, snapshot)

    assert store.events()[-1].body["event_type"] == "PROMOTION_CONFLICT"
    assert store.revision(second.revision_id).status is RevisionStatus.REJECTED
    replacement = store.request_promotion(
        second.revision_id,
        MemoryClass.STATE,
        "request-14c",
        capabilities=INGEST,
        expected_head=committed.revision_id,
    )
    assert replacement.expected_head == committed.revision_id


@pytest.mark.slow
@pytest.mark.xfail(strict=True, reason="finding 15: an approval expired in ledger epochs is accepted at a low stream position")
def test_finding_15_approval_expiry_uses_ledger_epoch(
    adjudicator: KeyPair, cold_root: KeyPair, snapshot: KeySnapshot
) -> None:
    store = Store()
    episode = store.capture("procedure-1", {"steps": ["check"]}, capabilities=INGEST)
    request = store.request_promotion(
        episode.revision_id, MemoryClass.PROCEDURES, "request-15a", capabilities=INGEST
    )
    approval = {**owner_approval(request, snapshot), "expires_at": "20"}
    approval_signature = sign_payload(
        approval,
        "spine.owner_approval",
        "APPROVAL",
        request.request_id,
        cold_root,
        snapshot,
        not_before="0",
        expires_at="1000",
    )
    decision, signature = sign_decision(request, adjudicator, snapshot, approval=approval)
    with pytest.raises(SignatureRejected, match="expired"):
        store.commit_promotion(
            decision,
            signature,
            snapshot,
            owner_approval=approval,
            owner_signature=approval_signature,
        )


@pytest.mark.xfail(strict=True, reason="finding 15: a decision valid at ledger epoch 150 is rejected at stream position 2")
def test_finding_15_decision_window_uses_ledger_epoch(adjudicator: KeyPair, snapshot: KeySnapshot) -> None:
    store = Store()
    episode = store.capture("object-1", {"value": 1}, capabilities=INGEST)
    request = store.request_promotion(
        episode.revision_id, MemoryClass.STATE, "request-15b", capabilities=INGEST
    )
    decision, signature = sign_decision(
        request, adjudicator, snapshot, not_before="100", expires_at="200"
    )
    result = store.commit_promotion(decision, signature, snapshot)
    assert store.revision(result.revision_id).status is RevisionStatus.PROMOTED


@pytest.mark.xfail(strict=True, reason="finding 12: import accepts promoted heads without any decision")
def test_finding_12_import_refuses_promotion_without_decision(
    adjudicator: KeyPair, snapshot: KeySnapshot
) -> None:
    store = Store()
    _state_promotion(store, adjudicator, snapshot, "request-12")
    exported = store.export_events()
    exported["decisions"] = []
    with pytest.raises(ChainError, match="decision"):
        Store.from_export(exported, snapshot)


@pytest.mark.xfail(strict=True, reason="finding 16: one snapshot cannot verify decisions from two policy epochs")
def test_finding_16_import_resolves_snapshot_for_each_decision_epoch(
    adjudicator: KeyPair, snapshot: KeySnapshot
) -> None:
    store = Store()
    _state_promotion(store, adjudicator, snapshot, "request-16a")
    later = snapshot_at_epoch(snapshot, 2)
    episode = store.capture("object-2", {"value": 2}, capabilities=INGEST)
    request = store.request_promotion(
        episode.revision_id, MemoryClass.STATE, "request-16b", capabilities=INGEST
    )
    decision, signature = sign_decision(request, adjudicator, later)
    store.commit_promotion(decision, signature, later)

    replayed = Store.from_export(store.export_events(), later)
    assert replayed.chain_head() == store.chain_head()


@pytest.mark.xfail(strict=True, reason="finding 23: a PROCEDURE BOM accepts an unpromoted STATE artifact")
def test_finding_23_procedure_bom_requires_promoted_procedure(
    adjudicator: KeyPair, snapshot: KeySnapshot
) -> None:
    store = Store()
    _episode, _request, result = _state_promotion(store, adjudicator, snapshot, "request-23")
    with pytest.raises(BomError, match="PROCEDURES"):
        build(
            store,
            bom_id="bom-23",
            artifact={"kind": "PROCEDURE", "revision_id": result.revision_id},
            observer_policy_digest=D(800),
            evidence_graph_root=D(801),
            limits=LIMITS,
            contributors=[{"contributor_id": "source-a", "weight": 100}],
        )


@pytest.mark.xfail(strict=True, reason="finding 24: no combined chain-head call and a truncated signed tail verifies")
def test_finding_24_chain_head_and_truncated_signed_tail(
    tmp_path, adjudicator: KeyPair, snapshot: KeySnapshot
) -> None:
    path = tmp_path / "memory.sqlite"
    store = Store(path)
    _state_promotion(store, adjudicator, snapshot, "request-24")
    anchor = store.memory_chain_head()
    assert anchor.position == store.position
    assert anchor.digest == store.chain_head()
    store.close()

    connection = sqlite3.connect(path)
    connection.execute("DROP TRIGGER events_no_delete")
    connection.execute("DELETE FROM events WHERE position = 4")
    connection.commit()
    connection.close()
    assert not Store(path).verify_chain().ok

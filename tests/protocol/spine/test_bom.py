"""SPINE-BOM construction, integrity, and historical-status tests."""

from __future__ import annotations

from copy import deepcopy

import pytest
from conftest import owner_approval, sign_console_approval, sign_decision
from wwaa_core.crypto_pq.secret import KeyPair
from wwaa_core.spine import KeySnapshot, MemoryClass, Store
from wwaa_core.spine_bom import BomError, BomVerificationError, build, verify
from wwaa_core.types.examples import D

LIMITS = {"max_depth": "4", "max_nodes": "16", "max_edges": "16", "cycle_rule": "REJECT"}


def _populated(adjudicator: KeyPair, snapshot: KeySnapshot) -> tuple[Store, str, list[str]]:
    store = Store()
    source = store.capture("source-1", {"observation": 1}, capabilities={"ingest"})
    artifact = store.capture("artifact-1", {"decision": "allow"}, capabilities={"ingest"})
    request = store.request_promotion(
        artifact.revision_id, MemoryClass.STATE, "request-1", capabilities={"ingest"}
    )
    decision, signature = sign_decision(request, adjudicator, snapshot)
    result = store.commit_promotion(decision, signature, snapshot, ledger_epoch=10)
    return store, artifact.revision_id, [source.revision_id, result.revision_id]


def _procedure_artifact(
    store: Store,
    adjudicator: KeyPair,
    cold_root: KeyPair,
    snapshot: KeySnapshot,
) -> str:
    episode = store.capture("module-1", {"steps": ["check"]}, capabilities={"ingest"})
    request = store.request_promotion(
        episode.revision_id, MemoryClass.PROCEDURES, "request-procedure", capabilities={"ingest"}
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
    return result.revision_id


def _manifest(store: Store, artifact: str, dependencies: list[str]):
    return build(
        store,
        bom_id="bom-1",
        artifact={"kind": "ANSWER", "revision_id": artifact},
        observer_policy_digest=D(800),
        evidence_graph_root=D(801),
        limits=LIMITS,
        dependencies=[{"revision_id": revision_id} for revision_id in dependencies],
        term_cid=D(802),
        mandate_id="mandate-1",
    )


def test_build_and_verify_answer_manifest(adjudicator: KeyPair, snapshot: KeySnapshot) -> None:
    store, artifact, dependencies = _populated(adjudicator, snapshot)
    manifest = _manifest(store, artifact, dependencies)
    body = manifest.body
    result = verify(manifest, store)

    assert result.checked_revisions == 3
    assert body["term_cid"] == D(802)
    assert body["mandate_id"] == "mandate-1"
    assert [item["status"] for item in body["dependencies"]] == ["CAPTURED", "PROMOTED"]
    assert manifest.revision_id.startswith("s512:")
    body["bom_id"] = "changed"
    assert manifest.body["bom_id"] == "bom-1"


def test_verify_catches_missing_revision(adjudicator: KeyPair, snapshot: KeySnapshot) -> None:
    store, artifact, dependencies = _populated(adjudicator, snapshot)
    body = deepcopy(_manifest(store, artifact, dependencies).body)
    body["dependencies"][0]["ref"] = {
        "issuer": "ingress",
        "revision_id": D(999),
        "digest": D(999),
    }
    with pytest.raises(BomVerificationError, match="missing"):
        verify(body, store)


def test_verify_catches_changed_digest(adjudicator: KeyPair, snapshot: KeySnapshot) -> None:
    store, artifact, dependencies = _populated(adjudicator, snapshot)
    body = deepcopy(_manifest(store, artifact, dependencies).body)
    body["dependencies"][0]["ref"]["digest"] = D(999)
    with pytest.raises(BomVerificationError, match="digest differs"):
        verify(body, store)


def test_verify_catches_stale_status(adjudicator: KeyPair, snapshot: KeySnapshot) -> None:
    store, artifact, dependencies = _populated(adjudicator, snapshot)
    body = deepcopy(_manifest(store, artifact, dependencies).body)
    body["dependencies"][1]["status"] = "CAPTURED"
    with pytest.raises(BomVerificationError, match="status"):
        verify(body, store)


def test_verification_uses_status_at_declared_position(
    adjudicator: KeyPair, snapshot: KeySnapshot
) -> None:
    store, artifact, dependencies = _populated(adjudicator, snapshot)
    manifest = _manifest(store, artifact, dependencies)
    next_episode = store.capture("artifact-1", {"decision": "deny"}, capabilities={"ingest"})
    request = store.request_promotion(
        next_episode.revision_id,
        MemoryClass.STATE,
        "request-2",
        capabilities={"ingest"},
        expected_head=dependencies[1],
    )
    decision, signature = sign_decision(request, adjudicator, snapshot)
    store.commit_promotion(decision, signature, snapshot, ledger_epoch=10)
    assert store.revision(dependencies[1]).status.value == "SUPERSEDED"
    assert verify(manifest, store).manifest_digest == manifest.digest


def test_unknown_dependency_cannot_be_complete(adjudicator: KeyPair, snapshot: KeySnapshot) -> None:
    store, artifact, dependencies = _populated(adjudicator, snapshot)
    with pytest.raises(BomError, match="complete"):
        build(
            store,
            bom_id="bom-1",
            artifact={"revision_id": artifact},
            observer_policy_digest=D(800),
            evidence_graph_root=D(801),
            limits=LIMITS,
            unknown_dependencies=[{"hint_digest": D(900), "reason": "poc:missing"}],
        )


@pytest.mark.slow
def test_published_procedure_has_integer_contributor_weights(
    adjudicator: KeyPair, cold_root: KeyPair, snapshot: KeySnapshot
) -> None:
    store, artifact, dependencies = _populated(adjudicator, snapshot)
    procedure = _procedure_artifact(store, adjudicator, cold_root, snapshot)
    contributors = [{"contributor_id": "source-a", "weight": 60}, {"contributor_id": "source-b", "weight": 40}]
    manifest = build(
        store,
        bom_id="module-bom",
        artifact={"kind": "PROCEDURE", "revision_id": procedure},
        observer_policy_digest=D(800),
        evidence_graph_root=D(801),
        limits=LIMITS,
        dependencies=[{"revision_id": dependencies[0]}],
        contributors=contributors,
    )
    assert manifest.body["contributors"] == contributors
    assert all(type(item["weight"]) is int for item in manifest.body["contributors"])
    assert verify(manifest, store).checked_revisions == 2

    with pytest.raises(BomError, match="contributors"):
        build(
            store,
            bom_id="module-bom",
            artifact={"kind": "PROCEDURE", "revision_id": procedure},
            observer_policy_digest=D(800),
            evidence_graph_root=D(801),
            limits=LIMITS,
        )


def test_manifest_digest_tampering_is_rejected(adjudicator: KeyPair, snapshot: KeySnapshot) -> None:
    store, artifact, dependencies = _populated(adjudicator, snapshot)
    manifest = _manifest(store, artifact, dependencies)
    tampered = type(manifest)(manifest.canonical, D(1))
    with pytest.raises(BomVerificationError, match="manifest digest"):
        verify(tampered, store)

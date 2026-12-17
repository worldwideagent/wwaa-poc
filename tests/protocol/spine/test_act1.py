"""The Act 1 governed-memory shape, using domain-agnostic fixture data."""

from __future__ import annotations

from conftest import sign_decision
from wwaa_core.crypto_pq.secret import KeyPair
from wwaa_core.spine import KeySnapshot, MemoryClass, RevisionStatus, Store
from wwaa_core.spine_bom import build, verify
from wwaa_core.types.examples import D


def test_act1_memory_and_decision_bom(adjudicator: KeyPair, snapshot: KeySnapshot) -> None:
    store = Store()
    discovery = store.capture(
        "discovery-1", {"kind": "result", "reference": "offer-1"}, capabilities={"ingest"}
    )
    offer = store.capture(
        "offer-1", {"kind": "offer", "terms_digest": "pending"}, capabilities={"ingest"}
    )
    terms = store.capture(
        "terms-1", {"holds": [{"hold_id": "hold-1", "amount": "500000000"}]}, capabilities={"ingest"}
    )
    hold = store.capture(
        "hold-1", {"receipt": "accepted", "terms_key": "terms-1"}, capabilities={"ingest"}
    )
    assert all(item.status is RevisionStatus.CAPTURED for item in (discovery, offer, terms, hold))

    promoted = {}
    for name, episode in (("terms", terms), ("hold", hold)):
        request = store.request_promotion(
            episode.revision_id,
            MemoryClass.STATE,
            f"promote-{name}",
            capabilities={"ingest"},
        )
        decision, signature = sign_decision(request, adjudicator, snapshot)
        result = store.commit_promotion(decision, signature, snapshot, ledger_epoch=10)
        promoted[name] = result.revision_id

    term_cid = terms.header["payload_digest"]
    manifest = build(
        store,
        bom_id="decision-1",
        artifact={"kind": "ANSWER", "revision_id": hold.revision_id},
        observer_policy_digest=D(810),
        evidence_graph_root=D(811),
        limits={"max_depth": 4, "max_nodes": 8, "max_edges": 8},
        dependencies=[
            {"revision_id": discovery.revision_id, "materiality": "BACKGROUND"},
            {"revision_id": offer.revision_id, "materiality": "ESSENTIAL"},
            {"revision_id": promoted["terms"], "materiality": "ESSENTIAL"},
            {"revision_id": promoted["hold"], "materiality": "EXECUTION_ONLY"},
        ],
        term_cid=term_cid,
        mandate_id="mandate-act1",
    )

    result = verify(manifest, store)
    assert result.checked_revisions == 5
    assert manifest.body["term_cid"] == term_cid
    assert manifest.body["mandate_id"] == "mandate-act1"
    assert store.head(MemoryClass.STATE, "terms-1").revision_id == promoted["terms"]
    assert store.head(MemoryClass.STATE, "hold-1").revision_id == promoted["hold"]
    assert store.revision(discovery.revision_id).status is RevisionStatus.CAPTURED
    assert store.revision(offer.revision_id).status is RevisionStatus.CAPTURED
    assert store.revision(terms.revision_id).status is RevisionStatus.PROMOTED
    assert store.revision(hold.revision_id).status is RevisionStatus.PROMOTED
    assert store.verify_chain().ok

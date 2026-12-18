"""CR-SPINE-01: first-class genesis-seeded Procedures revisions."""

from __future__ import annotations

import sqlite3

import pytest
from wwaa_core.canonical import dumps, loads_strict
from wwaa_core.dst import digest, digest_text, object_digest, tag_for
from wwaa_core.spine import MemoryClass, RevisionStatus, Store
from wwaa_core.spine_bom import build, verify
from wwaa_core.types import SchemaError, validate
from wwaa_core.types.examples import D

GENESIS_DIGEST = D(1200)
LIMITS = {"max_depth": 2, "max_nodes": 4, "max_edges": 4}


def _revision(spine_class: str = "PROCEDURES", *, value: int = 1) -> tuple[dict, dict]:
    payload = {"module": "module-1", "value": value}
    header = {
        "schema": "wwaa-poc/spine.revision/1",
        "object_id": "module-1",
        "spine_class": spine_class,
        "compartment": "PUBLIC_ADVISORY",
        "purpose": "poc:module",
        "author_principal": "acct-a",
        "license_digest": None,
        "policy_revision": None,
        "supersedes": None,
        "valid_from": "0",
        "valid_to": None,
        "payload_digest": digest_text(digest(tag_for("spine.payload"), dumps(payload))),
        "source_episode_digest": None,
    }
    return header, payload


def _load(store: Store, header: dict, payload: dict, *, seed_index: int = 0):
    return store.load_genesis_seed(
        header,
        payload,
        genesis_digest=GENESIS_DIGEST,
        seed_index=seed_index,
    )


def test_genesis_seed_verifies_and_bom_shows_genesis() -> None:
    store = Store()
    header, payload = _revision()
    revision = _load(store, header, payload)

    assert revision.status is RevisionStatus.GENESIS_SEEDED
    assert store.head(MemoryClass.PROCEDURES, "module-1").revision_id == revision.revision_id
    assert store.events()[-1].body["event_type"] == "GENESIS_SEEDED"
    assert store.events()[-1].body["genesis_digest"] == GENESIS_DIGEST
    assert store.events()[-1].body["seed_index"] == "0"
    assert store.verify_chain().ok

    manifest = build(
        store,
        bom_id="seed-bom",
        artifact={"kind": "PROCEDURE", "revision_id": revision.revision_id},
        observer_policy_digest=D(1201),
        evidence_graph_root=D(1202),
        limits=LIMITS,
        dependencies=[{"revision_id": revision.revision_id}],
        contributors=[{"contributor_id": "source-a", "weight": 100}],
    )
    assert manifest.body["dependencies"][0]["status"] == "GENESIS_SEEDED"
    assert verify(manifest, store).checked_revisions == 2


def test_same_genesis_seed_twice_is_noop() -> None:
    store = Store()
    header, payload = _revision()
    first = _load(store, header, payload)
    position = store.position
    chain_head = store.chain_head()
    second = _load(store, header, payload)

    assert second.revision_id == first.revision_id
    assert store.position == position
    assert store.chain_head() == chain_head
    assert len(store.events()) == 1


def test_different_revision_or_digest_at_seed_index_is_refused() -> None:
    store = Store()
    header, payload = _revision()
    _load(store, header, payload)
    other_header, other_payload = _revision(value=2)
    with pytest.raises(ValueError, match="seed index"):
        _load(store, other_header, other_payload)
    with pytest.raises(ValueError, match="genesis digest"):
        store.load_genesis_seed(
            header,
            payload,
            genesis_digest=D(1299),
            seed_index=0,
        )


def test_genesis_seed_into_other_classes_is_refused() -> None:
    for spine_class in ("STATE", "INVARIANTS", "NOTES", "EPISODES"):
        store = Store()
        header, payload = _revision(spine_class)
        with pytest.raises(ValueError, match="PROCEDURES"):
            _load(store, header, payload)
        assert store.position == 0


def test_genesis_seed_after_normal_operation_is_refused() -> None:
    store = Store()
    store.capture("object-1", {"value": 1}, capabilities={"ingest"})
    header, payload = _revision()
    with pytest.raises(ValueError, match="non-genesis"):
        _load(store, header, payload)
    assert store.revisions(MemoryClass.PROCEDURES) == []


def test_forged_genesis_digest_fails_verification(tmp_path) -> None:
    path = tmp_path / "memory.sqlite"
    store = Store(path)
    header, payload = _revision()
    _load(store, header, payload)
    store.close()

    connection = sqlite3.connect(path)
    connection.execute("DROP TRIGGER events_no_update")
    raw = connection.execute("SELECT body_jcs FROM events WHERE position = 1").fetchone()[0]
    body = loads_strict(bytes(raw), reject_noncanonical=True)
    body["genesis_digest"] = D(1299)
    event_digest = digest_text(object_digest("spine.memory_event", body))
    connection.execute(
        "UPDATE events SET body_jcs = ?, event_digest = ? WHERE position = 1",
        (dumps(body), event_digest),
    )
    connection.commit()
    connection.close()

    report = Store(path).verify_chain()
    assert not report.ok
    assert "provenance" in report.error


def test_existing_non_genesis_chain_verifies_unchanged() -> None:
    store = Store()
    first = store.capture("object-1", {"value": 1}, capabilities={"ingest"})
    second = store.capture("object-1", {"value": 2}, capabilities={"ingest"})
    assert first.status is RevisionStatus.CAPTURED
    assert second.status is RevisionStatus.CAPTURED
    assert store.verify_chain().ok


def test_genesis_seed_export_replays_with_provenance() -> None:
    store = Store()
    header, payload = _revision()
    revision = _load(store, header, payload)
    exported = store.export_events()
    replayed = Store.from_export(exported, lambda _epoch: None, ledger_epoch=0)

    assert replayed.chain_head() == store.chain_head()
    assert replayed.revision(revision.revision_id).status is RevisionStatus.GENESIS_SEEDED
    assert replayed.head(MemoryClass.PROCEDURES, "module-1").revision_id == revision.revision_id
    assert replayed.verify_chain().ok


@pytest.mark.xfail(strict=True, reason="amendment 10: store still strips genesis fields instead of returning frozen validation")
def test_loaded_genesis_event_matches_frozen_validation_bytes() -> None:
    store = Store()
    header, payload = _revision()
    _load(store, header, payload)
    event = store.events()[0].body
    frozen = validate("spine.memory_event", event)
    assert dumps(frozen) == dumps(event)
    assert store._validate_genesis_event(event) == frozen


@pytest.mark.xfail(strict=True, reason="amendment 10: store helper accepts genesis fields after rewriting another kind as IMPORTED")
def test_genesis_fields_on_another_kind_are_refused_by_frozen_validator() -> None:
    store = Store()
    header, payload = _revision()
    _load(store, header, payload)
    forged = store.events()[0].body
    forged["event_type"] = "REVISION_APPENDED"
    with pytest.raises(SchemaError, match="refused on this event kind"):
        validate("spine.memory_event", forged)
    with pytest.raises(SchemaError, match="refused on this event kind"):
        store._validate_genesis_event(forged)

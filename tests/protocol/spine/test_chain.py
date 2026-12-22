"""Hash-chain tamper detection and deterministic replay tests."""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest
from conftest import sign_decision
from wwaa_core.crypto_pq.secret import KeyPair
from wwaa_core.spine import ChainError, KeySnapshot, MemoryClass, Store


def _populated(path: Path, adjudicator: KeyPair, snapshot: KeySnapshot) -> tuple[str, list]:
    store = Store(path)
    episode = store.capture("object-1", {"value": 1}, capabilities={"ingest"})
    request = store.request_promotion(
        episode.revision_id, MemoryClass.STATE, "request-1", capabilities={"ingest"}
    )
    decision, signature = sign_decision(request, adjudicator, snapshot)
    store.commit_promotion(decision, signature, snapshot, ledger_epoch=10)
    heads = [
        store.head(MemoryClass.EPISODES, "object-1"),
        store.head(MemoryClass.STATE, "object-1"),
    ]
    chain_head = store.chain_head()
    store.close()
    assert chain_head is not None
    return chain_head, heads


def _without_event_trigger(path: Path) -> sqlite3.Connection:
    connection = sqlite3.connect(path)
    connection.execute("DROP TRIGGER events_no_update")
    connection.execute("DROP TRIGGER events_no_delete")
    return connection


def test_chain_detects_flipped_byte(tmp_path, adjudicator: KeyPair, snapshot: KeySnapshot) -> None:
    path = tmp_path / "memory.sqlite"
    _populated(path, adjudicator, snapshot)
    connection = _without_event_trigger(path)
    raw = connection.execute("SELECT body_jcs FROM events WHERE position = 2").fetchone()[0]
    changed = bytearray(raw)
    changed[30] ^= 1
    connection.execute("UPDATE events SET body_jcs = ? WHERE position = 2", (bytes(changed),))
    connection.commit()
    connection.close()

    store = Store(path)
    report = store.verify_chain()
    assert not report.ok
    with pytest.raises(ChainError):
        store.assert_chain()


def test_chain_detects_removed_event(tmp_path, adjudicator: KeyPair, snapshot: KeySnapshot) -> None:
    path = tmp_path / "memory.sqlite"
    _populated(path, adjudicator, snapshot)
    connection = _without_event_trigger(path)
    connection.execute("DELETE FROM events WHERE position = 2")
    connection.commit()
    connection.close()

    report = Store(path).verify_chain()
    assert not report.ok
    assert "gap" in report.error or "predecessor" in report.error


def test_chain_detects_reordered_pair(tmp_path, adjudicator: KeyPair, snapshot: KeySnapshot) -> None:
    path = tmp_path / "memory.sqlite"
    _populated(path, adjudicator, snapshot)
    connection = _without_event_trigger(path)
    connection.execute("UPDATE events SET position = 99 WHERE position = 1")
    connection.execute("UPDATE events SET position = 1 WHERE position = 2")
    connection.execute("UPDATE events SET position = 2 WHERE position = 99")
    connection.commit()
    connection.close()

    report = Store(path).verify_chain()
    assert not report.ok
    assert "position" in report.error or "predecessor" in report.error


def test_chain_detects_changed_revision_payload(tmp_path, adjudicator: KeyPair, snapshot: KeySnapshot) -> None:
    path = tmp_path / "memory.sqlite"
    _populated(path, adjudicator, snapshot)
    connection = sqlite3.connect(path)
    connection.execute("DROP TRIGGER revisions_no_update")
    connection.execute("UPDATE revisions SET payload_jcs = ? WHERE record_position = 1", (b'{"value":2}',))
    connection.commit()
    connection.close()

    report = Store(path).verify_chain()
    assert not report.ok
    assert "payload digest" in report.error


def test_replay_reproduces_heads_and_chain(tmp_path, adjudicator: KeyPair, snapshot: KeySnapshot) -> None:
    path = tmp_path / "memory.sqlite"
    chain_head, heads = _populated(path, adjudicator, snapshot)
    original = Store(path)
    exported = original.export_events()
    replayed = Store.from_export(exported, lambda _epoch: snapshot, ledger_epoch=10)

    assert replayed.chain_head() == chain_head
    assert replayed.head(MemoryClass.EPISODES, "object-1") == heads[0]
    assert replayed.head(MemoryClass.STATE, "object-1") == heads[1]
    assert [item.body for item in replayed.events()] == [item.body for item in original.events()]
    assert replayed.verify_chain().ok


def test_export_honours_event_range(tmp_path, adjudicator: KeyPair, snapshot: KeySnapshot) -> None:
    path = tmp_path / "memory.sqlite"
    _populated(path, adjudicator, snapshot)
    exported = Store(path).export_events(start=2, end=3)
    assert exported["start"] == "2"
    assert exported["end"] == "3"
    assert [item["body"]["position"] for item in exported["events"]] == ["2", "3"]
    with pytest.raises(ValueError):
        Store.from_export(exported, lambda _epoch: snapshot, ledger_epoch=10)

def test_legacy_checkpoint_cannot_reassign_signed_history(
    tmp_path: Path, adjudicator: KeyPair, snapshot: KeySnapshot,
) -> None:
    path = tmp_path / "old-memory.sqlite"
    digest, _ = _populated(path, adjudicator, snapshot)
    with Store(path) as memory:
        anchor = memory.memory_chain_head()
        assert anchor.digest == digest
    with sqlite3.connect(path) as db:
        db.execute("DROP TABLE memory_owner")
    db.close()
    with pytest.raises(PermissionError, match="decisions"):
        Store(path, tenant="unrelated", legacy_binding=("unrelated", anchor))
    with Store(path, tenant="acct-a", legacy_binding=("acct-a", anchor)) as migrated:
        assert migrated.memory_chain_head() == anchor
        assert migrated.verify_chain().ok

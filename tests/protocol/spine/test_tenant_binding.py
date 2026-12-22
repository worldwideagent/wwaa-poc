"""Tenant assignment is a durable property of a single-authority file."""
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Barrier

import pytest
from wwaa_core.spine import ChainError, ChainHead, Store


def test_reopen_cannot_change_memory_owner(tmp_path: Path) -> None:
    path = tmp_path / "journal"
    with Store(path, tenant="alpha") as store:
        row = store.capture("note", {"test": 1}, capabilities={"ingest"})
        before = store.export_events()
    with pytest.raises(PermissionError):
        Store(path, tenant="beta")
    with Store(path, tenant="alpha") as store:
        assert store.revision(row.revision_id) == row
        assert store.export_events() == before
        assert store.verify_chain().ok


def test_legacy_assignment_requires_prior_owner_anchor(tmp_path: Path) -> None:
    path = tmp_path / "prior"
    with Store(path, tenant="alpha") as store:
        store.capture("fixture", {"v": 1}, capabilities={"ingest"})
        head = store.memory_chain_head()
        before = store.export_events()
    with sqlite3.connect(path) as db:
        db.execute("DROP TABLE memory_owner")
    db.close()
    with pytest.raises(PermissionError):
        Store(path, tenant="alpha")
    with pytest.raises(PermissionError):
        Store(path, tenant="alpha", legacy_binding=("beta", head))
    with pytest.raises(PermissionError):
        Store(path, tenant="alpha", legacy_binding=("alpha", ChainHead(head.digest, 9)))
    with Store(path, tenant="alpha", legacy_binding=("alpha", head)) as migrated:
        assert migrated.export_events() == before
    with pytest.raises(PermissionError):
        Store(path, tenant="beta", legacy_binding=("beta", head))
    with Store(path, tenant="alpha") as reopened:
        assert reopened.memory_chain_head() == head


def test_adoption_never_bootstraps_missing_or_empty_memory(tmp_path: Path) -> None:
    with Store(tmp_path / "source", tenant="alpha") as source:
        source.capture("fixture", {"v": 1}, capabilities={"ingest"})
        binding = ("alpha", source.memory_chain_head())
    missing = tmp_path / "missing"
    with pytest.raises(PermissionError):
        Store(missing, tenant="alpha", legacy_binding=binding)
    assert not missing.exists()

    empty = tmp_path / "empty"
    empty.touch()
    with pytest.raises(PermissionError):
        Store(empty, tenant="alpha", legacy_binding=binding)
    with Store(empty, tenant="beta") as bootstrapped:
        assert bootstrapped.position == 0
    with pytest.raises(PermissionError):
        Store(empty, tenant="beta", legacy_binding=("beta", binding[1]))


def test_bound_retry_rechecks_owner_and_full_checkpoint(tmp_path: Path) -> None:
    path = tmp_path / "memory #1?"
    with Store(path, tenant="alpha") as store:
        store.capture("fixture", {"v": 1}, capabilities={"ingest"})
        anchor = store.memory_chain_head()
    with Store(path, tenant="alpha", legacy_binding=("alpha", anchor)) as retry:
        assert retry.memory_chain_head() == anchor
    for wrong in (
        ("beta", anchor),
        ("alpha", ChainHead("different", anchor.position)),
        ("alpha", ChainHead(anchor.digest, anchor.position + 1)),
        ("alpha", ChainHead(anchor.digest, True)),
    ):
        with pytest.raises(PermissionError):
            Store(path, tenant="alpha", legacy_binding=wrong)
    with Store(path, tenant="alpha") as reopened:
        assert reopened.memory_chain_head() == anchor


@pytest.mark.parametrize("corrupt", [{"chain_head": "mismatch"}, {"end": "2"}])
def test_failed_restore_rolls_back_new_owner_and_records(tmp_path: Path, corrupt: dict[str, str]) -> None:
    with Store(tenant="alpha") as source:
        source.capture("fixture", {"v": 1}, capabilities={"ingest"})
        exported = source.export_events()
    path = tmp_path / "restored"
    with pytest.raises(ChainError):
        Store.from_export({**exported, **corrupt}, lambda _: None, path=path, ledger_epoch=1)
    with Store(path, tenant="beta") as empty:
        assert empty.position == 0
        assert empty.export_events()["revisions"] == []
    with pytest.raises(PermissionError):
        Store.from_export(exported, lambda _: None, path=path, ledger_epoch=1)
    with Store.from_export(exported, lambda _: None, path=tmp_path / "valid", ledger_epoch=1) as clone:
        assert clone.export_events() == exported


def test_competing_owner_assignment_has_one_winner(tmp_path: Path) -> None:
    path = tmp_path / "empty"
    with Store(path, tenant="setup"):
        pass
    with sqlite3.connect(path) as db:
        db.execute("DELETE FROM memory_owner")
    db.close()
    start = Barrier(2)

    def claim(who: str) -> str | None:
        start.wait(10)
        try:
            with Store(path, tenant=who):
                return who
        except PermissionError:
            return None

    with ThreadPoolExecutor(2) as pool:
        results = list(pool.map(claim, ("alpha", "beta")))
    assert results.count(None) == 1
    with Store(path, tenant=next(x for x in results if x is not None)) as winner:
        assert winner.position == 0

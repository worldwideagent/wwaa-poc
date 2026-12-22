"""Tenant assignment is a durable property of a single-authority file."""
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Barrier

import pytest
from wwaa_core.spine import ChainHead, Store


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

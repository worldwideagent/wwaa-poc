"""Concurrent read locking tests for ``wwaa_core.spine.Store``."""

from __future__ import annotations

import threading
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import pytest
from wwaa_core.spine import (
    ChainHead,
    ChainReport,
    Head,
    MemoryClass,
    MemoryEvent,
    PromotionRequest,
    RequestOutcome,
    Revision,
    RevisionNotFound,
    Store,
)

INGEST = {"ingest"}
WAIT_BLOCKED_S = 0.5
TIMEOUT_S = 10.0


class _SimulatedWriteFailure(RuntimeError):
    """Raised inside an active write transaction to force a rollback."""


def _seeded_store() -> tuple[Store, Revision, PromotionRequest, RequestOutcome]:
    """Build a store with one Episode, one request, and one terminal outcome."""
    store = Store()
    initial = store.capture("object-1", {"value": 1}, capabilities=INGEST)
    req = store.request_promotion(
        initial.revision_id,
        MemoryClass.STATE,
        "request-1",
        capabilities=INGEST,
        expected_head=initial.revision_id,
    )
    outcome = store.request_outcome("request-1")
    assert outcome is not None
    return store, initial, req, outcome


def _read_position(store: Store, _new_rev_id: str) -> int:
    return store.position


def _read_chain_head(store: Store, _new_rev_id: str) -> str | None:
    return store.chain_head()


def _read_memory_chain_head(store: Store, _new_rev_id: str) -> ChainHead:
    return store.memory_chain_head()


def _read_request(store: Store, _new_rev_id: str) -> PromotionRequest:
    return store.request("request-1")


def _read_request_outcome(store: Store, _new_rev_id: str) -> RequestOutcome | None:
    return store.request_outcome("request-1")


def _read_revision(store: Store, new_rev_id: str) -> Revision:
    return store.revision(new_rev_id)


def _read_revisions(store: Store, _new_rev_id: str) -> list[Revision]:
    return store.revisions()


def _read_head(store: Store, _new_rev_id: str) -> Head | None:
    return store.head(MemoryClass.EPISODES, "object-2")


def _read_events(store: Store, _new_rev_id: str) -> list[MemoryEvent]:
    return store.events()


def _read_verify_chain(store: Store, _new_rev_id: str) -> ChainReport:
    return store.verify_chain()


def _read_assert_chain(store: Store, _new_rev_id: str) -> None:
    return store.assert_chain()


def _read_export_events(store: Store, _new_rev_id: str) -> dict[str, Any]:
    return store.export_events()


READ_METHODS: dict[str, Callable[[Store, str], Any]] = {
    "position": _read_position,
    "chain_head": _read_chain_head,
    "memory_chain_head": _read_memory_chain_head,
    "request": _read_request,
    "request_outcome": _read_request_outcome,
    "revision": _read_revision,
    "revisions": _read_revisions,
    "head": _read_head,
    "events": _read_events,
    "verify_chain": _read_verify_chain,
    "assert_chain": _read_assert_chain,
    "export_events": _read_export_events,
}

# Every public Store member not in READ_METHODS must be named here with why it is excluded.
OTHER_PUBLIC_MEMBERS: dict[str, str] = {
    "capture": "write method; runs under _write(), which holds self._lock",
    "load_genesis_seed": "write method; runs under _write(), which holds self._lock",
    "request_promotion": "write method; reads through locked revision() and writes under _write()",
    "commit_promotion": "write method; runs under _write(), which holds self._lock",
    "from_export": "classmethod constructor; populates a new unshared Store under _write()",
    "close": "holds self._lock; tested separately in test_close_waits_for_active_write",
    "tenant": "immutable string set during __init__; needs no lock",
}


def _run_concurrent_read_during_capture(
    store: Store,
    monkeypatch: pytest.MonkeyPatch,
    reader: Callable[[Store, str], Any],
    *,
    fail_writer: bool,
) -> tuple[bool, MemoryEvent, Any, Any]:
    """Pause capture() after _append_event(), run reader in a second thread, then finish or fail."""
    writer_paused = threading.Event()
    release_writer = threading.Event()
    reader_started = threading.Event()
    reader_done = threading.Event()
    appended: list[MemoryEvent] = []
    real_append = store._append_event

    def pause_after_append(
        event_type: str,
        subject_rev: str,
        decision_id: str | None,
    ) -> MemoryEvent:
        event = real_append(event_type, subject_rev, decision_id)
        appended.append(event)
        writer_paused.set()
        if not release_writer.wait(TIMEOUT_S):
            raise TimeoutError("timed out waiting to release writer")
        if fail_writer:
            raise _SimulatedWriteFailure("abort capture before commit")
        return event

    def run_reader(new_rev_id: str) -> Any:
        reader_started.set()
        try:
            return reader(store, new_rev_id)
        finally:
            reader_done.set()

    with monkeypatch.context() as patch, ThreadPoolExecutor(max_workers=2) as pool:
        patch.setattr(store, "_append_event", pause_after_append)
        writer_future = pool.submit(
            store.capture,
            "object-2",
            {"value": 2},
            capabilities=INGEST,
        )
        reader_future = None
        try:
            assert writer_paused.wait(TIMEOUT_S), "writer did not reach _append_event"
            uncommitted = appended[0]
            new_rev_id = str(uncommitted.body["subject_rev"])
            reader_future = pool.submit(run_reader, new_rev_id)
            assert reader_started.wait(TIMEOUT_S), "reader thread did not start"
            answered_while_writing = reader_done.wait(WAIT_BLOCKED_S)
        finally:
            release_writer.set()

        if fail_writer:
            with pytest.raises(_SimulatedWriteFailure):
                writer_future.result(timeout=TIMEOUT_S)
            writer_result: Any = None
        else:
            writer_result = writer_future.result(timeout=TIMEOUT_S)

        assert reader_future is not None
        return answered_while_writing, uncommitted, writer_result, reader_future


@pytest.mark.parametrize("method_name", list(READ_METHODS))
def test_read_waits_for_capture_commit(
    method_name: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Each public read blocks during an active capture() and then returns committed state."""
    store, initial, req, outcome = _seeded_store()
    try:
        before_pos = store.position
        before_head = store.chain_head()
        answered_early, event, written, reader_future = _run_concurrent_read_during_capture(
            store,
            monkeypatch,
            READ_METHODS[method_name],
            fail_writer=False,
        )
        result = reader_future.result(timeout=TIMEOUT_S)
        assert not answered_early, f"{method_name} answered while capture() had not committed"

        new_rev_id = written.revision_id
        new_pos = before_pos + 1
        new_digest = event.event_digest
        assert new_digest != before_head

        if method_name == "position":
            assert result == new_pos
        elif method_name == "chain_head":
            assert result == new_digest
        elif method_name == "memory_chain_head":
            assert result == ChainHead(new_digest, new_pos)
        elif method_name == "request":
            assert result == req
        elif method_name == "request_outcome":
            assert result == outcome
        elif method_name == "revision":
            assert result == written
        elif method_name == "revisions":
            assert [rev.revision_id for rev in result] == [initial.revision_id, new_rev_id]
        elif method_name == "head":
            assert result == Head(MemoryClass.EPISODES, "object-2", new_rev_id, 1)
        elif method_name == "events":
            assert len(result) == new_pos
            assert result[-1].body["subject_rev"] == new_rev_id
            assert result[-1].event_digest == new_digest
        elif method_name == "verify_chain":
            assert result == ChainReport(True, new_pos, new_digest)
        elif method_name == "assert_chain":
            assert result is None
        elif method_name == "export_events":
            assert result["end"] == str(new_pos)
            assert result["chain_head"] == new_digest
            assert [item["revision_id"] for item in result["revisions"]] == [
                initial.revision_id,
                new_rev_id,
            ]
        else:
            raise AssertionError(f"unhandled read method: {method_name}")
    finally:
        store.close()


@pytest.mark.parametrize("method_name", list(READ_METHODS))
def test_read_does_not_see_rolled_back_capture(
    method_name: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """When capture() fails before commit, a concurrent reader never sees the rolled-back write."""
    store, initial, req, outcome = _seeded_store()
    try:
        before_pos = store.position
        before_head = store.chain_head()
        answered_early, event, _writer_result, reader_future = _run_concurrent_read_during_capture(
            store,
            monkeypatch,
            READ_METHODS[method_name],
            fail_writer=True,
        )
        new_rev_id = str(event.body["subject_rev"])
        if method_name == "revision":
            with pytest.raises(RevisionNotFound):
                reader_future.result(timeout=TIMEOUT_S)
            result: Any = None
        else:
            result = reader_future.result(timeout=TIMEOUT_S)

        assert store.position == before_pos

        if method_name == "position":
            assert result == before_pos
        elif method_name == "chain_head":
            assert result == before_head
        elif method_name == "memory_chain_head":
            assert result == ChainHead(before_head, before_pos)
        elif method_name == "request":
            assert result == req
        elif method_name == "request_outcome":
            assert result == outcome
        elif method_name == "revision":
            assert result is None
        elif method_name == "revisions":
            assert [rev.revision_id for rev in result] == [initial.revision_id]
        elif method_name == "head":
            assert result is None
        elif method_name == "events":
            assert len(result) == before_pos
            assert all(item.body["subject_rev"] != new_rev_id for item in result)
        elif method_name == "verify_chain":
            assert result == ChainReport(True, before_pos, before_head)
        elif method_name == "assert_chain":
            assert result is None
        elif method_name == "export_events":
            assert result["end"] == str(before_pos)
            assert result["chain_head"] == before_head
            assert [item["revision_id"] for item in result["revisions"]] == [initial.revision_id]
        else:
            raise AssertionError(f"unhandled read method: {method_name}")

        assert not answered_early, f"{method_name} answered while capture() had not rolled back"
    finally:
        store.close()


def test_the_chain_head_and_its_position_belong_together(monkeypatch: pytest.MonkeyPatch) -> None:
    """A write between the two reads of memory_chain_head() would pair a digest with a later position."""
    store, *_ = _seeded_store()
    before = store.memory_chain_head()
    written = threading.Event()
    real_chain_head = store.chain_head

    def write() -> None:
        store.capture("object-2", {"value": 2}, capabilities=INGEST)
        written.set()

    with monkeypatch.context() as patch, ThreadPoolExecutor(max_workers=1) as pool:

        def write_after_the_digest() -> str | None:
            digest = real_chain_head()
            writers.append(pool.submit(write))
            written.wait(WAIT_BLOCKED_S)
            return digest

        writers: list[Any] = []
        patch.setattr(store, "chain_head", write_after_the_digest)
        assert store.memory_chain_head() == before
        writers[0].result(timeout=TIMEOUT_S)
    assert store.position == before.position + 1
    store.close()


def test_close_waits_for_active_write(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """close() waits for an active write transaction instead of closing its connection mid-write."""
    path = tmp_path / "memory.sqlite"
    store = Store(path)
    episode = store.capture("object-1", {"value": 1}, capabilities=INGEST)

    writer_paused = threading.Event()
    release_writer = threading.Event()
    closer_started = threading.Event()
    closer_done = threading.Event()
    real_append = store._append_event

    def pause_after_append(
        event_type: str,
        subject_rev: str,
        decision_id: str | None,
    ) -> MemoryEvent:
        event = real_append(event_type, subject_rev, decision_id)
        writer_paused.set()
        if not release_writer.wait(TIMEOUT_S):
            raise TimeoutError("timed out waiting to release writer")
        return event

    def run_close() -> None:
        closer_started.set()
        try:
            store.close()
        finally:
            closer_done.set()

    with monkeypatch.context() as patch, ThreadPoolExecutor(max_workers=2) as pool:
        patch.setattr(store, "_append_event", pause_after_append)
        # request_promotion() does no database call after _write() exits, avoiding a post-commit close race.
        writer_future = pool.submit(
            store.request_promotion,
            episode.revision_id,
            MemoryClass.STATE,
            "request-1",
            capabilities=INGEST,
        )
        closer_future = None
        try:
            assert writer_paused.wait(TIMEOUT_S), "writer did not reach _append_event"
            closer_future = pool.submit(run_close)
            assert closer_started.wait(TIMEOUT_S), "closer thread did not start"
            closed_while_writing = closer_done.wait(WAIT_BLOCKED_S)
        finally:
            release_writer.set()

        prom_req = writer_future.result(timeout=TIMEOUT_S)
        assert closer_future is not None
        closer_future.result(timeout=TIMEOUT_S)

    assert not closed_while_writing, "close() ran while request_promotion() held the write transaction"
    with Store(path) as reopened:
        assert reopened.request("request-1") == prom_req
        assert reopened.verify_chain().ok


def test_all_public_store_members_are_accounted_for() -> None:
    """Notice any new public Store method or property that is not covered by the read-lock tests."""
    public = {name for name in dir(Store) if not name.startswith("_")}
    read_names = set(READ_METHODS)
    other_names = set(OTHER_PUBLIC_MEMBERS)
    assert read_names.isdisjoint(other_names)
    assert all(reason.strip() for reason in OTHER_PUBLIC_MEMBERS.values())
    assert public == read_names | other_names

    # Decorated methods and properties must keep their names and docstrings.
    for name in read_names | {"close"}:
        member = getattr(Store, name)
        assert isinstance(member.__doc__, str) and member.__doc__.strip()
        if not isinstance(member, property):
            assert member.__name__ == name

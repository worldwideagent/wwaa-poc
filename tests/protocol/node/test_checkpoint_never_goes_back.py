"""A checked checkpoint never replaces a newer one accepted by the node."""

from __future__ import annotations

import threading
from concurrent.futures import ThreadPoolExecutor

import pytest
from wwaa_core.canonical import parse_index
from wwaa_services.agent_node.runtime.status import StatusUnavailableError
from wwaa_services.ledger_node.contract import FinalizedCheckpointView

from tests.protocol.node.conftest import NodeTestCluster
from tests.protocol.node.test_final_receipt import (
    ENDED,
    HOLDS,
    _assert_complete,
    _close_on_the_ledger,
    _receipts,
    _told,
)
from tests.protocol.node.test_hold_event_basis import (
    _advance_ledger_only,
    _max_payout_checkpoint_seq,
    _open_holds_without_polling,
)

TIMEOUT_S = 20.0


def _sequence(view: FinalizedCheckpointView) -> int:
    return parse_index(str(view.body["sequence"]))


def test_older_covering_checkpoint_does_not_close_a_hold(
    fresh_real_cluster: NodeTestCluster,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A signed older checkpoint waits, and the newer checkpoint closes each hold once."""
    _open_holds_without_polling(fresh_real_cluster, monkeypatch, suffix="checkpoint-hold")
    _close_on_the_ledger(fresh_real_cluster)
    engine = fresh_real_cluster.sam.engine
    covering_view = engine.ledger.get_latest_checkpoint()
    required_seq = max(_max_payout_checkpoint_seq(engine, hold_id) for hold_id in HOLDS)
    _advance_ledger_only(fresh_real_cluster, 1)
    newer_view = engine.ledger.get_latest_checkpoint()
    covering_seq, newer_seq = _sequence(covering_view), _sequence(newer_view)
    assert required_seq <= covering_seq < newer_seq

    engine.status.get_account_status("sam", respect_pause=False)
    assert engine.store.get_meta("highest_checkpoint_seq") == str(newer_seq)
    holds_before = engine.store.list_known_holds()

    with monkeypatch.context() as patch:
        patch.setattr(engine.ledger, "get_latest_checkpoint", lambda: covering_view)
        engine.status.sync_holds_and_clock()
        assert engine.store.list_known_holds() == holds_before
        assert not _told(engine, *ENDED.values())
        assert not _receipts(engine)

    engine.status.sync_holds_and_clock()
    _assert_complete(engine)
    engine.status.sync_holds_and_clock()
    _assert_complete(engine)
    assert engine.store.get_meta("highest_checkpoint_seq") == str(newer_seq)


def test_covering_checkpoint_sets_the_high_watermark_for_account_status(
    fresh_real_cluster: NodeTestCluster,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A checkpoint accepted for journal coverage also rejects an older account status."""
    engine = fresh_real_cluster.sam.engine
    older_view = engine.ledger.get_latest_checkpoint()
    older_status = engine.ledger.get_account_status("sam")
    _advance_ledger_only(fresh_real_cluster, 1)
    newer_view = engine.ledger.get_latest_checkpoint()
    older_seq, newer_seq = _sequence(older_view), _sequence(newer_view)
    assert older_seq < newer_seq

    accepted = engine.status._covering_checkpoint(0)
    assert accepted.body_digest == newer_view.body_digest

    with monkeypatch.context() as patch:
        patch.setattr(engine.ledger, "get_latest_checkpoint", lambda: older_view)
        patch.setattr(engine.ledger, "get_account_status", lambda _account_id: older_status)
        with pytest.raises(
            StatusUnavailableError,
            match=f"checkpoint sequence regressed from {newer_seq} to {older_seq}",
        ):
            engine.status.get_account_status("sam", respect_pause=False)
    assert engine.store.get_meta("highest_checkpoint_seq") == str(newer_seq)


def test_paused_older_answer_does_not_lower_a_newer_high_watermark(
    fresh_real_cluster: NodeTestCluster,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The first request keeps its earlier watermark read and cannot undo a later acceptance."""
    _advance_ledger_only(fresh_real_cluster, 1)
    engine = fresh_real_cluster.sam.engine
    older_view = engine.ledger.get_latest_checkpoint()
    older_status = engine.ledger.get_account_status("sam")
    at_gap = threading.Event()
    go_on = threading.Event()
    paused = False
    real_checkpoint = engine.ledger.get_latest_checkpoint

    def pause_first_answer() -> FinalizedCheckpointView:
        nonlocal paused
        if paused:
            return real_checkpoint()
        answer = real_checkpoint()
        paused = True
        at_gap.set()
        if not go_on.wait(TIMEOUT_S):
            raise TimeoutError("timed out waiting to release the first checkpoint request")
        return answer

    with monkeypatch.context() as patch, ThreadPoolExecutor(max_workers=2) as pool:
        patch.setattr(engine.ledger, "get_latest_checkpoint", pause_first_answer)
        patch.setattr(engine.ledger, "get_account_status", lambda _account_id: older_status)
        first = pool.submit(engine.status.get_account_status, "sam", respect_pause=False)
        try:
            assert at_gap.wait(TIMEOUT_S), "first checkpoint request did not reach the pause"
            _advance_ledger_only(fresh_real_cluster, 1)
            newer_view = fresh_real_cluster.ledger_client.get_latest_checkpoint()
            second = pool.submit(engine.status._covering_checkpoint, 0)
            accepted_newer = second.result(timeout=TIMEOUT_S)
        finally:
            go_on.set()
        accepted_older = first.result(timeout=TIMEOUT_S)

    older_seq, newer_seq = _sequence(older_view), _sequence(newer_view)
    assert older_seq < newer_seq
    assert parse_index(accepted_older.checkpoint_seq) == older_seq
    assert parse_index(accepted_newer.body["sequence"]) == newer_seq
    assert engine.store.get_meta("highest_checkpoint_seq") == str(newer_seq)


def test_restart_keeps_the_high_watermark_for_covering_checkpoints(
    fresh_real_cluster: NodeTestCluster,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A restarted node still rejects a checkpoint below its durable high watermark."""
    engine = fresh_real_cluster.sam.engine
    older_view = engine.ledger.get_latest_checkpoint()
    _advance_ledger_only(fresh_real_cluster, 1)
    newer_view = fresh_real_cluster.ledger_client.get_latest_checkpoint()
    older_seq, newer_seq = _sequence(older_view), _sequence(newer_view)
    assert older_seq < newer_seq
    accepted = engine.status._covering_checkpoint(0)
    assert accepted.body_digest == newer_view.body_digest

    restarted = fresh_real_cluster.restart_node("sam").engine
    assert restarted.status._cached_checkpoint_seq == 0
    with monkeypatch.context() as patch:
        patch.setattr(restarted.ledger, "get_latest_checkpoint", lambda: older_view)
        with pytest.raises(
            StatusUnavailableError,
            match=f"checkpoint sequence regressed from {newer_seq} to {older_seq}",
        ):
            restarted.status._covering_checkpoint(0)
    assert restarted.store.get_meta("highest_checkpoint_seq") == str(newer_seq)


def test_two_accepted_checkpoints_at_once_keep_the_higher_number(
    fresh_real_cluster: NodeTestCluster,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The lower number read the old highest one first, and must not be written over the higher one."""
    engine = fresh_real_cluster.sam.engine
    highest = int(engine.store.get_meta("highest_checkpoint_seq", "0") or "0")
    real_get_meta = engine.store.get_meta
    started = threading.Event()
    done = threading.Event()

    def raise_higher() -> None:
        started.set()
        engine.status._raise_highest_checkpoint_seq(highest + 2)
        done.set()

    other = threading.Thread(target=raise_higher)

    def let_the_other_go_first(key: str, default: str | None = None) -> str | None:
        value = real_get_meta(key, default)
        if key == "highest_checkpoint_seq" and threading.current_thread() is not other and not started.is_set():
            other.start()
            assert started.wait(TIMEOUT_S)
            # With the transaction the other thread has to wait, so this time runs out.
            done.wait(1.0)
        return value

    with monkeypatch.context() as patch:
        patch.setattr(engine.store, "get_meta", let_the_other_go_first)
        engine.status._raise_highest_checkpoint_seq(highest + 1)
        other.join(TIMEOUT_S)
    assert done.is_set()
    assert engine.store.get_meta("highest_checkpoint_seq") == str(highest + 2)

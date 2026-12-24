"""An observation with both signatures settles its hold, also if the settlement was never stored."""

from __future__ import annotations

import sqlite3
import threading
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from typing import Any

import httpx
import pytest
from wwaa_core.errors import Stage
from wwaa_services.agent_node.hooks_contract import ClockAdvanceRequest
from wwaa_services.agent_node.runtime.border_intake import _evidence_settlement_operation_id
from wwaa_services.agent_node.runtime.status import StatusUnavailableError

from tests.protocol.node.conftest import NodeHandle, NodeTestCluster
from tests.protocol.node.test_evidence_settlement_recovery import Crash, _settlement_count
from tests.protocol.node.test_operation_events import _caller
from tests.protocol.node.test_r5_ruling19_events_spine import _setup_open_act1_holds
from tests.protocol.node.test_two_requests_at_once import _observe_draft

PRIMARY, SECONDARY = "hold-act1-primary", "hold-act1-secondary"
JOIN_TIMEOUT_S = 20.0
SETTLE = "_maybe_settle_cosigned_observation"


class _Pair:
    """An observation that both parties sign, and what became of it on the node of the payee (Alex)."""

    def __init__(self, cluster: NodeTestCluster, patch: pytest.MonkeyPatch, suffix: str) -> None:
        self.cluster, self.patch, self.suffix = cluster, patch, suffix
        self.pinned = _setup_open_act1_holds(cluster, suffix=suffix)
        self.obs_key = f"{self.pinned.term_cid}:{self.pinned.protocol_terms.observation_slots[0]}"
        self.hold_account = cluster.ledger_client.get_ledger_hold(PRIMARY).hold_account

    def draft(self, who: str) -> Any:
        other = {"alex": "sam", "sam": "alex"}[who]
        return _observe_draft(self.pinned.term_cid, f"both-{who}-{self.suffix}", other)

    def sign(self, who: str) -> None:
        engine = getattr(self.cluster, who).engine
        answer = engine.submit_draft(_caller(engine), self.draft(who), idempotency_key=f"both-{who}-{self.suffix}")
        assert answer.stage is Stage.CONFIRMED

    def complete(self, attempt: Callable[..., Any], *, last: str) -> None:
        """Both parties sign, ``last`` as the second one. ``attempt`` takes the place of the settlement."""
        self.cluster.advance_clock(72)
        self.sign("sam" if last == "alex" else "alex")
        border = self.cluster.alex.engine.border
        if last == "alex":
            with self.patch.context() as patch:
                patch.setattr(border, SETTLE, attempt)
                self.sign("alex")
            return
        # Deliver the envelope by hand: the attempt may stop the node of the payee, not the one of the payer.
        envelopes: list[dict[str, Any]] = []

        def keep(envelope: dict[str, Any]) -> Any:
            envelopes.append(envelope)
            raise httpx.ConnectError("kept for the delivery by hand")

        sam = self.cluster.sam.engine
        with self.patch.context() as patch:
            patch.setattr(sam.peer_client_for("alex"), "post_consultations", keep)
            sam.submit_draft(_caller(sam), self.draft("sam"), idempotency_key=f"both-sam-{self.suffix}")
        [envelope] = envelopes
        with self.patch.context() as patch:
            patch.setattr(border, SETTLE, attempt)
            border.handle_envelope("consultations", envelope)

    def stop_after_both_signatures(self, *, last: str = "alex") -> None:
        def stop(**_kwargs: Any) -> bool:
            raise Crash

        with pytest.raises(Crash):
            self.complete(stop, last=last)
        self.assert_nothing_settled()

    def observation(self, node: NodeHandle | None = None) -> dict[str, Any]:
        row = (node or self.cluster.alex).engine.store.get_observation(self.obs_key)
        assert row is not None and len(row["signatures"]) == 2
        return row

    @property
    def settle_op_id(self) -> str:
        op_id = _evidence_settlement_operation_id(self.observation()["statement_digest"])
        assert op_id is not None
        return op_id

    def assert_nothing_settled(self) -> None:
        assert self.observation()["settled"] is False
        assert self.cluster.alex.engine.store.get_operation(self.settle_op_id) is None
        assert self.cluster.ledger_client.get_ledger_hold(PRIMARY).state == "OPEN"
        assert _settlement_count(self.cluster, self.hold_account) == 0

    def assert_settled_once(self) -> None:
        assert self.cluster.ledger_client.get_ledger_hold(PRIMARY).state == "SETTLED"
        assert _settlement_count(self.cluster, self.hold_account) == 1
        row = self.cluster.alex.engine.store.get_operation(self.settle_op_id)
        assert row is not None and row["stage"] == Stage.CONFIRMED.value
        assert self.observation()["settled"] is True


@pytest.fixture
def make_pair(
    fresh_real_cluster: NodeTestCluster, monkeypatch: pytest.MonkeyPatch
) -> Callable[[str], _Pair]:
    return lambda suffix: _Pair(fresh_real_cluster, monkeypatch, suffix)


def _record_ledger_calls(node: NodeHandle, patch: pytest.MonkeyPatch) -> list[tuple[str, Any]]:
    """List every call of this node to the ledger with its first argument."""
    ledger, calls = node.engine.ledger, []

    def recorded(name: str) -> Callable[..., Any]:
        real = getattr(ledger, name)

        def call(*args: Any, **kwargs: Any) -> Any:
            first = args[0] if args else kwargs.get("op")
            calls.append((name, getattr(first, "operation_id", first)))
            return real(*args, **kwargs)

        return call

    for name in (
        "get_healthz", "submit_ledger_op", "get_ledger_operation", "get_account_status",
        "get_latest_checkpoint", "get_ledger_hold", "get_ledger_journal",
    ):
        patch.setattr(ledger, name, recorded(name))
    return calls


def _calls_of_a_poll(node: NodeHandle, patch: pytest.MonkeyPatch) -> list[tuple[str, Any]]:
    with patch.context() as recording:
        calls = _record_ledger_calls(node, recording)
        node.app_client.list_holds()
    return calls


def _sent(calls: list[tuple[str, Any]]) -> list[Any]:
    return [first for name, first in calls if name == "submit_ledger_op"]


@pytest.mark.parametrize("last", ["alex", "sam"], ids=["own-signature-last", "other-signature-last"])
def test_the_next_poll_settles_after_a_stop(
    fresh_real_cluster: NodeTestCluster,
    monkeypatch: pytest.MonkeyPatch,
    make_pair: Callable[[str], _Pair],
    last: str,
) -> None:
    """The stop comes after both signatures are stored and before a settlement operation exists."""
    cluster, pair = fresh_real_cluster, make_pair(f"stop-{last}")
    pair.stop_after_both_signatures(last=last)

    alex = cluster.restart_node("alex")
    signed = alex.delegate_sign_count()
    assert _sent(_calls_of_a_poll(alex, monkeypatch)) == [pair.settle_op_id]
    pair.assert_settled_once()

    assert _sent(_calls_of_a_poll(alex, monkeypatch)) == []
    alex = cluster.restart_node("alex")
    assert _sent(_calls_of_a_poll(alex, monkeypatch)) == []
    pair.assert_settled_once()
    assert alex.delegate_sign_count() == signed


@pytest.mark.parametrize("unreadable", ["status", "hold"])
def test_the_next_poll_settles_what_could_not_be_read_before(
    fresh_real_cluster: NodeTestCluster,
    monkeypatch: pytest.MonkeyPatch,
    make_pair: Callable[[str], _Pair],
    unreadable: str,
) -> None:
    """Without a restart: the node could not read the status, or the hold, when the second signature came."""
    pair, engine = make_pair(f"unreadable-{unreadable}"), fresh_real_cluster.alex.engine
    real_settle = getattr(engine.border, SETTLE)
    failed: list[Any] = []

    def fail(account_or_hold: str, **_kwargs: Any) -> Any:
        failed.append(account_or_hold)
        raise StatusUnavailableError("not readable now")

    def settle_while_unreadable(**kwargs: Any) -> Any:
        with monkeypatch.context() as patch:
            if unreadable == "status":
                patch.setattr(engine.status, "get_account_status", fail)
            else:
                patch.setattr(engine.ledger, "get_ledger_hold", fail)
            return real_settle(**kwargs)

    pair.complete(settle_while_unreadable, last="alex")
    assert failed == ["sam" if unreadable == "status" else PRIMARY]
    pair.assert_nothing_settled()

    assert _sent(_calls_of_a_poll(fresh_real_cluster.alex, monkeypatch)) == [pair.settle_op_id]
    pair.assert_settled_once()
    assert _sent(_calls_of_a_poll(fresh_real_cluster.alex, monkeypatch)) == []


def test_a_draft_that_began_before_the_hour_changed_settles(
    fresh_real_cluster: NodeTestCluster,
    monkeypatch: pytest.MonkeyPatch,
    make_pair: Callable[[str], _Pair],
) -> None:
    """Alex's draft has read the clock. Then the hour changes and Sam signs: that signature is not valid yet."""
    cluster, pair = fresh_real_cluster, make_pair("hour")
    cluster.advance_clock(71)
    engine = cluster.alex.engine
    read_clock, go_on = threading.Event(), threading.Event()
    real_context = engine.status.get_gate_context

    def slow_context() -> Any:
        context = real_context()
        if not read_clock.is_set():
            read_clock.set()
            assert go_on.wait(JOIN_TIMEOUT_S), "the draft was not released"
        return context

    with monkeypatch.context() as patch, ThreadPoolExecutor(max_workers=1) as pool:
        patch.setattr(engine.status, "get_gate_context", slow_context)
        draft = pool.submit(pair.sign, "alex")
        try:
            assert read_clock.wait(JOIN_TIMEOUT_S), "the draft did not read the clock"
            assert cluster.inproc_ledger is not None and cluster.inproc_ledger.hooks_client is not None
            cluster.inproc_ledger.hooks_client.advance_clock(ClockAdvanceRequest(hours="1"), idempotency_key="hour")
            pair.sign("sam")
        finally:
            go_on.set()
        draft.result(timeout=JOIN_TIMEOUT_S)
    starts = [s["ctx"]["validity_and_fence"]["not_before"] for s in pair.observation()["signatures"]]
    assert starts == ["72", "71"]
    pair.assert_nothing_settled()

    assert _sent(_calls_of_a_poll(cluster.alex, monkeypatch)) == [pair.settle_op_id]
    pair.assert_settled_once()


def test_a_poll_that_read_the_clock_too_early_leaves_it_to_the_next_one(
    fresh_real_cluster: NodeTestCluster,
    monkeypatch: pytest.MonkeyPatch,
    make_pair: Callable[[str], _Pair],
) -> None:
    cluster, pair = fresh_real_cluster, make_pair("early-poll")
    pair.stop_after_both_signatures()
    alex = cluster.restart_node("alex")
    alex.engine.border.settle_waiting_observations(71)
    pair.assert_nothing_settled()

    assert _sent(_calls_of_a_poll(alex, monkeypatch)) == [pair.settle_op_id]
    pair.assert_settled_once()


@pytest.mark.parametrize("when", ["poll", "signature"])
def test_a_locked_database_does_not_end_the_wait(
    fresh_real_cluster: NodeTestCluster,
    monkeypatch: pytest.MonkeyPatch,
    make_pair: Callable[[str], _Pair],
    when: str,
) -> None:
    cluster, pair = fresh_real_cluster, make_pair(f"locked-{when}")

    def locked(**_kwargs: Any) -> bool:
        raise sqlite3.OperationalError("database is locked")

    if when == "poll":
        pair.stop_after_both_signatures()
        alex = cluster.restart_node("alex")
        with monkeypatch.context() as patch:
            patch.setattr(alex.engine.border, SETTLE, locked)
            assert _sent(_calls_of_a_poll(alex, patch)) == []
    else:
        alex = cluster.alex
        with pytest.raises(sqlite3.OperationalError):
            pair.complete(locked, last="alex")
    pair.assert_nothing_settled()

    assert _sent(_calls_of_a_poll(alex, monkeypatch)) == [pair.settle_op_id]
    pair.assert_settled_once()


def test_an_observation_waits_for_its_hold_without_a_call_of_its_own(
    fresh_real_cluster: NodeTestCluster,
    monkeypatch: pytest.MonkeyPatch,
    make_pair: Callable[[str], _Pair],
) -> None:
    """The payee signs, but its node has not found the payment yet. The poll that finds it settles."""
    pair, alex = make_pair("unknown-hold"), fresh_real_cluster.alex
    real_get = alex.engine.ledger.get_ledger_hold

    def not_found(hold_id: str) -> Any:
        real_get("no-such-hold")

    with monkeypatch.context() as patch:
        patch.setattr(alex.engine.ledger, "get_ledger_hold", not_found)
        pair.complete(getattr(alex.engine.border, SETTLE), last="alex")
        assert alex.engine.store.get_known_hold(PRIMARY) is None
        pair.assert_nothing_settled()
        for _ in range(2):
            calls = _calls_of_a_poll(alex, patch)
            # Only the search for the holds of its own terms, which every poll makes.
            assert [c for c in calls if c[0] != "get_healthz"] == [
                ("get_ledger_hold", PRIMARY), ("get_ledger_hold", SECONDARY)
            ]

    assert _sent(_calls_of_a_poll(alex, monkeypatch)) == [pair.settle_op_id]
    pair.assert_settled_once()


def test_the_node_of_the_payer_has_nothing_to_do(
    fresh_real_cluster: NodeTestCluster,
    monkeypatch: pytest.MonkeyPatch,
    make_pair: Callable[[str], _Pair],
) -> None:
    """There the observation stays unsettled for ever. Its polls cost the same as with one signature."""
    cluster, pair = fresh_real_cluster, make_pair("payer")
    cluster.advance_clock(72)
    pair.sign("alex")
    sam = cluster.restart_node("sam")
    with_one_signature = _calls_of_a_poll(sam, monkeypatch)

    def do_nothing(**_kwargs: Any) -> bool:
        return False

    with monkeypatch.context() as patch:
        patch.setattr(cluster.alex.engine.border, SETTLE, do_nothing)
        pair.sign("sam")
    assert pair.observation(sam)["settled"] is False
    for _ in range(2):
        sam = cluster.restart_node("sam")
        for _ in range(2):
            assert _calls_of_a_poll(sam, monkeypatch) == with_one_signature
    assert _sent(with_one_signature) == []
    assert pair.observation(sam)["settled"] is False
    assert sam.engine.store.get_operation(pair.settle_op_id) is None
    pair.assert_nothing_settled()


@pytest.mark.parametrize("reason", ["does-not-verify", "unexpected-error"])
def test_what_cannot_settle_is_tried_once(
    fresh_real_cluster: NodeTestCluster,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    make_pair: Callable[[str], _Pair],
    reason: str,
) -> None:
    """One warning, and later polls answer as before without another call to the ledger."""
    cluster, pair = fresh_real_cluster, make_pair(reason)
    pair.stop_after_both_signatures()
    if reason == "does-not-verify":
        row = pair.observation()
        broken = dict(row["signatures"][0])
        broken["sig"] = ("1" if broken["sig"][0] == "0" else "0") + broken["sig"][1:]
        cluster.alex.engine.store.upsert_observation(
            obs_key=pair.obs_key, term_cid=row["term_cid"], slot=row["slot"], statement=row["statement"],
            statement_digest=row["statement_digest"], signatures=[broken, row["signatures"][1]],
            settled=False, epoch=row["recorded_epoch"],
        )
    alex = cluster.restart_node("alex")
    tried: list[str] = []
    real_verify = alex.engine.border._verify_cosigned_observation

    def verify(**kwargs: Any) -> Any:
        tried.append(kwargs["slot"])
        if reason == "unexpected-error":
            raise RuntimeError("no such thing")
        return real_verify(**kwargs)

    with monkeypatch.context() as patch:
        patch.setattr(alex.engine.border, "_verify_cosigned_observation", verify)
        caplog.clear()
        first = _calls_of_a_poll(alex, patch)
        assert len(tried) == 1
        text = "verification failed" if reason == "does-not-verify" else "cannot be settled"
        assert [text in r.getMessage() for r in caplog.records if r.levelname == "WARNING"] == [True]
        caplog.clear()
        later = [_calls_of_a_poll(alex, patch) for _ in range(2)]

    assert len(tried) == 1
    assert [r for r in caplog.records if r.levelname == "WARNING"] == []
    assert later[0] == later[1] and len(later[0]) < len(first)
    assert not any(name == "get_account_status" for name, _ in later[0])
    pair.assert_nothing_settled()


def test_a_hold_that_closed_during_the_stop_is_left_alone(
    fresh_real_cluster: NodeTestCluster,
    monkeypatch: pytest.MonkeyPatch,
    make_pair: Callable[[str], _Pair],
) -> None:
    """The time limit has paid the payee meanwhile. The node sends no second settlement."""
    cluster, pair = fresh_real_cluster, make_pair("closed")
    pair.stop_after_both_signatures()
    assert cluster.inproc_ledger is not None and cluster.inproc_ledger.hooks_client is not None
    # Not cluster.advance_clock: that would let the stopped node look at its holds.
    cluster.inproc_ledger.hooks_client.advance_clock(ClockAdvanceRequest(hours="96"), idempotency_key="to-the-limit")
    assert cluster.ledger_client.get_ledger_hold(PRIMARY).state == "SETTLED"
    assert _settlement_count(cluster, pair.hold_account) == 1

    alex = cluster.restart_node("alex")
    known = alex.engine.store.get_known_hold(PRIMARY)
    assert known is not None and known["state"] == "OPEN"
    for _ in range(2):
        assert _sent(_calls_of_a_poll(alex, monkeypatch)) == []
    assert alex.engine.store.get_operation(pair.settle_op_id) is None
    assert _settlement_count(cluster, pair.hold_account) == 1


@pytest.mark.parametrize("second", ["poll", "signature"])
def test_two_at_the_same_moment_send_one_settlement(
    fresh_real_cluster: NodeTestCluster,
    monkeypatch: pytest.MonkeyPatch,
    make_pair: Callable[[str], _Pair],
    second: str,
) -> None:
    """While one poll settles, another poll does not wait for it, and a repeated signature sends nothing."""
    cluster, pair = fresh_real_cluster, make_pair(f"two-{second}")
    pair.stop_after_both_signatures()
    alex = cluster.restart_node("alex")
    engine = alex.engine
    at_gap, go_on = threading.Event(), threading.Event()

    def pause_once(real: Callable[..., Any], *, before: bool) -> Callable[..., Any]:
        def paused(*args: Any, **kwargs: Any) -> Any:
            if at_gap.is_set():
                return real(*args, **kwargs)
            answer = None if before else real(*args, **kwargs)
            at_gap.set()
            assert go_on.wait(JOIN_TIMEOUT_S), "the first poll was not released"
            return real(*args, **kwargs) if before else answer

        return paused

    def sign_again() -> None:
        row = pair.observation()
        engine.border.record_observation_signature(
            term_cid=row["term_cid"], slot=row["slot"], statement=row["statement"],
            statement_digest=row["statement_digest"], signature_block=row["signatures"][0], epoch=72,
        )

    with monkeypatch.context() as patch, ThreadPoolExecutor(max_workers=2) as pool:
        calls = _record_ledger_calls(alex, patch)
        if second == "poll":  # The operation is stored, and its answer is still to come.
            patch.setattr(engine.ledger, "submit_ledger_op", pause_once(engine.ledger.submit_ledger_op, before=True))
        else:  # The hold is read as open, and the operation is not stored yet.
            patch.setattr(engine.ledger, "get_ledger_hold", pause_once(engine.ledger.get_ledger_hold, before=False))
        first = pool.submit(engine.status.sync_holds_and_clock)
        try:
            assert at_gap.wait(JOIN_TIMEOUT_S), "the first poll did not try the settlement"
            assert ("get_account_status", "sam") in calls, "the first poll is not inside the settlement"
            other = pool.submit(engine.status.sync_holds_and_clock if second == "poll" else sign_again)
            other.result(timeout=JOIN_TIMEOUT_S)
        finally:
            go_on.set()
        first.result(timeout=JOIN_TIMEOUT_S)

    assert _sent(calls) == [pair.settle_op_id]
    pair.assert_settled_once()

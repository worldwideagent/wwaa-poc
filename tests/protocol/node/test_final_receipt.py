"""One ending of a hold gives one event, and one paid operation gives one final receipt.

The payer's node can stop at any point, and two callers can poll it at the same time.
"""

from __future__ import annotations

import secrets
from collections import Counter
from typing import Any

import pytest
from wwaa_core.errors import Stage
from wwaa_services.agent_node.hooks_contract import ClockAdvanceRequest
from wwaa_services.agent_node.runtime.status import StatusUnavailableError

from tests.protocol.node.conftest import NodeTestCluster
from tests.protocol.node.test_payment_record_crash import COST, FIRST_ENDS, HOLDS, Crash
from tests.protocol.node.test_r5_ruling19_events_spine import _setup_open_act1_holds
from tests.stubnode.act1 import ACT1_DEFAULT_PROTOCOL_TERMS

FIRST, SECOND = HOLDS
ENDED = {FIRST: "SETTLED", SECOND: "RELEASED"}
# The calls of the node's store that follow the ledger's answers in one poll, in their order.
STOPS = [
    ("append_event", lambda kw: kw["kind"] == "hold.updated" and kw["payload"]["hold_id"] == FIRST),
    ("upsert_known_hold", lambda hold: hold["hold_id"] == FIRST),
    ("append_event", lambda kw: kw["kind"] == "hold.updated" and kw["payload"]["hold_id"] == SECOND),
    ("upsert_known_hold", lambda hold: hold["hold_id"] == SECOND),
    ("save_budget_ledger", lambda _: True),
    ("save_operation", lambda _: True),
    ("append_operation_history", lambda _: True),
    ("append_event", lambda kw: kw["kind"] == "receipt.final"),
]


@pytest.fixture
def opened(fresh_real_cluster: NodeTestCluster, monkeypatch: pytest.MonkeyPatch) -> NodeTestCluster:
    monkeypatch.setitem(ACT1_DEFAULT_PROTOCOL_TERMS["holds"][0], "max_hold_epochs", str(FIRST_ENDS))
    _setup_open_act1_holds(fresh_real_cluster, suffix="final")
    fresh_real_cluster.advance_clock(1)
    return fresh_real_cluster


def _close_on_the_ledger(cluster: NodeTestCluster) -> None:
    """Both holds end, and no node has looked yet."""
    assert cluster.inproc_ledger is not None and cluster.inproc_ledger.hooks_client is not None
    cluster.inproc_ledger.hooks_client.advance_clock(
        ClockAdvanceRequest(hours="200"), idempotency_key=f"clock-{secrets.token_hex(8)}"
    )


def _told(engine: Any, *states: str) -> Counter[str]:
    events, _, _ = engine.store.list_events(after_seq=0, limit=500, kinds=["hold.updated"])
    return Counter(e["payload"]["hold_id"] for e in events if e["payload"]["state"] in states)


def _payment(engine: Any) -> dict[str, Any]:
    [payment] = [o for o in engine.store.list_operations() if o["action_kind"] == "PAY_HOLD"]
    return payment


def _receipts(engine: Any) -> list[dict[str, Any]]:
    return engine.store.list_events(after_seq=0, limit=500, kinds=["receipt.final"])[0]


def _assert_complete(engine: Any) -> None:
    """Everything is told once, and the three records of the final receipt agree."""
    assert _told(engine, *ENDED.values()) == dict.fromkeys(HOLDS, 1)
    assert {h["hold_id"]: h["state"] for h in engine.store.list_known_holds()} == ENDED
    payment = _payment(engine)
    assert payment["stage"] == Stage.SETTLED.value and payment["exposure"] == []
    history = engine.store.get_operation_history(payment["operation_id"])
    assert [row["event_name"] for row in history].count("SETTLE") == 1
    [receipt], [event] = payment["receipts"][-1:], _receipts(engine)
    assert event["payload"]["checkpoint_seq"] == receipt["checkpoint_seq"]
    assert event["payload"]["finality_basis"] == receipt["finality_basis"]
    assert event["payload"]["payer_net_cost"] == str(COST)
    ledger = engine.store.load_budget_ledger("sam")
    assert (sum(v for _, v in ledger.spent), ledger.reservations) == (COST, ())


def test_a_stop_at_any_point_loses_and_doubles_nothing(opened: NodeTestCluster) -> None:
    _close_on_the_ledger(opened)
    for name, here in STOPS:
        store = opened.sam.engine.store
        real = getattr(store, name)

        def stop(*args: Any, real: Any = real, here: Any = here, **kwargs: Any) -> Any:
            if here(args[0] if args else kwargs):
                raise Crash
            return real(*args, **kwargs)

        setattr(store, name, stop)
        with pytest.raises(Crash):
            opened.sam.engine.status.sync_holds_and_clock()
        opened.restart_node("sam")
    opened.sam.engine.status.sync_holds_and_clock()
    _assert_complete(opened.sam.engine)
    opened.sam.engine.status.sync_holds_and_clock()
    _assert_complete(opened.sam.engine)


@pytest.mark.parametrize("while_reading", ["_posted_figures", "verify_latest_checkpoint"])
def test_a_second_poll_in_between_tells_nothing_twice(
    opened: NodeTestCluster, monkeypatch: pytest.MonkeyPatch, while_reading: str
) -> None:
    """The first poll has read the ledger, and right before it gets the lock to save, a whole second one runs.

    So what the first one knows of its own rows from before the lock is out of date.
    """
    _close_on_the_ledger(opened)
    status, store = opened.sam.engine.status, opened.sam.engine.store
    real, lock, waits, second = getattr(status, while_reading), store.write_tx, [], []

    def read(*args: Any) -> Any:
        answer = real(*args)
        # Of the reads of a checkpoint, only the one for the receipt comes after both holds have ended.
        ended = [h for h in store.list_known_holds() if h["state"] in ENDED.values()]
        if while_reading == "_posted_figures" or len(ended) == 2:
            waits.append(True)
        return answer

    def write_tx() -> Any:
        if waits and not second:
            second.append(True)
            status.sync_holds_and_clock()
            _assert_complete(opened.sam.engine)
        return lock()

    monkeypatch.setattr(status, while_reading, read)
    monkeypatch.setattr(store, "write_tx", write_tx)
    status.sync_holds_and_clock()
    assert second
    _assert_complete(opened.sam.engine)


@pytest.mark.parametrize("checkpoint", ["out of reach", "with a wrong signature"])
def test_without_a_verified_checkpoint_there_is_no_final_receipt_yet(
    opened: NodeTestCluster, monkeypatch: pytest.MonkeyPatch, checkpoint: str
) -> None:
    """The ledger's health answer names a checkpoint too, but nobody has checked its signatures."""
    _close_on_the_ledger(opened)
    engine = opened.sam.engine
    before, real = _payment(engine), engine.ledger.get_latest_checkpoint

    def answer() -> Any:
        if checkpoint == "out of reach":
            raise TimeoutError
        view = real()
        forged = [
            {**vote, "signature": {**vote["signature"], "sig": vote["signature"]["sig"][::-1]}}
            for vote in view.signatures
        ]
        return view.model_copy(update={"signatures": forged})

    why = {"out of reach": "failed to fetch", "with a wrong signature": "quorum failed: insufficient quorum: 0 of"}
    with monkeypatch.context() as patch:
        patch.setattr(engine.ledger, "get_latest_checkpoint", answer)
        with pytest.raises(StatusUnavailableError, match=why[checkpoint]):
            engine.status.verify_latest_checkpoint()
        for _ in range(2):
            engine.status.sync_holds_and_clock()
            payment = _payment(engine)
            assert (payment["stage"], payment["receipts"]) == (before["stage"], before["receipts"])
            assert not _receipts(engine)
    engine.status.sync_holds_and_clock()
    _assert_complete(engine)
    latest = engine.ledger.get_latest_checkpoint()
    assert _receipts(engine)[0]["payload"]["finality_basis"] == latest.body_digest


def test_the_payee_hears_once_of_each_change(opened: NodeTestCluster, monkeypatch: pytest.MonkeyPatch) -> None:
    alex = opened.alex.engine
    assert _told(alex, "OPEN") == dict.fromkeys(HOLDS, 1)

    def forget() -> None:
        """The holds are known, and their opening is not told yet."""
        for hold in opened.alex.engine.store.list_known_holds():
            opened.alex.engine.store.upsert_known_hold({**hold, "state": "OPEN", "last_event_state": None})

    def stop(*_args: Any) -> None:
        raise Crash

    # A stop between the event of the opening and the note that it is told.
    forget()
    with monkeypatch.context() as patch, pytest.raises(Crash):
        patch.setattr(alex.store, "upsert_known_hold", stop)
        alex.status.sync_holds_and_clock()
    alex = opened.restart_node("alex").engine
    alex.status.sync_holds_and_clock()
    assert _told(alex, "OPEN") == dict.fromkeys(HOLDS, 2)

    # The first poll reads that a hold is open. Before it saves that, a second one tells of the same
    # opening (times 3), or already of the end. The later answer remains.
    real, second = alex.ledger.get_ledger_hold, []
    for ended, times in ((False, 3), (True, 3)):
        forget()
        second.clear()

        def read(hold_id: str, ended: bool = ended) -> Any:
            answer = real(hold_id)
            if not second:
                second.append(hold_id)
                assert answer.state == "OPEN"
                if ended:
                    _close_on_the_ledger(opened)
                alex.status.sync_holds_and_clock()
            return answer

        monkeypatch.setattr(alex.ledger, "get_ledger_hold", read)
        for _ in range(2):
            alex.status.sync_holds_and_clock()
            assert second and _told(alex, "OPEN") == dict.fromkeys(HOLDS, times)
            assert _told(alex, *ENDED.values()) == (dict.fromkeys(HOLDS, 1) if ended else {})
            states = {h["hold_id"]: h["state"] for h in alex.store.list_known_holds()}
            assert states == (ENDED if ended else dict.fromkeys(HOLDS, "OPEN"))

    # A message about the same terms saw no hold yet, and the hold has ended in the meantime.
    known, seen = alex.store.get_known_hold, set()

    def too_early(hold_id: str) -> Any:
        if hold_id not in seen:
            seen.add(hold_id)
            return None
        return known(hold_id)

    [term_cid] = {h["term_cid"] for h in alex.store.list_known_holds()}
    monkeypatch.setattr(alex.store, "get_known_hold", too_early)
    alex.border._record_provider_holds_for_terms(term_cid, "sam", 201)
    assert seen == set(HOLDS)
    assert {h["hold_id"]: h["state"] for h in alex.store.list_known_holds()} == ENDED

"""An interrupted co-signed observation settlement recovers from its stored evidence."""

from __future__ import annotations

import threading
from concurrent.futures import ThreadPoolExecutor
from typing import Any

import pytest
from wwaa_core.errors import Stage
from wwaa_ledger.txtypes import LedgerOp
from wwaa_services.agent_node.runtime.border_intake import _evidence_settlement_operation_id

from tests.protocol.node.conftest import NodeTestCluster
from tests.protocol.node.test_r5_ruling19_events_spine import _setup_open_act1_holds
from tests.protocol.node.test_two_requests_at_once import _observe_draft


class Crash(BaseException):
    """The process stops without running an ordinary exception handler."""


def _settlement_count(cluster: NodeTestCluster, hold_account: str) -> int:
    entries = []
    cursor = None
    while True:
        page = cluster.ledger_client.get_ledger_journal(
            after_seq=cursor, limit=200, op=LedgerOp.HOLD_SETTLE
        )
        entries.extend(page.entries)
        if not page.has_more:
            break
        cursor = page.next_after_seq
    return sum(
        any(
            posting["direction"] == "DEBIT" and posting["account_ref"] == hold_account
            for posting in entry.transaction["postings"]
        )
        for entry in entries
    )


def _interrupt_settlement(
    cluster: NodeTestCluster,
    monkeypatch: pytest.MonkeyPatch,
    *,
    suffix: str,
    after_send: bool,
) -> tuple[Any, str, str]:
    pinned = _setup_open_act1_holds(cluster, suffix=suffix)
    cluster.advance_clock(72)
    sam_observation = cluster.sam.app_client.submit_draft(
        _observe_draft(pinned.term_cid, f"recovery-obs-sam-{suffix}", "alex"),
        idempotency_key=f"recovery-obs-sam-{suffix}",
    )
    assert sam_observation.stage is Stage.CONFIRMED

    engine = cluster.alex.engine
    caller = engine.authenticate_app(engine.app_token)
    assert caller is not None
    real_submit = engine.ledger.submit_ledger_op

    def stop_at_dispatch(*args: Any, **kwargs: Any) -> Any:
        if after_send:
            real_submit(*args, **kwargs)
        raise Crash

    with monkeypatch.context() as patch, pytest.raises(Crash):
        patch.setattr(engine.ledger, "submit_ledger_op", stop_at_dispatch)
        engine.submit_draft(
            caller,
            _observe_draft(pinned.term_cid, f"recovery-obs-alex-{suffix}", "sam"),
            idempotency_key=f"recovery-obs-alex-{suffix}",
        )

    slot = pinned.protocol_terms.observation_slots[0]
    observation = engine.store.get_observation(f"{pinned.term_cid}:{slot}")
    assert observation is not None and observation["settled"] is False
    settle_op_id = _evidence_settlement_operation_id(observation["statement_digest"])
    assert settle_op_id is not None
    row = engine.store.get_operation(settle_op_id)
    assert row is not None and row["stage"] == Stage.DISPATCHED.value

    hold_id = "hold-act1-primary"
    hold_account = cluster.ledger_client.get_ledger_hold(hold_id).hold_account
    expected_effects = int(after_send)
    assert _settlement_count(cluster, hold_account) == expected_effects

    cluster.restart_node("alex")
    recovered_row = cluster.alex.engine.store.get_operation(settle_op_id)
    assert recovered_row is not None and recovered_row["stage"] == Stage.UNKNOWN.value
    return pinned, settle_op_id, hold_account


def _assert_recovered_once(
    cluster: NodeTestCluster,
    pinned: Any,
    settle_op_id: str,
    hold_account: str,
) -> None:
    assert cluster.ledger_client.get_ledger_hold("hold-act1-primary").state == "SETTLED"
    assert _settlement_count(cluster, hold_account) == 1
    row = cluster.alex.engine.store.get_operation(settle_op_id)
    assert row is not None and row["stage"] == Stage.CONFIRMED.value
    slot = pinned.protocol_terms.observation_slots[0]
    observation = cluster.alex.engine.store.get_observation(f"{pinned.term_cid}:{slot}")
    assert observation is not None and observation["settled"] is True


@pytest.mark.parametrize(
    ("after_send", "expected_recovery_sends"),
    [(False, 1), (True, 0)],
    ids=["stop-before-send", "stop-after-send-before-answer"],
)
def test_evidence_settlement_recovers_after_stop(
    fresh_real_cluster: NodeTestCluster,
    monkeypatch: pytest.MonkeyPatch,
    after_send: bool,
    expected_recovery_sends: int,
) -> None:
    cluster = fresh_real_cluster
    suffix = "after" if after_send else "before"
    pinned, settle_op_id, hold_account = _interrupt_settlement(
        cluster, monkeypatch, suffix=suffix, after_send=after_send
    )
    real_submit = cluster.alex.engine.ledger.submit_ledger_op
    sent: list[str] = []

    def count_submissions(body: Any, **kwargs: Any) -> Any:
        if body.operation_id == settle_op_id:
            sent.append(body.operation_id)
        return real_submit(body, **kwargs)

    with monkeypatch.context() as patch:
        patch.setattr(cluster.alex.engine.ledger, "submit_ledger_op", count_submissions)
        cluster.alex.app_client.list_holds()
        _assert_recovered_once(cluster, pinned, settle_op_id, hold_account)
        assert sent == [settle_op_id] * expected_recovery_sends

        cluster.alex.app_client.list_holds()
        _assert_recovered_once(cluster, pinned, settle_op_id, hold_account)
        assert sent == [settle_op_id] * expected_recovery_sends


def test_two_recovery_polls_settle_evidence_once(
    fresh_real_cluster: NodeTestCluster, monkeypatch: pytest.MonkeyPatch
) -> None:
    cluster = fresh_real_cluster
    pinned, settle_op_id, hold_account = _interrupt_settlement(
        cluster, monkeypatch, suffix="two-polls", after_send=False
    )
    real_submit = cluster.alex.engine.ledger.submit_ledger_op
    entered_submit = threading.Event()
    finish_submit = threading.Event()
    sent: list[str] = []

    def slow_submission(body: Any, **kwargs: Any) -> Any:
        if body.operation_id == settle_op_id:
            sent.append(body.operation_id)
            entered_submit.set()
            if not finish_submit.wait(20):
                raise TimeoutError("test did not release the settlement submission")
        return real_submit(body, **kwargs)

    with monkeypatch.context() as patch, ThreadPoolExecutor(max_workers=2) as pool:
        patch.setattr(cluster.alex.engine.ledger, "submit_ledger_op", slow_submission)
        first = pool.submit(cluster.alex.engine.status.sync_holds_and_clock)
        try:
            assert entered_submit.wait(20), "the first poll did not recover the stored settlement"
            second = pool.submit(cluster.alex.engine.status.sync_holds_and_clock)
        finally:
            finish_submit.set()
        first.result(timeout=20)
        second.result(timeout=20)

    _assert_recovered_once(cluster, pinned, settle_op_id, hold_account)
    assert sent == [settle_op_id]

"""Two requests at the same moment must not fail or double-settle a hold or break memory.

Each test pauses the first request inside the gap on one thread, starts a second request on
another thread, waits up to two seconds for the second to finish (under a lock it blocks
until the first goes on), then lets the first continue and joins both.
"""

from __future__ import annotations

import threading
from concurrent.futures import ThreadPoolExecutor
from typing import Any

import httpx
import pytest
from wwaa_core.actions import ActionKind
from wwaa_core.errors import Decision, Stage
from wwaa_core.spine import MemoryClass, RevisionStatus
from wwaa_core.spine_bom import verify as verify_bom
from wwaa_services.agent_node.api_contract import (
    DraftIntentRequest,
    DraftProposedParams,
    ReconcileRequest,
)
from wwaa_services.agent_node.hooks_contract import NodeFaultRequest
from wwaa_services.agent_node.runtime.border_intake import _evidence_settlement_operation_id

from tests.protocol.node.conftest import NodeTestCluster
from tests.protocol.node.test_operation_events import _caller, _drop_ack, _pay_draft
from tests.protocol.node.test_r5_ruling19_events_spine import _setup_open_act1_holds
from tests.protocol.node.test_r12_events_and_signals import _setup_accepted_terms

WAIT_FOR_SECOND_S = 2.0
JOIN_TIMEOUT_S = 20.0


def _observe_draft(term_cid: str, proposal_id: str, recipient: str) -> DraftIntentRequest:
    return DraftIntentRequest(
        proposal_id=proposal_id,
        action_kind=ActionKind.OBSERVE,
        recipient_authority_id=recipient,
        purpose="openstay:checkout",
        data_scope=["openstay:terms_summary"],
        proposed_params=DraftProposedParams(term_cid=term_cid),
        expires_at="200",
    )


def _setup_unknown_pay_hold(cluster: NodeTestCluster, suffix: str) -> tuple[Any, Any]:
    """Leave Sam's PAY_HOLD finalized on the ledger while Sam's node still holds UNKNOWN."""
    pinned = _setup_accepted_terms(cluster, suffix=suffix)
    _drop_ack(cluster, f"drop-{suffix}")
    pay = cluster.sam.app_client.submit_draft(
        _pay_draft(pinned.term_cid, f"pay-{suffix}"),
        idempotency_key=f"pay-{suffix}",
    )
    assert pay.stage is Stage.UNKNOWN
    return pinned, pay


def test_cosigned_observation_settles_once_under_two_requests_at_once(
    fresh_real_cluster: NodeTestCluster,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Two requests reaching _maybe_settle_cosigned_observation at once settle once without ValueError.

    Before the fix, get_operation(op_id) ran outside write_tx() and returned None to the first thread,
    while the second thread settled the hold to CONFIRMED; the first thread then called
    save_operation(stage=DISPATCHED) and raised ValueError on the forbidden CONFIRMED -> DISPATCHED
    transition.
    """
    pinned = _setup_open_act1_holds(fresh_real_cluster, suffix="f1-race")
    fresh_real_cluster.advance_clock(72)
    sam, alex = fresh_real_cluster.sam, fresh_real_cluster.alex

    # Alex signs OBSERVE and delivers it to Sam, then drops the ack so Alex's op remains UNKNOWN.
    alex.hooks_client.trigger_node_fault(
        NodeFaultRequest(fault="drop_ack_once", active=True),
        idempotency_key="f1-drop-alex",
    )
    alex_obs = alex.app_client.submit_draft(
        _observe_draft(pinned.term_cid, "f1-obs-alex", "sam"),
        idempotency_key="f1-obs-alex",
    )
    assert alex_obs.stage is Stage.UNKNOWN

    # Sam co-signs the same statement; intercept delivery so the first thread delivers it on demand.
    peer = sam.engine.peer_client_for("alex")
    assert peer is not None
    captured: list[dict[str, Any]] = []

    def hold_envelope(envelope: dict[str, Any]) -> Any:
        captured.append(envelope)
        raise httpx.ConnectError("hold envelope for first thread")

    with monkeypatch.context() as patch:
        patch.setattr(peer, "post_consultations", hold_envelope)
        sam_obs = sam.app_client.submit_draft(
            _observe_draft(pinned.term_cid, "f1-obs-sam", "alex"),
            idempotency_key="f1-obs-sam",
        )
    assert sam_obs.stage is Stage.UNKNOWN and len(captured) == 1
    sam_env = captured[0]

    slot = pinned.protocol_terms.observation_slots[0]
    obs_row = alex.engine.store.get_observation(f"{pinned.term_cid}:{slot}")
    assert obs_row is not None
    statement_digest = str(obs_row["statement_digest"])
    settle_op_id = _evidence_settlement_operation_id(statement_digest)
    assert settle_op_id is not None
    assert alex.engine.store.get_operation(settle_op_id) is None

    at_gap = threading.Event()
    go_on = threading.Event()
    second_done = threading.Event()
    paused = False
    sent_settlements: list[str] = []

    real_get = alex.engine.store.get_operation
    real_submit = alex.engine.ledger.submit_ledger_op

    def pause_after_lookup(operation_id: str) -> dict[str, Any] | None:
        nonlocal paused
        row = real_get(operation_id)
        if operation_id == settle_op_id and not paused:
            paused = True
            at_gap.set()
            go_on.wait(JOIN_TIMEOUT_S)
        return row

    def count_settlement(body: Any, **kwargs: Any) -> Any:
        if body.operation_id == settle_op_id:
            sent_settlements.append(body.operation_id)
        return real_submit(body, **kwargs)

    alex_caller = _caller(alex.engine)

    def run_second() -> Any:
        try:
            return alex.engine.reconcile_operation(
                alex_caller,
                alex_obs.operation_id,
                ReconcileRequest(),
                idempotency_key="f1-rec-alex",
            )
        finally:
            second_done.set()

    with monkeypatch.context() as patch, ThreadPoolExecutor(max_workers=2) as pool:
        patch.setattr(alex.engine.store, "get_operation", pause_after_lookup)
        patch.setattr(alex.engine.ledger, "submit_ledger_op", count_settlement)
        fut1 = pool.submit(alex.engine.border.handle_envelope, "consultations", sam_env)
        try:
            assert at_gap.wait(JOIN_TIMEOUT_S), "first request did not reach get_operation(op_id)"
            fut2 = pool.submit(run_second)
            second_done.wait(WAIT_FOR_SECOND_S)
        finally:
            go_on.set()
        resp1 = fut1.result(timeout=JOIN_TIMEOUT_S)
        resp2 = fut2.result(timeout=JOIN_TIMEOUT_S)

    assert resp1.accepted is True and resp1.stage is Stage.CONFIRMED
    assert resp2.stage is Stage.CONFIRMED
    assert sent_settlements == [settle_op_id], "evidence settlement must be sent to the ledger once"
    settle_row = alex.engine.store.get_operation(settle_op_id)
    assert settle_row is not None and settle_row["stage"] == Stage.CONFIRMED.value
    assert alex.engine.store.is_observation_consumed(statement_digest) is True
    assert fresh_real_cluster.ledger_client.get_ledger_hold("hold-act1-primary").state == "SETTLED"


def test_promote_own_state_record_two_reconciles_at_once(
    fresh_real_cluster: NodeTestCluster,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Two concurrent reconciles do not raise HeadConflict in promote_own_state_record.

    Before the fix, the first thread read the STATE head (None) and paused before signing while the
    second thread promoted the same object; commit_promotion in the first thread then raised
    HeadConflict and failed reconcile_operation.
    """
    pinned, pay = _setup_unknown_pay_hold(fresh_real_cluster, "f2-promote")
    engine = fresh_real_cluster.sam.engine
    caller = _caller(engine)

    at_gap = threading.Event()
    second_entered = threading.Event()
    go_on = threading.Event()
    second_done = threading.Event()
    paused = False
    real_sign = engine.memory._sign_spine_decision
    real_promote = engine.memory.promote_own_state_record

    def mark_second_promote(*args: Any, **kwargs: Any) -> Any:
        if at_gap.is_set():
            second_entered.set()
        return real_promote(*args, **kwargs)

    def pause_before_sign(*args: Any, **kwargs: Any) -> Any:
        nonlocal paused
        if not paused:
            paused = True
            at_gap.set()
            go_on.wait(JOIN_TIMEOUT_S)
        return real_sign(*args, **kwargs)

    def run_second() -> Any:
        try:
            return engine.reconcile_operation(
                caller, pay.operation_id, ReconcileRequest(), idempotency_key="f2-promote-rec-2"
            )
        finally:
            second_done.set()

    with monkeypatch.context() as patch, ThreadPoolExecutor(max_workers=2) as pool:
        patch.setattr(engine.memory, "promote_own_state_record", mark_second_promote)
        patch.setattr(engine.memory, "_sign_spine_decision", pause_before_sign)
        fut1 = pool.submit(
            engine.reconcile_operation,
            caller,
            pay.operation_id,
            ReconcileRequest(),
            idempotency_key="f2-promote-rec-1",
        )
        try:
            assert at_gap.wait(JOIN_TIMEOUT_S), "first reconcile did not reach _sign_spine_decision"
            fut2 = pool.submit(run_second)
            assert second_entered.wait(JOIN_TIMEOUT_S), "second reconcile did not enter promote_own_state_record"
            second_done.wait(WAIT_FOR_SECOND_S)
        finally:
            go_on.set()
        resp1 = fut1.result(timeout=JOIN_TIMEOUT_S)
        resp2 = fut2.result(timeout=JOIN_TIMEOUT_S)

    assert resp1.stage is Stage.CONFIRMED and resp2.stage is Stage.CONFIRMED
    assert resp1.decision is Decision.ALLOW and resp2.decision is Decision.ALLOW
    assert resp1.bom_revision_digest is not None
    assert resp1.bom_revision_digest == resp2.bom_revision_digest

    spine = engine.memory.spine
    holds_revs = spine.revisions(spine_class=MemoryClass.STATE, object_id=f"holds-{pay.operation_id[:24]}")
    terms_revs = spine.revisions(spine_class=MemoryClass.STATE, object_id=f"terms-{pinned.term_cid[5:21]}")
    assert len(holds_revs) == 2 and len(terms_revs) == 2
    for revs in (holds_revs, terms_revs):
        assert revs[0].status is RevisionStatus.SUPERSEDED
        assert revs[1].status is RevisionStatus.PROMOTED
        assert revs[1].header["supersedes"] == revs[0].revision_id
    assert holds_revs[-1].payload["hold_ids"] == ["hold-act1-primary", "hold-act1-secondary"]
    assert terms_revs[-1].payload["term_cid"] == pinned.term_cid
    assert all(ev.body["event_type"] != "PROMOTION_CONFLICT" for ev in spine.events())

    report = spine.verify_chain()
    assert report.ok, report.error
    saved_bom = engine.store.get_bom(resp1.bom_revision_digest)
    assert saved_bom is not None
    verify_bom(saved_bom["bom_record"], spine)


def test_capture_own_record_in_spending_bom_two_reconciles_at_once(
    fresh_real_cluster: NodeTestCluster,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Two concurrent reconciles do not collide on revision_id inside _capture_own_record.

    Before the fix, both threads read the same EPISODES head (None) for the decision record in
    build_spending_bom, built identical headers with supersedes=None, and the second capture raised
    sqlite3.IntegrityError on revisions.revision_id.
    """
    pinned, pay = _setup_unknown_pay_hold(fresh_real_cluster, "f2-capture")
    engine = fresh_real_cluster.sam.engine
    caller = _caller(engine)
    decision_obj = f"decision-{pay.operation_id[:24]}"

    at_gap = threading.Event()
    second_entered = threading.Event()
    go_on = threading.Event()
    second_done = threading.Event()
    paused = False
    real_head = engine.memory.spine.head
    real_promote = engine.memory.promote_own_state_record

    def mark_second_promote(*args: Any, **kwargs: Any) -> Any:
        if at_gap.is_set():
            second_entered.set()
        return real_promote(*args, **kwargs)

    def pause_after_episode_head(spine_class: Any, object_id: str) -> Any:
        nonlocal paused
        head = real_head(spine_class, object_id)
        if spine_class is MemoryClass.EPISODES and object_id == decision_obj and not paused:
            paused = True
            at_gap.set()
            go_on.wait(JOIN_TIMEOUT_S)
        return head

    def run_second() -> Any:
        try:
            return engine.reconcile_operation(
                caller, pay.operation_id, ReconcileRequest(), idempotency_key="f2-capture-rec-2"
            )
        finally:
            second_done.set()

    with monkeypatch.context() as patch, ThreadPoolExecutor(max_workers=2) as pool:
        patch.setattr(engine.memory, "promote_own_state_record", mark_second_promote)
        patch.setattr(engine.memory.spine, "head", pause_after_episode_head)
        fut1 = pool.submit(
            engine.reconcile_operation,
            caller,
            pay.operation_id,
            ReconcileRequest(),
            idempotency_key="f2-capture-rec-1",
        )
        try:
            assert at_gap.wait(JOIN_TIMEOUT_S), "first reconcile did not reach _capture_own_record"
            fut2 = pool.submit(run_second)
            assert second_entered.wait(JOIN_TIMEOUT_S), "second reconcile did not enter promote_own_state_record"
            second_done.wait(WAIT_FOR_SECOND_S)
        finally:
            go_on.set()
        resp1 = fut1.result(timeout=JOIN_TIMEOUT_S)
        resp2 = fut2.result(timeout=JOIN_TIMEOUT_S)

    assert resp1.stage is Stage.CONFIRMED and resp2.stage is Stage.CONFIRMED
    assert resp1.bom_revision_digest is not None
    assert resp1.bom_revision_digest == resp2.bom_revision_digest

    spine = engine.memory.spine
    dec_revs = spine.revisions(spine_class=MemoryClass.EPISODES, object_id=decision_obj)
    assert len(dec_revs) == 2
    assert dec_revs[1].header["supersedes"] == dec_revs[0].revision_id
    assert dec_revs[-1].payload["operation_id"] == pay.operation_id
    assert dec_revs[-1].payload["term_cid"] == pinned.term_cid

    report = spine.verify_chain()
    assert report.ok, report.error
    saved_bom = engine.store.get_bom(resp1.bom_revision_digest)
    assert saved_bom is not None
    verify_bom(saved_bom["bom_record"], spine)

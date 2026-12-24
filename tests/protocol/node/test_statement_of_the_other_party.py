"""A peer statement arriving before signing must replace the evaluated body."""

from __future__ import annotations

import threading
from collections import Counter
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from typing import Any

import httpx
import pytest
from wwaa_core.errors import Stage
from wwaa_core.wwap.envelope import payload_digest_for
from wwaa_services.agent_node.api_contract import CallerAuth, DraftIntentRequest
from wwaa_services.agent_node.runtime.border_intake import _evidence_settlement_operation_id

from tests.protocol.node.conftest import NodeHandle, NodeTestCluster
from tests.protocol.node.test_r5_ruling19_events_spine import _setup_open_act1_holds
from tests.protocol.node.test_two_requests_at_once import _observe_draft

JOIN_TIMEOUT_S = 20.0


class Crash(BaseException):
    """The node stops without running an ordinary exception handler."""


def _assert_repeated_draft_reuses_operation(
    node: NodeHandle,
    draft: DraftIntentRequest,
    *,
    idempotency_key: str,
    operation_id: str,
) -> None:
    signer_before = node.delegate_sign_count()
    same_key = node.app_client.submit_draft(draft, idempotency_key=idempotency_key)
    other_key = node.app_client.submit_draft(draft, idempotency_key=f"{idempotency_key}-again")
    assert same_key.operation_id == other_key.operation_id == operation_id
    assert same_key.stage is other_key.stage is Stage.CONFIRMED
    assert node.delegate_sign_count() == signer_before
    matching = [op for op in node.engine.store.list_operations(limit=200) if op["proposal_id"] == draft.proposal_id]
    assert len(matching) == 1


def _stop_before_signing(
    node: NodeHandle, draft: DraftIntentRequest, key: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Leave the operation RESERVED, as a stop between its transaction and the signer does."""

    def stop(*_args: Any, **_kwargs: Any) -> Any:
        raise Crash

    caller = CallerAuth(
        account_id=node.account_id, node_id=node.node_id, app_id=f"{node.account_id}-app", capabilities=["draft"]
    )
    with monkeypatch.context() as patch, pytest.raises(Crash):
        patch.setattr(node.engine.signer, "sign_gated_send", stop)
        node.engine.gate_runner.submit_draft(caller, draft, idempotency_key=key)


def _run_peer_arrival_before_signing(
    cluster: NodeTestCluster,
    monkeypatch: pytest.MonkeyPatch,
    *,
    after_reservation: bool = False,
    after_stop: bool = False,
) -> None:
    suffix = "after-stop" if after_stop else "after-reserved" if after_reservation else "during-evaluation"
    pinned = _setup_open_act1_holds(cluster, suffix=suffix)
    cluster.advance_clock(72)
    sam, alex = cluster.sam, cluster.alex
    slot = pinned.protocol_terms.observation_slots[0]
    obs_key = f"{pinned.term_cid}:{slot}"
    alex_draft = _observe_draft(pinned.term_cid, f"obs-alex-{suffix}", "sam")
    alex_key = f"key-alex-{suffix}"
    sam_draft = _observe_draft(pinned.term_cid, f"obs-sam-{suffix}", "alex")
    budget_before = alex.engine.store.load_budget_ledger("alex")
    if after_stop:
        _stop_before_signing(alex, alex_draft, alex_key, monkeypatch)
        alex = cluster.restart_node("alex")
    already_stored = after_reservation or after_stop

    at_gap = threading.Event()
    go_on = threading.Event()
    evaluations: list[Any] = []
    signed_evaluations: list[Any] = []
    sent_operations: Counter[str] = Counter()
    reserved = threading.Event()
    real_write_tx = alex.engine.store.write_tx
    real_save_operation = alex.engine.store.save_operation
    real_evaluate = alex.engine.gate_runner.evaluate_only
    real_sign = alex.engine.signer.sign_gated_send
    real_submit = alex.engine.ledger.submit_ledger_op

    def pause_once() -> None:
        if not at_gap.is_set():
            at_gap.set()
            if not go_on.wait(JOIN_TIMEOUT_S):
                raise TimeoutError("the draft was not released")

    def record_evaluation(*args: Any, **kwargs: Any) -> Any:
        result = real_evaluate(*args, **kwargs)
        evaluations.append(result[0])
        if not after_reservation:
            pause_once()
        return result

    def record_sign(evaluation: Any, **kwargs: Any) -> Any:
        signed_evaluations.append(evaluation)
        return real_sign(evaluation, **kwargs)

    def count_submissions(body: Any, **kwargs: Any) -> Any:
        sent_operations[body.operation_id] += 1
        return real_submit(body, **kwargs)

    def note_reserved_save(op: dict[str, Any]) -> None:
        real_save_operation(op)
        if op["proposal_id"] == alex_draft.proposal_id and op["stage"] == Stage.RESERVED.value:
            reserved.set()

    @contextmanager
    def pause_after_reserved_commit() -> Iterator[None]:
        with real_write_tx():
            yield
        # Outside the transaction, or the statement of the other party could not be stored.
        if reserved.is_set():
            pause_once()

    with monkeypatch.context() as patch, ThreadPoolExecutor(max_workers=1) as pool:
        patch.setattr(alex.engine.gate_runner, "evaluate_only", record_evaluation)
        patch.setattr(alex.engine.signer, "sign_gated_send", record_sign)
        patch.setattr(alex.engine.ledger, "submit_ledger_op", count_submissions)
        if after_reservation:
            patch.setattr(alex.engine.store, "save_operation", note_reserved_save)
            patch.setattr(alex.engine.store, "write_tx", pause_after_reserved_commit)

        future = pool.submit(alex.app_client.submit_draft, alex_draft, idempotency_key=alex_key)
        try:
            assert at_gap.wait(JOIN_TIMEOUT_S), "Alex did not reach the observation gap"
            cluster.advance_clock(24)
            sam_response = sam.app_client.submit_draft(sam_draft, idempotency_key=f"key-sam-{suffix}")
            assert sam_response.stage is Stage.CONFIRMED
            sam_operation = sam.engine.store.get_operation(sam_response.operation_id)
            assert sam_operation is not None and sam_operation["dispatched_envelope"] is not None
            sam_envelope = sam_operation["dispatched_envelope"]
            assert len(evaluations) == 1
            assert evaluations[0].effect_payload != sam_envelope["payload"]
            alex_pending = [
                op
                for op in alex.engine.store.list_operations(limit=200)
                if op["proposal_id"] == alex_draft.proposal_id
            ]
            if already_stored:
                assert len(alex_pending) == 1
                assert alex_pending[0]["stage"] == Stage.RESERVED.value
                assert alex_pending[0]["dispatched_envelope"] is None
            else:
                assert alex_pending == []
            peer_row = alex.engine.store.get_observation(obs_key)
            assert peer_row is not None and peer_row["statement"] == sam_envelope["payload"]
        finally:
            go_on.set()
        alex_response = future.result(timeout=JOIN_TIMEOUT_S)

    assert alex_response.stage is Stage.CONFIRMED
    alex_operation = alex.engine.store.get_operation(alex_response.operation_id)
    assert alex_operation is not None and alex_operation["dispatched_envelope"] is not None
    alex_envelope = alex_operation["dispatched_envelope"]
    expected_key_ids = {sam_envelope["att"][0]["key_id"], alex_envelope["att"][0]["key_id"]}

    alex_row = alex.engine.store.get_observation(obs_key)
    assert alex_row is not None
    assert alex_row["statement"] == sam_envelope["payload"]
    assert {signature["key_id"] for signature in alex_row["signatures"]} == expected_key_ids
    assert len(alex_row["signatures"]) == 2 and alex_row["settled"] is True
    sam_row = sam.engine.store.get_observation(obs_key)
    assert sam_row is not None and sam_row["statement"] == sam_envelope["payload"]
    assert {signature["key_id"] for signature in sam_row["signatures"]} == expected_key_ids

    statement_digest = payload_digest_for("obs.statement", sam_envelope["payload"])
    settle_op_id = _evidence_settlement_operation_id(statement_digest)
    assert settle_op_id is not None
    assert sent_operations == Counter({settle_op_id: 1})
    settle_row = alex.engine.store.get_operation(settle_op_id)
    assert settle_row is not None and settle_row["stage"] == Stage.CONFIRMED.value
    assert cluster.ledger_client.get_ledger_hold("hold-act1-primary").state == "SETTLED"

    assert len(signed_evaluations) == 1
    assert signed_evaluations[0].effect_payload == sam_envelope["payload"]
    assert len(evaluations) == 2
    assert signed_evaluations[0] is evaluations[1]
    first_intent_digest = evaluations[0].decision_record["action_intent_digest"]
    signed_intent_digest = evaluations[1].decision_record["action_intent_digest"]
    assert first_intent_digest != signed_intent_digest
    # An operation that is already stored keeps its first intent digest, as after any stop.
    stored_intent_digest = first_intent_digest if already_stored else signed_intent_digest
    assert alex_operation["action_intent_digest"] == alex_response.action_intent_digest == stored_intent_digest
    assert signed_evaluations[0].authorization["action_intent_digest"] == signed_intent_digest
    assert alex_envelope["payload"] == sam_envelope["payload"]
    assert alex_operation["budget_reservation"] is None
    assert alex.engine.store.load_budget_ledger("alex") == budget_before

    _assert_repeated_draft_reuses_operation(
        alex,
        alex_draft,
        idempotency_key=alex_key,
        operation_id=alex_response.operation_id,
    )


def test_peer_statement_during_evaluation_is_cosigned(
    fresh_real_cluster: NodeTestCluster,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _run_peer_arrival_before_signing(fresh_real_cluster, monkeypatch, after_reservation=False)


def test_peer_statement_after_reservation_is_cosigned(
    fresh_real_cluster: NodeTestCluster,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _run_peer_arrival_before_signing(fresh_real_cluster, monkeypatch, after_reservation=True)


def test_peer_statement_while_a_stopped_draft_resumes_is_cosigned(
    fresh_real_cluster: NodeTestCluster,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _run_peer_arrival_before_signing(fresh_real_cluster, monkeypatch, after_stop=True)


def test_the_same_draft_twice_at_once_across_an_epoch_signs_one_body(
    fresh_real_cluster: NodeTestCluster,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The slower request finds the statement of the faster one and returns the same operation."""
    pinned = _setup_open_act1_holds(fresh_real_cluster, suffix="twice")
    fresh_real_cluster.advance_clock(72)
    alex = fresh_real_cluster.alex
    draft = _observe_draft(pinned.term_cid, "obs-alex-twice", "sam")
    evaluated = threading.Event()
    go_on = threading.Event()
    real_evaluate = alex.engine.gate_runner.evaluate_only

    def pause_the_first(*args: Any, **kwargs: Any) -> Any:
        result = real_evaluate(*args, **kwargs)
        if not evaluated.is_set():
            evaluated.set()
            if not go_on.wait(JOIN_TIMEOUT_S):
                raise TimeoutError("the first request was not released")
        return result

    signed_before = alex.delegate_sign_count()
    with monkeypatch.context() as patch, ThreadPoolExecutor(max_workers=1) as pool:
        patch.setattr(alex.engine.gate_runner, "evaluate_only", pause_the_first)
        slower = pool.submit(alex.app_client.submit_draft, draft, idempotency_key="key-alex-slower")
        try:
            assert evaluated.wait(JOIN_TIMEOUT_S), "the first request did not reach the gate"
            fresh_real_cluster.advance_clock(24)
            faster = alex.app_client.submit_draft(draft, idempotency_key="key-alex-faster")
        finally:
            go_on.set()
        answer = slower.result(timeout=JOIN_TIMEOUT_S)

    assert faster.stage is answer.stage is Stage.CONFIRMED
    assert answer.operation_id == faster.operation_id
    assert alex.delegate_sign_count() - signed_before == 1


@pytest.mark.parametrize(
    ("changed", "signer"),
    [({"kind": "test:another-kind"}, "sam"), ({"observed_at": "71"}, "stranger")],
    ids=["another-kind", "another-signer"],
)
def test_incompatible_stored_statement_finishes_in_one_round(
    fresh_real_cluster: NodeTestCluster,
    monkeypatch: pytest.MonkeyPatch,
    changed: dict[str, str],
    signer: str,
) -> None:
    """The node takes over neither another kind of statement nor one that the recipient has not signed."""
    suffix = "incompatible"
    pinned = _setup_open_act1_holds(fresh_real_cluster, suffix=suffix)
    fresh_real_cluster.advance_clock(72)
    sam, alex = fresh_real_cluster.sam, fresh_real_cluster.alex
    slot = pinned.protocol_terms.observation_slots[0]
    obs_key = f"{pinned.term_cid}:{slot}"
    sam_peer = sam.engine.peer_client_for("alex")
    assert sam_peer is not None
    captured: list[dict[str, Any]] = []

    def hold_sam_envelope(envelope: dict[str, Any]) -> Any:
        captured.append(envelope)
        raise httpx.ConnectError("keep the peer statement out of Alex's store")

    with monkeypatch.context() as patch:
        patch.setattr(sam_peer, "post_consultations", hold_sam_envelope)
        sam_response = sam.app_client.submit_draft(
            _observe_draft(pinned.term_cid, "obs-sam-incompatible", "alex"),
            idempotency_key="key-sam-incompatible",
        )
    assert sam_response.stage is Stage.UNKNOWN and len(captured) == 1
    sam_envelope = captured[0]
    incompatible = {**sam_envelope["payload"], **changed}
    block = sam_envelope["att"][0]
    alex.engine.store.upsert_observation(
        obs_key=obs_key,
        term_cid=pinned.term_cid,
        slot=slot,
        statement=incompatible,
        statement_digest=payload_digest_for("obs.statement", incompatible),
        signatures=[{**block, "ctx": {**block["ctx"], "account_id": signer}}],
        settled=False,
        epoch=int(incompatible["observed_at"]),
    )

    evaluations: list[Any] = []
    real_evaluate = alex.engine.gate_runner.evaluate_only

    def record_evaluation(*args: Any, **kwargs: Any) -> Any:
        result = real_evaluate(*args, **kwargs)
        evaluations.append(result[0])
        return result

    alex_draft = _observe_draft(pinned.term_cid, "obs-alex-incompatible", "sam")
    signer_before = alex.delegate_sign_count()
    with monkeypatch.context() as patch:
        patch.setattr(alex.engine.gate_runner, "evaluate_only", record_evaluation)
        alex_response = alex.app_client.submit_draft(alex_draft, idempotency_key="key-alex-incompatible")

    assert alex_response.stage is Stage.CONFIRMED
    assert len(evaluations) == 1
    assert alex.delegate_sign_count() - signer_before == 1
    alex_operation = alex.engine.store.get_operation(alex_response.operation_id)
    assert alex_operation is not None and alex_operation["dispatched_envelope"] is not None
    own_statement = alex_operation["dispatched_envelope"]["payload"]
    assert own_statement["kind"] == slot and own_statement["observed_at"] == "72"
    assert own_statement != incompatible
    own_row = alex.engine.store.get_observation(obs_key)
    assert own_row is not None and own_row["statement"] == own_statement
    assert [signature["key_id"] for signature in own_row["signatures"]] == [
        alex_operation["dispatched_envelope"]["att"][0]["key_id"]
    ]


def test_statements_signed_at_the_same_time_remain_apart(
    fresh_real_cluster: NodeTestCluster,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The documented limit: once both have signed, neither signs the other body, and the hold remains open."""
    pinned = _setup_open_act1_holds(fresh_real_cluster, suffix="crossed")
    fresh_real_cluster.advance_clock(72)
    sam, alex = fresh_real_cluster.sam, fresh_real_cluster.alex
    obs_key = f"{pinned.term_cid}:{pinned.protocol_terms.observation_slots[0]}"
    signing = threading.Event()
    go_on = threading.Event()
    real_sign = alex.engine.signer.sign_gated_send

    def pause_in_the_signer(evaluation: Any, **kwargs: Any) -> Any:
        signing.set()
        if not go_on.wait(JOIN_TIMEOUT_S):
            raise TimeoutError("the signer was not released")
        return real_sign(evaluation, **kwargs)

    with monkeypatch.context() as patch, ThreadPoolExecutor(max_workers=1) as pool:
        patch.setattr(alex.engine.signer, "sign_gated_send", pause_in_the_signer)
        alex_draft = _observe_draft(pinned.term_cid, "obs-alex-crossed", "sam")
        future = pool.submit(alex.app_client.submit_draft, alex_draft, idempotency_key="key-alex-crossed")
        try:
            assert signing.wait(JOIN_TIMEOUT_S), "Alex did not reach the signer"
            fresh_real_cluster.advance_clock(24)
            sam_draft = _observe_draft(pinned.term_cid, "obs-sam-crossed", "alex")
            sam.app_client.submit_draft(sam_draft, idempotency_key="key-sam-crossed")
        finally:
            go_on.set()
        future.result(timeout=JOIN_TIMEOUT_S)

    # A new proposal gives the same body again, on both sides.
    for node, other in ((alex, "sam"), (sam, "alex")):
        before = node.engine.store.get_observation(obs_key)
        again = _observe_draft(pinned.term_cid, f"obs-again-to-{other}", other)
        node.app_client.submit_draft(again, idempotency_key=f"key-again-to-{other}")
        after = node.engine.store.get_observation(obs_key)
        assert before is not None and after is not None
        assert after["statement"] == before["statement"] and len(after["signatures"]) == 1

    alex_row, sam_row = alex.engine.store.get_observation(obs_key), sam.engine.store.get_observation(obs_key)
    assert alex_row is not None and sam_row is not None
    assert alex_row["statement"]["observed_at"] != sam_row["statement"]["observed_at"]
    assert fresh_real_cluster.ledger_client.get_ledger_hold("hold-act1-primary").state == "OPEN"

"""One observation coordinate must never get two signed statement bodies from one node."""

from __future__ import annotations

import threading
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from types import SimpleNamespace
from typing import Any

import pytest
from wwaa_core.actions import ActionKind
from wwaa_core.errors import ReasonCode, Stage
from wwaa_core.wwap import OpEvent
from wwaa_core.wwap.envelope import payload_digest_for
from wwaa_services.agent_node.api_contract import (
    ApiProblemError,
    DraftIntentRequest,
    DraftProposedParams,
    RedeliverRequest,
)
from wwaa_services.agent_node.runtime.gate_runner import GateRunner

from tests.protocol.node.conftest import NodeHandle, NodeTestCluster
from tests.protocol.node.test_evidence_settlement_recovery import _settlement_count
from tests.protocol.node.test_operation_events import _caller
from tests.protocol.node.test_r5_ruling19_events_spine import _setup_open_act1_holds
from tests.protocol.node.test_statement_of_the_other_party import JOIN_TIMEOUT_S, Crash
from tests.protocol.node.test_two_requests_at_once import _observe_draft

WAIT_FOR_SECOND_S = 1.0


def _discover_draft(proposal_id: str, recipient: str) -> DraftIntentRequest:
    return DraftIntentRequest(
        proposal_id=proposal_id,
        action_kind=ActionKind.DISCOVER,
        recipient_authority_id=recipient,
        purpose="openstay:discover",
        data_scope=["openstay:region_coarse"],
        proposed_params=DraftProposedParams(),
        expires_at="200",
    )


def _record_signed_statements(
    node: NodeHandle,
    patch: pytest.MonkeyPatch,
    digests: list[str],
    bodies: list[dict[str, Any]],
) -> None:
    """Record every obs.statement body that this node's signer signs."""
    real_sign = node.engine.signer.sign_gated_send

    def record(evaluation: Any, **kwargs: Any) -> Any:
        result = real_sign(evaluation, **kwargs)
        if result.ok and evaluation.effect_payload_type == "obs.statement":
            body = dict(evaluation.effect_payload)
            bodies.append(body)
            digests.append(payload_digest_for("obs.statement", body))
        return result

    patch.setattr(node.engine.signer, "sign_gated_send", record)


def _stop_after_dispatched_commit(
    node: NodeHandle,
    proposal_id: str,
    patch: pytest.MonkeyPatch,
) -> None:
    """Raise Crash right after the outermost write_tx commit that marks proposal_id DISPATCHED."""
    store = node.engine.store
    real_write_tx = store.write_tx
    local = threading.local()

    def is_dispatched() -> bool:
        return any(
            op["proposal_id"] == proposal_id and op["stage"] == Stage.DISPATCHED.value
            for op in store.list_operations(limit=200)
        )

    @contextmanager
    def stop_on_commit() -> Iterator[None]:
        depth = getattr(local, "depth", 0)
        was_dispatched = depth == 0 and is_dispatched()
        local.depth = depth + 1
        try:
            with real_write_tx():
                yield
        finally:
            local.depth = depth
        if depth == 0 and not was_dispatched and is_dispatched():
            raise Crash

    patch.setattr(store, "write_tx", stop_on_commit)


def _received_observation_digests(node: NodeHandle, sender_account_id: str) -> list[str]:
    """Return digests of all obs.statement envelopes received by node from sender_account_id."""
    items, _last_seq, _has_more = node.engine.store.list_border_notifications(after_seq=0, limit=200)
    digests: list[str] = []
    for item in items:
        if item["envelope_type"] != "obs.statement":
            continue
        envelope = item["envelope"]
        att = envelope.get("att") or []
        if att and att[0].get("ctx", {}).get("account_id") == sender_account_id:
            digests.append(payload_digest_for("obs.statement", envelope["payload"]))
    return digests


def test_stop_after_dispatched_commit_resigns_same_body_and_settles_once(
    fresh_real_cluster: NodeTestCluster,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A stop right after DISPATCHED commits must still remember the signed body across restart."""
    cluster = fresh_real_cluster
    suffix = "stop-after-dispatch"
    pinned = _setup_open_act1_holds(cluster, suffix=suffix)
    cluster.advance_clock(72)
    sam, alex = cluster.sam, cluster.alex
    slot = pinned.protocol_terms.observation_slots[0]
    obs_key = f"{pinned.term_cid}:{slot}"

    first_draft = _observe_draft(pinned.term_cid, f"obs-alex-first-{suffix}", "sam")
    second_draft = _observe_draft(pinned.term_cid, f"obs-alex-second-{suffix}", "sam")
    signed_digests: list[str] = []
    signed_bodies: list[dict[str, Any]] = []

    with monkeypatch.context() as patch:
        _record_signed_statements(alex, patch, signed_digests, signed_bodies)
        _stop_after_dispatched_commit(alex, first_draft.proposal_id, patch)
        with pytest.raises(Crash):
            alex.engine.submit_draft(
                _caller(alex.engine), first_draft, idempotency_key=f"key-alex-first-{suffix}"
            )

        [first_op] = [
            op for op in alex.engine.store.list_operations(limit=200)
            if op["proposal_id"] == first_draft.proposal_id
        ]
        assert first_op["stage"] == Stage.DISPATCHED.value
        assert first_op["dispatched_envelope"] is not None
        assert len(signed_digests) == 1
        # Saved together with the envelope: the next draft may come without a restart in between.
        saved = alex.engine.store.get_observation(obs_key)
        assert saved is not None and saved["statement_digest"] == signed_digests[0]

        previous_signer = alex.engine.signer
        alex = cluster.restart_node("alex")
        if alex.engine.signer is not previous_signer:
            _record_signed_statements(alex, patch, signed_digests, signed_bodies)

        recovered = alex.engine.store.get_operation(first_op["operation_id"])
        assert recovered is not None and recovered["stage"] == Stage.UNKNOWN.value

        cluster.advance_clock(24)
        second_resp = alex.app_client.submit_draft(
            second_draft, idempotency_key=f"key-alex-second-{suffix}"
        )
        assert second_resp.stage is Stage.CONFIRMED

        assert len(signed_digests) == 2
        assert len(set(signed_digests)) == 1, "Alex must re-sign its first body, not a newer epoch body"
        assert signed_bodies[1] == signed_bodies[0]

        redelivered = alex.engine.redeliver_operation(
            _caller(alex.engine),
            first_op["operation_id"],
            RedeliverRequest(intent_digest=first_op["action_intent_digest"], confirm_execute=True),
            idempotency_key=f"key-redeliver-{suffix}",
        )
        assert redelivered.stage is Stage.CONFIRMED

    received = _received_observation_digests(sam, "alex")
    assert len(received) == 2
    assert set(received) == {signed_digests[0]}
    sam_obs = sam.engine.store.get_observation(obs_key)
    assert sam_obs is not None
    assert payload_digest_for("obs.statement", sam_obs["statement"]) == signed_digests[0]

    hold_account = cluster.ledger_client.get_ledger_hold("hold-act1-primary").hold_account
    sam_resp = sam.app_client.submit_draft(
        _observe_draft(pinned.term_cid, f"obs-sam-cosign-{suffix}", "alex"),
        idempotency_key=f"key-sam-cosign-{suffix}",
    )
    assert sam_resp.stage is Stage.CONFIRMED
    assert cluster.ledger_client.get_ledger_hold("hold-act1-primary").state == "SETTLED"
    assert _settlement_count(cluster, hold_account) == 1
    alex_obs = alex.engine.store.get_observation(obs_key)
    assert alex_obs is not None and alex_obs["settled"] is True and len(alex_obs["signatures"]) == 2


def test_stop_after_dispatched_commit_with_later_peer_statement_keeps_own_body(
    fresh_real_cluster: NodeTestCluster,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A later peer statement arriving while Alex signs must not replace Alex's committed body."""
    cluster = fresh_real_cluster
    suffix = "peer-during-sign"
    pinned = _setup_open_act1_holds(cluster, suffix=suffix)
    cluster.advance_clock(72)
    sam, alex = cluster.sam, cluster.alex
    slot = pinned.protocol_terms.observation_slots[0]
    obs_key = f"{pinned.term_cid}:{slot}"

    first_draft = _observe_draft(pinned.term_cid, f"obs-alex-first-{suffix}", "sam")
    second_draft = _observe_draft(pinned.term_cid, f"obs-alex-second-{suffix}", "sam")
    sam_draft = _observe_draft(pinned.term_cid, f"obs-sam-later-{suffix}", "alex")
    signed_digests: list[str] = []
    signed_bodies: list[dict[str, Any]] = []
    in_signer = threading.Event()
    release_signer = threading.Event()

    with monkeypatch.context() as patch:
        _record_signed_statements(alex, patch, signed_digests, signed_bodies)
        recorded_sign = alex.engine.signer.sign_gated_send

        def pause_first_sign(evaluation: Any, **kwargs: Any) -> Any:
            if evaluation.effect_payload_type == "obs.statement" and not in_signer.is_set():
                in_signer.set()
                if not release_signer.wait(JOIN_TIMEOUT_S):
                    raise TimeoutError("signer was not released")
            return recorded_sign(evaluation, **kwargs)

        patch.setattr(alex.engine.signer, "sign_gated_send", pause_first_sign)
        _stop_after_dispatched_commit(alex, first_draft.proposal_id, patch)

        with ThreadPoolExecutor(max_workers=1) as pool:
            first_future = pool.submit(
                alex.engine.submit_draft,
                _caller(alex.engine),
                first_draft,
                idempotency_key=f"key-alex-first-{suffix}",
            )
            try:
                assert in_signer.wait(JOIN_TIMEOUT_S), "Alex did not reach the signer"
                cluster.advance_clock(24)
                sam_resp = sam.app_client.submit_draft(
                    sam_draft, idempotency_key=f"key-sam-later-{suffix}"
                )
                assert sam_resp.stage is Stage.CONFIRMED
                sam_op = sam.engine.store.get_operation(sam_resp.operation_id)
                assert sam_op is not None and sam_op["dispatched_envelope"] is not None
                sam_digest = payload_digest_for("obs.statement", sam_op["dispatched_envelope"]["payload"])
                peer_row = alex.engine.store.get_observation(obs_key)
                assert peer_row is not None and peer_row["statement_digest"] == sam_digest
            finally:
                release_signer.set()
            with pytest.raises(Crash):
                first_future.result(timeout=JOIN_TIMEOUT_S)

        [first_op] = [
            op for op in alex.engine.store.list_operations(limit=200)
            if op["proposal_id"] == first_draft.proposal_id
        ]
        assert first_op["stage"] == Stage.DISPATCHED.value
        assert len(signed_digests) == 1
        assert signed_digests[0] != sam_digest

        # Drop the pause wrapper so post-restart signing runs straight through the recorder.
        patch.setattr(alex.engine.signer, "sign_gated_send", recorded_sign)
        previous_signer = alex.engine.signer
        alex = cluster.restart_node("alex")
        if alex.engine.signer is not previous_signer:
            _record_signed_statements(alex, patch, signed_digests, signed_bodies)

        second_resp = alex.app_client.submit_draft(
            second_draft, idempotency_key=f"key-alex-second-{suffix}"
        )
        assert second_resp.stage is Stage.CONFIRMED

        assert len(signed_digests) == 2
        assert len(set(signed_digests)) == 1, "Alex must sign its own first body again, not the peer's"
        assert signed_digests[0] != sam_digest
        assert signed_bodies[1] == signed_bodies[0]

        redelivered = alex.engine.redeliver_operation(
            _caller(alex.engine),
            first_op["operation_id"],
            RedeliverRequest(intent_digest=first_op["action_intent_digest"], confirm_execute=True),
            idempotency_key=f"key-redeliver-{suffix}",
        )
        assert redelivered.stage is Stage.CONFIRMED

    received = _received_observation_digests(sam, "alex")
    assert len(received) == 2
    assert set(received) == {signed_digests[0]}
    assert cluster.ledger_client.get_ledger_hold("hold-act1-primary").state == "OPEN"


@pytest.mark.parametrize("left_by_old_version", ["stopped", "started-again", "other-statement"])
def test_a_statement_that_an_old_version_left_out_is_signed_again(
    fresh_real_cluster: NodeTestCluster,
    monkeypatch: pytest.MonkeyPatch,
    left_by_old_version: str,
) -> None:
    """The start enters the signed statement, also over a later one that only the other party signed."""
    cluster = fresh_real_cluster
    suffix = f"old-{left_by_old_version}"
    pinned = _setup_open_act1_holds(cluster, suffix=suffix)
    cluster.advance_clock(72)
    sam, alex = cluster.sam, cluster.alex
    obs_key = f"{pinned.term_cid}:{pinned.protocol_terms.observation_slots[0]}"
    first_draft = _observe_draft(pinned.term_cid, f"obs-alex-first-{suffix}", "sam")
    signed_digests: list[str] = []

    with monkeypatch.context() as patch:
        _record_signed_statements(alex, patch, signed_digests, [])
        with monkeypatch.context() as old_version:
            _behave_like_the_old_version(old_version)
            _stop_after_dispatched_commit(alex, first_draft.proposal_id, old_version)
            with pytest.raises(Crash):
                alex.engine.submit_draft(
                    _caller(alex.engine), first_draft, idempotency_key=f"key-alex-first-{suffix}"
                )
            if left_by_old_version != "stopped":
                alex = cluster.restart_node("alex")
            assert alex.engine.store.get_observation(obs_key) is None
            cluster.advance_clock(24)
            if left_by_old_version == "other-statement":
                answer = sam.app_client.submit_draft(
                    _observe_draft(pinned.term_cid, f"obs-sam-{suffix}", "alex"), idempotency_key=f"key-sam-{suffix}"
                )
                assert answer.stage is Stage.CONFIRMED
                row = alex.engine.store.get_observation(obs_key)
                assert row is not None and row["statement_digest"] != signed_digests[0]

        alex = cluster.restart_node("alex")
        second = alex.app_client.submit_draft(
            _observe_draft(pinned.term_cid, f"obs-alex-second-{suffix}", "sam"),
            idempotency_key=f"key-alex-second-{suffix}",
        )

    assert second.stage is Stage.CONFIRMED
    assert len(signed_digests) == 2
    assert len(set(signed_digests)) == 1, "Alex must sign the statement again that the old version signed"


def _behave_like_the_old_version(patch: pytest.MonkeyPatch) -> None:
    """Save no statement together with the envelope, and look for none at the start."""
    patch.setattr(GateRunner, "_store_local_observation", lambda *_a, **_k: True, raising=False)
    patch.setattr(GateRunner, "remember_signed_statements", lambda _self: None, raising=False)


@pytest.mark.parametrize("second_was_sent", [True, False], ids=["second-sent", "neither-sent"])
def test_the_owner_learns_of_two_statements_that_an_old_version_signed(
    fresh_real_cluster: NodeTestCluster,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    second_was_sent: bool,
) -> None:
    """One statement stands. The operation of the other one is marked, announced once and never sent again."""
    cluster = fresh_real_cluster
    suffix = "second-sent" if second_was_sent else "neither-sent"
    pinned = _setup_open_act1_holds(cluster, suffix=suffix)
    cluster.advance_clock(72)
    sam, alex = cluster.sam, cluster.alex
    slot = pinned.protocol_terms.observation_slots[0]
    obs_key = f"{pinned.term_cid}:{slot}"
    signed_digests: list[str] = []
    drafts = [_observe_draft(pinned.term_cid, f"obs-alex-{n}-{suffix}", "sam") for n in ("one", "two")]

    with monkeypatch.context() as old_version:
        _record_signed_statements(alex, old_version, signed_digests, [])
        _behave_like_the_old_version(old_version)
        for number, draft in enumerate(drafts):
            key = f"key-{number}-{suffix}"
            if number == 1 and second_was_sent:
                sent = alex.app_client.submit_draft(draft, idempotency_key=key)
                assert sent.stage is Stage.CONFIRMED
                continue
            with monkeypatch.context() as patch:
                _stop_after_dispatched_commit(alex, draft.proposal_id, patch)
                with pytest.raises(Crash):
                    alex.engine.submit_draft(_caller(alex.engine), draft, idempotency_key=key)
            if number == 0:  # The second operation is still DISPATCHED when the new version starts.
                alex = cluster.restart_node("alex")
                cluster.advance_clock(24)
    assert len(set(signed_digests)) == 2

    def operation(number: int) -> dict[str, Any]:
        [row] = [
            op for op in alex.engine.store.list_operations(limit=200)
            if op["proposal_id"] == drafts[number].proposal_id
        ]
        return row

    def told() -> list[dict[str, Any]]:
        events, _last_seq, _has_more = alex.engine.store.list_events(after_seq=0, limit=500)
        return [e["payload"] for e in events if "observation_slot" in e["payload"]]

    def redeliver(number: int) -> Any:
        op = operation(number)
        return alex.engine.redeliver_operation(
            _caller(alex.engine),
            op["operation_id"],
            RedeliverRequest(intent_digest=op["action_intent_digest"], confirm_execute=True),
            idempotency_key=f"key-again-{number}-{suffix}",
        )

    standing, other = (1, 0) if second_was_sent else (0, 1)
    caplog.clear()
    alex = cluster.restart_node("alex")
    row = alex.engine.store.get_observation(obs_key)
    assert row is not None and row["statement_digest"] == signed_digests[standing]
    [warning] = [r.getMessage() for r in caplog.records if "two different statements" in r.getMessage()]
    assert "hold hold-act1-primary;" in warning and f"slot {slot} " in warning
    marked = operation(other)
    assert marked["operation_id"] in warning
    assert marked["reason_codes"].count("EQUIVOCATION_PROVEN") == 1
    assert ReasonCode.EQUIVOCATION_PROVEN in alex.app_client.get_operation(marked["operation_id"]).reason_codes
    assert "EQUIVOCATION_PROVEN" not in operation(standing)["reason_codes"]
    [payload] = told()
    assert payload == {
        "operation_id": marked["operation_id"],
        "reason": "EQUIVOCATION_PROVEN",
        "hold_id": "hold-act1-primary",
        "observation_slot": slot,
    }

    # A second start warns again and changes nothing.
    before = (row, operation(0), operation(1))
    alex = cluster.restart_node("alex")
    assert (alex.engine.store.get_observation(obs_key), operation(0), operation(1)) == before
    assert told() == [payload]

    with pytest.raises(ApiProblemError) as refused:
        redeliver(other)
    assert refused.value.reason_codes == [ReasonCode.EQUIVOCATION_PROVEN]
    if not second_was_sent:
        assert redeliver(standing).stage is Stage.CONFIRMED
    assert _received_observation_digests(sam, "alex") == [signed_digests[standing]]

    # An outcome that arrives later does not erase the finding, so nothing is announced again.
    alex.engine.gate_runner.save_outcome(operation(other), OpEvent.CONFIRM, epoch=96, from_stage=Stage.UNKNOWN)
    alex = cluster.restart_node("alex")
    assert (operation(other)["stage"], operation(other)["reason_codes"]) == ("CONFIRMED", ["EQUIVOCATION_PROVEN"])
    assert told() == [payload]


def test_a_transaction_that_is_always_refused_ends_with_an_answer(
    fresh_real_cluster: NodeTestCluster,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """If the next round could only sign the same again, the request ends instead of going round for ever."""
    pinned = _setup_open_act1_holds(fresh_real_cluster, suffix="refused-always")
    fresh_real_cluster.advance_clock(72)
    alex = fresh_real_cluster.alex
    signed_before = alex.delegate_sign_count()
    with monkeypatch.context() as patch, pytest.raises(ApiProblemError) as refused:
        patch.setattr(alex.engine.border, "store_observation_signature", lambda **_kwargs: None)
        alex.engine.submit_draft(
            _caller(alex.engine), _observe_draft(pinned.term_cid, "obs-alex-refused", "sam"), idempotency_key="key"
        )
    assert refused.value.reason_codes == [ReasonCode.EVIDENCE_EQUIVOCATED]
    assert alex.delegate_sign_count() - signed_before == 1
    assert _received_observation_digests(fresh_real_cluster.sam, "alex") == []


def test_the_start_leaves_a_settled_observation_alone(
    fresh_real_cluster: NodeTestCluster,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A settled row is history and binds the node, also if its own signature were missing in it."""
    cluster = fresh_real_cluster
    pinned = _setup_open_act1_holds(cluster, suffix="settled")
    cluster.advance_clock(72)
    alex = cluster.alex
    slot = pinned.protocol_terms.observation_slots[0]
    obs_key = f"{pinned.term_cid}:{slot}"
    for node, other in ((alex, "sam"), (cluster.sam, "alex")):
        answer = node.app_client.submit_draft(
            _observe_draft(pinned.term_cid, f"obs-{node.account_id}-settled", other),
            idempotency_key=f"key-{node.account_id}-settled",
        )
        assert answer.stage is Stage.CONFIRMED
    row = alex.engine.store.get_observation(obs_key)
    assert row is not None and row["settled"] is True and len(row["signatures"]) == 2
    alex = cluster.restart_node("alex")
    assert alex.engine.store.get_observation(obs_key) == row

    theirs = [s for s in row["signatures"] if s["ctx"]["account_id"] == "sam"]
    [own] = [
        op for op in alex.engine.store.observe_operations_with_envelope()
        if op["dispatched_envelope"]["type"] == "obs.statement"
    ]
    for epoch in ("72", "96"):  # first the same statement, then another one than the operation has signed
        statement = {**row["statement"], "observed_at": epoch}
        alex.engine.store.upsert_observation(
            obs_key=obs_key, term_cid=pinned.term_cid, slot=slot, statement=statement,
            statement_digest=payload_digest_for("obs.statement", statement), signatures=theirs, settled=True, epoch=72,
        )
        settled = alex.engine.store.get_observation(obs_key)
        alex = cluster.restart_node("alex")
        assert alex.engine.store.get_observation(obs_key) == settled
        marked = alex.engine.store.get_operation(own["operation_id"])
        assert marked is not None and ("EQUIVOCATION_PROVEN" in marked["reason_codes"]) is (epoch == "96")

    cluster.advance_clock(48)
    signed_digests: list[str] = []
    with monkeypatch.context() as patch:
        _record_signed_statements(alex, patch, signed_digests, [])
        alex.app_client.submit_draft(
            _observe_draft(pinned.term_cid, "obs-alex-later-settled", "sam"), idempotency_key="key-alex-later-settled"
        )
    assert settled is not None and set(signed_digests) <= {settled["statement_digest"]}


def test_a_second_process_that_finishes_the_same_draft_answers_for_both(
    fresh_real_cluster: NodeTestCluster,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The slower process throws its signature away and returns the finished operation."""
    cluster = fresh_real_cluster
    pinned = _setup_open_act1_holds(cluster, suffix="same-process")
    cluster.advance_clock(72)
    sam, alex = cluster.sam, cluster.alex
    other_process = GateRunner(alex.engine)
    draft = _observe_draft(pinned.term_cid, "obs-alex-both", "sam")
    signed_digests: list[str] = []
    finished: list[Any] = []

    with monkeypatch.context() as patch:
        _record_signed_statements(alex, patch, signed_digests, [])
        recorded_sign = alex.engine.signer.sign_gated_send

        def let_the_other_process_finish_first(evaluation: Any, **kwargs: Any) -> Any:
            patch.setattr(alex.engine.signer, "sign_gated_send", recorded_sign)
            cluster.advance_clock(24)
            finished.append(other_process.submit_draft(_caller(alex.engine), draft, idempotency_key="key-other"))
            return recorded_sign(evaluation, **kwargs)

        patch.setattr(alex.engine.signer, "sign_gated_send", let_the_other_process_finish_first)
        answer = alex.engine.submit_draft(_caller(alex.engine), draft, idempotency_key="key-own")

    assert finished[0].stage is answer.stage is Stage.CONFIRMED
    assert answer.operation_id == finished[0].operation_id
    assert len(signed_digests) == 2 and signed_digests[0] != signed_digests[1]
    assert _received_observation_digests(sam, "alex") == [signed_digests[0]]


@pytest.mark.parametrize("then_stopped", [False, True], ids=["goes-on", "then-stopped"])
def test_a_second_process_on_the_same_data_sends_no_other_statement(
    fresh_real_cluster: NodeTestCluster,
    monkeypatch: pytest.MonkeyPatch,
    then_stopped: bool,
) -> None:
    """The transaction with the envelope refuses another statement, and the operation still ends well."""
    cluster = fresh_real_cluster
    pinned = _setup_open_act1_holds(cluster, suffix="process")
    cluster.advance_clock(72)
    sam, alex = cluster.sam, cluster.alex
    slower_draft = _observe_draft(pinned.term_cid, "obs-alex-slower", "sam")
    budget = alex.engine.store.load_budget_ledger("alex")

    def slower_operation() -> dict[str, Any]:
        [row] = [
            op for op in alex.engine.store.list_operations(limit=200)
            if op["proposal_id"] == slower_draft.proposal_id
        ]
        return row

    other_process = GateRunner(alex.engine)
    signed_digests: list[str] = []
    in_signer = threading.Event()
    release_signer = threading.Event()

    with monkeypatch.context() as patch, ThreadPoolExecutor(max_workers=1) as pool:
        _record_signed_statements(alex, patch, signed_digests, [])
        recorded_sign = alex.engine.signer.sign_gated_send

        def pause_first_sign(evaluation: Any, **kwargs: Any) -> Any:
            if not in_signer.is_set():
                in_signer.set()
                if not release_signer.wait(JOIN_TIMEOUT_S):
                    raise TimeoutError("the signer was not released")
            return recorded_sign(evaluation, **kwargs)

        real_evaluate = alex.engine.gate_runner.evaluate_only

        def stop_in_the_next_round(*args: Any, **kwargs: Any) -> Any:
            if then_stopped and in_signer.is_set():
                raise Crash
            return real_evaluate(*args, **kwargs)

        patch.setattr(alex.engine.signer, "sign_gated_send", pause_first_sign)
        patch.setattr(alex.engine.gate_runner, "evaluate_only", stop_in_the_next_round)
        slower = pool.submit(
            alex.engine.submit_draft, _caller(alex.engine), slower_draft, idempotency_key="key-slower"
        )
        try:
            assert in_signer.wait(JOIN_TIMEOUT_S), "the first process did not reach the signer"
            cluster.advance_clock(24)
            faster = other_process.submit_draft(
                _caller(alex.engine), _observe_draft(pinned.term_cid, "obs-alex-faster", "sam"),
                idempotency_key="key-faster",
            )
            assert faster.stage is Stage.CONFIRMED
        finally:
            release_signer.set()
        if then_stopped:
            with pytest.raises(Crash):
                slower.result(timeout=JOIN_TIMEOUT_S)
            left = slower_operation()
            assert (left["stage"], left["dispatched_envelope"]) == (Stage.RESERVED.value, None)
            assert left["budget_reservation"] is None and left["exposure"] == []
            alex = cluster.restart_node("alex")
            answer = alex.app_client.submit_draft(slower_draft, idempotency_key="key-slower")
        else:
            answer = slower.result(timeout=JOIN_TIMEOUT_S)

    # The slower one had signed another statement already. It went nowhere, and the next round took the stored one.
    assert answer.stage is Stage.CONFIRMED
    assert len(signed_digests) == 3 and signed_digests[2] == signed_digests[0] != signed_digests[1]
    ended = slower_operation()
    assert ended["stage"] == Stage.CONFIRMED.value
    assert payload_digest_for("obs.statement", ended["dispatched_envelope"]["payload"]) == signed_digests[0]
    assert ended["budget_reservation"] is None
    assert alex.engine.store.load_budget_ledger("alex") == budget
    assert _received_observation_digests(sam, "alex") == [signed_digests[0]] * 2


@pytest.mark.parametrize("after_a_stop", [False, True], ids=["fresh", "after-a-stop"])
def test_two_different_observation_drafts_at_once_sign_one_body(
    fresh_real_cluster: NodeTestCluster,
    monkeypatch: pytest.MonkeyPatch,
    after_a_stop: bool,
) -> None:
    """Two concurrent drafts across an epoch advance must still sign only one observation body."""
    cluster = fresh_real_cluster
    suffix = "two-drafts-at-once"
    pinned = _setup_open_act1_holds(cluster, suffix=suffix)
    cluster.advance_clock(72)
    sam, alex = cluster.sam, cluster.alex

    first_draft = _observe_draft(pinned.term_cid, f"obs-alex-one-{suffix}", "sam")
    second_draft = _observe_draft(pinned.term_cid, f"obs-alex-two-{suffix}", "sam")
    signed_digests: list[str] = []
    signed_bodies: list[dict[str, Any]] = []
    first_in_signer = threading.Event()
    second_evaluated = threading.Event()
    release_signer = threading.Event()
    second_done = threading.Event()

    with monkeypatch.context() as patch, ThreadPoolExecutor(max_workers=2) as pool:
        _record_signed_statements(alex, patch, signed_digests, signed_bodies)
        if after_a_stop:
            stopped = _observe_draft(pinned.term_cid, f"obs-alex-stopped-{suffix}", "sam")
            _stop_after_dispatched_commit(alex, stopped.proposal_id, patch)
            with pytest.raises(Crash):
                alex.engine.submit_draft(_caller(alex.engine), stopped, idempotency_key=f"key-stopped-{suffix}")
            alex = cluster.restart_node("alex")
            cluster.advance_clock(24)
        recorded_sign = alex.engine.signer.sign_gated_send
        real_evaluate = alex.engine.gate_runner.evaluate_only

        def pause_first_sign(evaluation: Any, **kwargs: Any) -> Any:
            if evaluation.effect_payload_type == "obs.statement" and not first_in_signer.is_set():
                first_in_signer.set()
                if not release_signer.wait(JOIN_TIMEOUT_S):
                    raise TimeoutError("first signer call was not released")
            return recorded_sign(evaluation, **kwargs)

        def note_second_eval(*args: Any, **kwargs: Any) -> Any:
            result = real_evaluate(*args, **kwargs)
            if first_in_signer.is_set():
                second_evaluated.set()
            return result

        patch.setattr(alex.engine.signer, "sign_gated_send", pause_first_sign)
        patch.setattr(alex.engine.gate_runner, "evaluate_only", note_second_eval)

        def run_second() -> Any:
            try:
                return alex.engine.submit_draft(
                    _caller(alex.engine), second_draft, idempotency_key=f"key-alex-two-{suffix}"
                )
            finally:
                second_done.set()

        first_future = pool.submit(
            alex.engine.submit_draft,
            _caller(alex.engine),
            first_draft,
            idempotency_key=f"key-alex-one-{suffix}",
        )
        second_future = None
        try:
            assert first_in_signer.wait(JOIN_TIMEOUT_S), "first draft did not reach the signer"
            cluster.advance_clock(24)
            second_future = pool.submit(run_second)
            assert second_evaluated.wait(JOIN_TIMEOUT_S), "second draft did not finish evaluating"
            second_done.wait(WAIT_FOR_SECOND_S)
        finally:
            release_signer.set()

        first_resp = first_future.result(timeout=JOIN_TIMEOUT_S)
        assert second_future is not None
        second_resp = second_future.result(timeout=JOIN_TIMEOUT_S)

    assert first_resp.stage is Stage.CONFIRMED
    assert second_resp.stage is Stage.CONFIRMED
    assert first_resp.operation_id != second_resp.operation_id
    assert len(signed_digests) == (3 if after_a_stop else 2)
    assert len(set(signed_digests)) == 1, "both concurrent drafts must sign the exact same body"
    assert signed_bodies[-1] == signed_bodies[0]
    received = _received_observation_digests(sam, "alex")
    assert len(received) == 2
    assert set(received) == {signed_digests[0]}


def test_same_observation_draft_twice_at_once_signs_once(
    fresh_real_cluster: NodeTestCluster,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Two concurrent calls for the same draft and epoch produce one operation and one signature."""
    cluster = fresh_real_cluster
    suffix = "same-draft-twice"
    pinned = _setup_open_act1_holds(cluster, suffix=suffix)
    cluster.advance_clock(72)
    alex = cluster.alex

    draft = _observe_draft(pinned.term_cid, f"obs-alex-{suffix}", "sam")
    signed_digests: list[str] = []
    signed_bodies: list[dict[str, Any]] = []
    first_in_signer = threading.Event()
    second_evaluated = threading.Event()
    release_signer = threading.Event()
    second_done = threading.Event()
    signed_before = alex.delegate_sign_count()

    with monkeypatch.context() as patch, ThreadPoolExecutor(max_workers=2) as pool:
        _record_signed_statements(alex, patch, signed_digests, signed_bodies)
        recorded_sign = alex.engine.signer.sign_gated_send
        real_evaluate = alex.engine.gate_runner.evaluate_only

        def pause_first_sign(evaluation: Any, **kwargs: Any) -> Any:
            if evaluation.effect_payload_type == "obs.statement" and not first_in_signer.is_set():
                first_in_signer.set()
                if not release_signer.wait(JOIN_TIMEOUT_S):
                    raise TimeoutError("first signer call was not released")
            return recorded_sign(evaluation, **kwargs)

        def note_second_eval(*args: Any, **kwargs: Any) -> Any:
            result = real_evaluate(*args, **kwargs)
            if first_in_signer.is_set():
                second_evaluated.set()
            return result

        patch.setattr(alex.engine.signer, "sign_gated_send", pause_first_sign)
        patch.setattr(alex.engine.gate_runner, "evaluate_only", note_second_eval)

        def run_second() -> Any:
            try:
                return alex.engine.submit_draft(
                    _caller(alex.engine), draft, idempotency_key=f"key-alex-second-{suffix}"
                )
            finally:
                second_done.set()

        first_future = pool.submit(
            alex.engine.submit_draft,
            _caller(alex.engine),
            draft,
            idempotency_key=f"key-alex-first-{suffix}",
        )
        second_future = None
        try:
            assert first_in_signer.wait(JOIN_TIMEOUT_S), "first request did not reach the signer"
            second_future = pool.submit(run_second)
            assert second_evaluated.wait(JOIN_TIMEOUT_S), "second request did not finish evaluating"
            second_done.wait(WAIT_FOR_SECOND_S)
        finally:
            release_signer.set()

        first_resp = first_future.result(timeout=JOIN_TIMEOUT_S)
        assert second_future is not None
        second_resp = second_future.result(timeout=JOIN_TIMEOUT_S)

    assert first_resp.operation_id == second_resp.operation_id
    assert first_resp.stage is Stage.CONFIRMED
    assert second_resp.stage in {Stage.CONFIRMED, Stage.UNKNOWN}
    assert len(signed_digests) == 1
    assert alex.delegate_sign_count() - signed_before == 1
    matching = [
        op for op in alex.engine.store.list_operations(limit=200)
        if op["proposal_id"] == draft.proposal_id
    ]
    assert len(matching) == 1 and matching[0]["stage"] == Stage.CONFIRMED.value


def test_refusal_by_the_signer_answers_the_same_draft_twice_and_frees_the_next(
    fresh_real_cluster: NodeTestCluster,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The second request returns the refusal of the first, and a later draft can still sign."""
    cluster = fresh_real_cluster
    suffix = "refused"
    pinned = _setup_open_act1_holds(cluster, suffix=suffix)
    cluster.advance_clock(72)
    alex = cluster.alex
    draft = _observe_draft(pinned.term_cid, f"obs-alex-{suffix}", "sam")
    asked: list[Any] = []
    in_signer = threading.Event()
    second_evaluated = threading.Event()
    release_signer = threading.Event()
    real_evaluate = alex.engine.gate_runner.evaluate_only

    def refuse(evaluation: Any, **_kwargs: Any) -> Any:
        asked.append(evaluation)
        in_signer.set()
        if not release_signer.wait(JOIN_TIMEOUT_S):
            raise TimeoutError("the signer was not released")
        return SimpleNamespace(ok=False, signature=None, key_id=None, code=None)

    def note_second_evaluation(*args: Any, **kwargs: Any) -> Any:
        result = real_evaluate(*args, **kwargs)
        if in_signer.is_set():
            second_evaluated.set()
        return result

    with monkeypatch.context() as patch, ThreadPoolExecutor(max_workers=2) as pool:
        patch.setattr(alex.engine.signer, "sign_gated_send", refuse)
        patch.setattr(alex.engine.gate_runner, "evaluate_only", note_second_evaluation)
        first = pool.submit(alex.app_client.submit_draft, draft, idempotency_key=f"key-one-{suffix}")
        try:
            assert in_signer.wait(JOIN_TIMEOUT_S), "the first request did not reach the signer"
            second = pool.submit(alex.app_client.submit_draft, draft, idempotency_key=f"key-two-{suffix}")
            assert second_evaluated.wait(JOIN_TIMEOUT_S), "the second request did not reach the gate"
            threading.Event().wait(WAIT_FOR_SECOND_S)
        finally:
            release_signer.set()
        answers = [first.result(timeout=JOIN_TIMEOUT_S), second.result(timeout=JOIN_TIMEOUT_S)]

    assert [answer.stage for answer in answers] == [Stage.DENIED, Stage.DENIED]
    assert answers[0].operation_id == answers[1].operation_id
    assert len(asked) == 1
    slot = pinned.protocol_terms.observation_slots[0]
    assert alex.engine.store.get_observation(f"{pinned.term_cid}:{slot}") is None

    later = alex.app_client.submit_draft(
        _observe_draft(pinned.term_cid, f"obs-alex-later-{suffix}", "sam"), idempotency_key=f"key-later-{suffix}"
    )
    assert later.stage is Stage.CONFIRMED


def test_border_and_other_draft_do_not_wait_for_observation_signer(
    fresh_real_cluster: NodeTestCluster,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """While Alex signs an observation, peer border intake and non-OBSERVE drafts proceed without waiting."""
    cluster = fresh_real_cluster
    suffix = "no-blocking"
    pinned = _setup_open_act1_holds(cluster, suffix=suffix)
    cluster.advance_clock(72)
    sam, alex = cluster.sam, cluster.alex
    slot = pinned.protocol_terms.observation_slots[0]
    obs_key = f"{pinned.term_cid}:{slot}"

    obs_draft = _observe_draft(pinned.term_cid, f"obs-alex-{suffix}", "sam")
    sam_draft = _observe_draft(pinned.term_cid, f"obs-sam-{suffix}", "alex")
    discover_draft = _discover_draft(f"disc-alex-{suffix}", "sam")
    signed_digests: list[str] = []
    signed_bodies: list[dict[str, Any]] = []
    in_signer = threading.Event()
    release_signer = threading.Event()

    with monkeypatch.context() as patch, ThreadPoolExecutor(max_workers=3) as pool:
        _record_signed_statements(alex, patch, signed_digests, signed_bodies)
        recorded_sign = alex.engine.signer.sign_gated_send

        def pause_observe_sign(evaluation: Any, **kwargs: Any) -> Any:
            if evaluation.effect_payload_type == "obs.statement" and not in_signer.is_set():
                in_signer.set()
                if not release_signer.wait(JOIN_TIMEOUT_S):
                    raise TimeoutError("observation signer was not released")
            return recorded_sign(evaluation, **kwargs)

        patch.setattr(alex.engine.signer, "sign_gated_send", pause_observe_sign)
        obs_future = pool.submit(
            alex.engine.submit_draft,
            _caller(alex.engine),
            obs_draft,
            idempotency_key=f"key-obs-alex-{suffix}",
        )
        try:
            assert in_signer.wait(JOIN_TIMEOUT_S), "Alex did not reach the signer for OBSERVE"

            # Peer statement reaches Alex's border and returns while Alex's signer is still paused.
            sam_future = pool.submit(
                sam.app_client.submit_draft, sam_draft, idempotency_key=f"key-obs-sam-{suffix}"
            )
            sam_resp = sam_future.result(timeout=JOIN_TIMEOUT_S)
            assert sam_resp.stage is Stage.CONFIRMED
            assert not release_signer.is_set()
            assert alex.engine.store.get_observation(obs_key) is not None

            # A non-OBSERVE draft on Alex completes while Alex's OBSERVE signer is still paused.
            discover_future = pool.submit(
                alex.engine.submit_draft,
                _caller(alex.engine),
                discover_draft,
                idempotency_key=f"key-disc-alex-{suffix}",
            )
            discover_resp = discover_future.result(timeout=JOIN_TIMEOUT_S)
            assert discover_resp.stage is Stage.CONFIRMED
            assert not release_signer.is_set()
        finally:
            release_signer.set()

        obs_resp = obs_future.result(timeout=JOIN_TIMEOUT_S)

    assert obs_resp.stage is Stage.CONFIRMED
    assert len(signed_digests) == 1
    assert len(set(signed_digests)) == 1


def test_stop_before_dispatched_transaction_leaves_neither_envelope_nor_statement(
    fresh_real_cluster: NodeTestCluster,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Stopping directly before the DISPATCHED transaction persists neither envelope nor statement."""
    cluster = fresh_real_cluster
    suffix = "stop-before-dispatch"
    pinned = _setup_open_act1_holds(cluster, suffix=suffix)
    cluster.advance_clock(72)
    sam, alex = cluster.sam, cluster.alex
    slot = pinned.protocol_terms.observation_slots[0]
    obs_key = f"{pinned.term_cid}:{slot}"

    draft = _observe_draft(pinned.term_cid, f"obs-alex-{suffix}", "sam")
    signed_digests: list[str] = []
    signed_bodies: list[dict[str, Any]] = []
    armed_stop = False

    with monkeypatch.context() as patch:
        _record_signed_statements(alex, patch, signed_digests, signed_bodies)
        recorded_sign = alex.engine.signer.sign_gated_send
        real_write_tx = alex.engine.store.write_tx

        def sign_and_arm(evaluation: Any, **kwargs: Any) -> Any:
            nonlocal armed_stop
            result = recorded_sign(evaluation, **kwargs)
            if result.ok and evaluation.effect_payload_type == "obs.statement":
                armed_stop = True
            return result

        @contextmanager
        def stop_before_tx() -> Iterator[None]:
            nonlocal armed_stop
            if armed_stop:
                armed_stop = False
                raise Crash
            with real_write_tx():
                yield

        patch.setattr(alex.engine.signer, "sign_gated_send", sign_and_arm)
        patch.setattr(alex.engine.store, "write_tx", stop_before_tx)
        with pytest.raises(Crash):
            alex.engine.submit_draft(
                _caller(alex.engine), draft, idempotency_key=f"key-alex-{suffix}"
            )

        assert len(signed_digests) == 1
        [pending_op] = [
            op for op in alex.engine.store.list_operations(limit=200)
            if op["proposal_id"] == draft.proposal_id
        ]
        assert pending_op["stage"] == Stage.RESERVED.value
        assert pending_op["dispatched_envelope"] is None
        assert alex.engine.store.get_observation(obs_key) is None
        assert _received_observation_digests(sam, "alex") == []

        # Restore signer to the plain recorder before restart and resume.
        patch.setattr(alex.engine.signer, "sign_gated_send", recorded_sign)
        previous_signer = alex.engine.signer
        alex = cluster.restart_node("alex")
        if alex.engine.signer is not previous_signer:
            _record_signed_statements(alex, patch, signed_digests, signed_bodies)

        after_restart = alex.engine.store.get_operation(pending_op["operation_id"])
        assert after_restart is not None
        assert after_restart["stage"] == Stage.RESERVED.value
        assert after_restart["dispatched_envelope"] is None
        assert alex.engine.store.get_observation(obs_key) is None

        cluster.advance_clock(24)
        resumed = alex.app_client.submit_draft(draft, idempotency_key=f"key-alex-{suffix}")
        assert resumed.stage is Stage.CONFIRMED
        assert resumed.operation_id == pending_op["operation_id"]

    assert len(signed_digests) == 2
    assert signed_digests[1] != signed_digests[0]
    final_op = alex.engine.store.get_operation(pending_op["operation_id"])
    assert final_op is not None and final_op["dispatched_envelope"] is not None
    stored_digest = payload_digest_for("obs.statement", final_op["dispatched_envelope"]["payload"])
    assert stored_digest == signed_digests[1]
    alex_obs = alex.engine.store.get_observation(obs_key)
    assert alex_obs is not None and alex_obs["statement_digest"] == signed_digests[1]
    received = _received_observation_digests(sam, "alex")
    assert received == [signed_digests[1]]


def test_a_stored_statement_is_not_replaced_by_another_one(fresh_real_cluster: NodeTestCluster) -> None:
    """Only the node's own first statement may take the place of one that the other party alone has signed."""
    alex = fresh_real_cluster.alex
    border, store = alex.engine.border, alex.engine.store

    def save(slot: str, name: str, account_id: str) -> Any:
        return border.store_observation_signature(
            term_cid="term-replace",
            slot=slot,
            statement={"name": name},
            statement_digest=name,
            signature_block={"key_id": f"key-{account_id}", "ctx": {"account_id": account_id}},
            epoch=1,
            from_peer=account_id != "alex",
        )

    def stored(slot: str) -> tuple[str, list[str]]:
        row = store.get_observation(f"term-replace:{slot}")
        assert row is not None
        return row["statement_digest"], [block["ctx"]["account_id"] for block in row["signatures"]]

    # Signed by this node: neither its own second statement nor one of the other party takes the place.
    assert save("ours", "first", "alex") is not None
    assert save("ours", "second", "alex") is None
    assert save("ours", "third", "sam") is None
    assert stored("ours") == ("first", ["alex"])

    # Signed by the other party alone: its second statement does not, this node's own one does.
    assert save("theirs", "first", "sam") is not None
    assert save("theirs", "second", "sam") is None
    assert stored("theirs") == ("first", ["sam"])
    assert save("theirs", "third", "alex") is not None
    assert stored("theirs") == ("third", ["alex"])

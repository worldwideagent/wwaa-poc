"""Unreadable dispatch answers and interrupted dispatches preserve idempotency and consent."""

from __future__ import annotations

import json
from types import SimpleNamespace
from typing import Any

import pytest
from wwaa_core.actions import ActionKind
from wwaa_core.errors import Decision, Stage, SubState
from wwaa_core.wwap import begin as begin_operation
from wwaa_services.agent_node.api_contract import (
    ApiProblemError,
    CallerAuth,
    DraftIntentRequest,
    DraftProposedParams,
    SealedCreateRequest,
)
from wwaa_services.agent_node.border_contract import BorderEnvelopeResponse, BorderOperationStatusResponse
from wwaa_services.agent_node.runtime.border_intake import _is_ledger_refusal
from wwaa_services.agent_node.runtime.gate_runner import GateRunner
from wwaa_services.agent_node.runtime.status import PROVIDER_TERMS_PER_POLL, StatusTracker
from wwaa_services.agent_node.store.db import NodeStore
from wwaa_services.ledger_node.contract import (
    LedgerClientError,
    LedgerOperationStatusResponse,
    LedgerOpResponse,
)

from tests.protocol.node.conftest import NodeTestCluster
from tests.protocol.node.test_r12_events_and_signals import _setup_accepted_terms
from tests.stubnode.act1 import ACT1_DEFAULT_PROTOCOL_TERMS, ACT1_SEALED_PLAINTEXT


class Crash(BaseException):
    """The process stops before an ordinary dispatch exception handler runs."""


def _pay_body(term_cid: str, proposal_id: str) -> DraftIntentRequest:
    return DraftIntentRequest(
        proposal_id=proposal_id,
        action_kind=ActionKind.PAY_HOLD,
        recipient_authority_id="alex",
        purpose="openstay:book",
        data_scope=["openstay:terms_summary"],
        proposed_params=DraftProposedParams(term_cid=term_cid),
        expires_at="200",
    )


def _discover_body(proposal_id: str) -> DraftIntentRequest:
    return DraftIntentRequest(
        proposal_id=proposal_id,
        action_kind=ActionKind.DISCOVER,
        recipient_authority_id="alex",
        purpose="openstay:discover",
        data_scope=["openstay:region_coarse"],
        proposed_params=DraftProposedParams(),
        expires_at="200",
    )


def _caller(engine: Any) -> CallerAuth:
    caller = engine.authenticate_app(engine.app_token)
    assert caller is not None
    return caller


def _small_distinct_terms(
    cluster: NodeTestCluster, monkeypatch: pytest.MonkeyPatch, suffix: str
) -> tuple[Any, list[str]]:
    hold_ids = [f"hold-unreadable-{suffix}-primary", f"hold-unreadable-{suffix}-secondary"]
    for index, (hold_id, amount) in enumerate(zip(hold_ids, ("20000000", "1000000"), strict=True)):
        monkeypatch.setitem(ACT1_DEFAULT_PROTOCOL_TERMS["holds"][index], "hold_id", hold_id)
        monkeypatch.setitem(ACT1_DEFAULT_PROTOCOL_TERMS["holds"][index], "amount", amount)
    return _setup_accepted_terms(cluster, suffix=f"unreadable-{suffix}"), hold_ids


def _unreadable_answer(kind: str, model: type[Any]) -> None:
    if kind == "json":
        json.loads("this is not JSON")
    else:
        model.model_validate({})


@pytest.mark.parametrize("answer_kind", ["json", "model"])
def test_unreadable_ledger_success_binds_key_without_another_payment(
    fresh_real_cluster: NodeTestCluster,
    monkeypatch: pytest.MonkeyPatch,
    answer_kind: str,
) -> None:
    cluster = fresh_real_cluster
    first, first_holds = _small_distinct_terms(cluster, monkeypatch, f"a-{answer_kind}")
    # Both owners' mandates are in place now, and a node takes each of them once.
    monkeypatch.setattr(cluster, "ensure_alex_provider_mandate", lambda: None)
    monkeypatch.setattr(cluster, "ensure_sam_buyer_mandate", lambda: None)
    second, second_holds = _small_distinct_terms(cluster, monkeypatch, f"b-{answer_kind}")
    engine = cluster.sam.engine
    first_body = _pay_body(first.term_cid, f"unreadable-pay-a-{answer_kind}")
    real_submit = engine.ledger.submit_ledger_op

    def apply_then_return_unreadable_answer(*args: Any, **kwargs: Any) -> Any:
        real_submit(*args, **kwargs)
        _unreadable_answer(answer_kind, LedgerOpResponse)

    with monkeypatch.context() as patch:
        patch.setattr(engine.ledger, "submit_ledger_op", apply_then_return_unreadable_answer)
        first_answer = engine.submit_draft(_caller(engine), first_body, idempotency_key="shared-payment-key")
    assert first_answer.stage is Stage.UNKNOWN
    assert first_answer.decision is Decision.INDETERMINATE

    real_lookup = engine.ledger.get_ledger_operation

    def lookup_then_return_unreadable_answer(*args: Any, **kwargs: Any) -> Any:
        real_lookup(*args, **kwargs)
        LedgerOperationStatusResponse.model_validate({})

    with monkeypatch.context() as patch:
        patch.setattr(engine.ledger, "get_ledger_operation", lookup_then_return_unreadable_answer)
        looked_up = cluster.sam.app_client.reconcile_operation(
            first_answer.operation_id, idempotency_key=f"unreadable-lookup-{answer_kind}"
        )
    assert looked_up.stage is Stage.UNKNOWN

    with monkeypatch.context() as patch:
        patch.setattr(engine.ledger, "submit_ledger_op", pytest.fail)
        repeated = engine.submit_draft(_caller(engine), first_body, idempotency_key="a-new-key-for-the-same-draft")
    assert repeated.stage is Stage.UNKNOWN
    assert repeated.operation_id == first_answer.operation_id

    with pytest.raises(ApiProblemError, match="reused with a different request body"):
        engine.submit_draft(
            _caller(engine),
            _pay_body(second.term_cid, f"unreadable-pay-b-{answer_kind}"),
            idempotency_key="shared-payment-key",
        )

    def hold_exists(hold_id: str) -> bool:
        try:
            cluster.ledger_client.get_ledger_hold(hold_id)
        except LedgerClientError as exc:
            assert exc.status_code == 404
            return False
        return True

    opened_payments = sum(
        all(hold_exists(hold_id) for hold_id in hold_ids)
        for hold_ids in (first_holds, second_holds)
    )
    assert opened_payments == 1


@pytest.mark.parametrize("answer_kind", ["json", "model"])
def test_unreadable_peer_success_is_unknown_and_retry_does_not_send(
    real_cluster: NodeTestCluster,
    monkeypatch: pytest.MonkeyPatch,
    answer_kind: str,
) -> None:
    real_cluster.ensure_alex_provider_mandate()
    real_cluster.ensure_sam_buyer_mandate()
    engine = real_cluster.sam.engine
    peer = engine.peer_client_for("alex")
    assert peer is not None
    body = _discover_body(f"unreadable-peer-{answer_kind}")
    real_post = peer.post_route_interest

    def apply_then_return_unreadable_answer(envelope: dict[str, Any]) -> Any:
        real_post(envelope)
        _unreadable_answer(answer_kind, BorderEnvelopeResponse)

    with monkeypatch.context() as patch:
        patch.setattr(peer, "post_route_interest", apply_then_return_unreadable_answer)
        first = engine.submit_draft(_caller(engine), body, idempotency_key="unreadable-peer-key")
    assert first.stage is Stage.UNKNOWN
    assert real_cluster.alex.engine.store.get_inbound_border_op(first.operation_id) is not None

    real_lookup = peer.get_border_operation

    def lookup_then_return_unreadable_answer(*args: Any, **kwargs: Any) -> Any:
        real_lookup(*args, **kwargs)
        BorderOperationStatusResponse.model_validate({})

    with monkeypatch.context() as patch:
        patch.setattr(peer, "get_border_operation", lookup_then_return_unreadable_answer)
        looked_up = real_cluster.sam.app_client.reconcile_operation(
            first.operation_id, idempotency_key=f"unreadable-peer-lookup-{answer_kind}"
        )
    assert looked_up.stage is Stage.UNKNOWN

    with monkeypatch.context() as patch:
        patch.setattr(peer, "post_route_interest", pytest.fail)
        repeated = engine.submit_draft(_caller(engine), body, idempotency_key="unreadable-peer-new-key")
    assert repeated.stage is Stage.UNKNOWN
    assert repeated.operation_id == first.operation_id

    with pytest.raises(ApiProblemError, match="reused with a different request body"):
        engine.submit_draft(
            _caller(engine),
            _discover_body(f"unreadable-peer-other-{answer_kind}"),
            idempotency_key="unreadable-peer-key",
        )


def test_dispatched_duplicate_parks_unknown_without_sending(
    tmp_path: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    store = NodeStore(tmp_path / "dispatched.sqlite3")
    try:
        engine = SimpleNamespace(
            store=store,
            node_id="sam-node",
            account_id="sam",
            check_idempotency=lambda *_args, **_kwargs: None,
            emit_event=lambda **_kwargs: None,
        )
        runner = GateRunner(engine)
        caller = CallerAuth(
            account_id="sam", node_id="sam-node", app_id="sam-app", capabilities=["draft"]
        )
        body = _discover_body("dispatched-duplicate")
        operation_id = begin_operation(runner._to_wire_draft(body, app_id=caller.app_id)).operation_id
        intent_digest = "s512:" + "1" * 128
        store.save_operation(
            {
                "operation_id": operation_id,
                "original_operation_id": operation_id,
                "proposal_id": body.proposal_id,
                "action_kind": body.action_kind.value,
                "decision": Decision.ALLOW.value,
                "sub_state": None,
                "reason_codes": [],
                "stage": Stage.DISPATCHED.value,
                "action_intent_digest": intent_digest,
                "term_cid": None,
                "exposure": [],
                "receipts": [],
                "approval": None,
                "signer_invoked": True,
                "reconciled": False,
                "bom_revision_digest": None,
                "budget_reservation": None,
                "dispatched_envelope": {
                    "type": "route.interest",
                    "payload": {},
                    "att": [{"ctx": {"policy_epoch": "1"}}],
                },
                "target_kind": "border_interest",
                "target_endpoint": "alex",
                "recorded_epoch": 0,
            }
        )
        sends: list[str] = []

        def dispatch(**kwargs: Any) -> Any:
            sends.append(kwargs["op_record"]["operation_id"])
            pytest.fail("a duplicate draft must not dispatch")

        monkeypatch.setattr(runner, "_dispatch_and_finalize", dispatch)
        response = runner.submit_draft(caller, body, idempotency_key="dispatched-duplicate")
        assert sends == []
        assert response.stage is Stage.UNKNOWN
        assert response.decision is Decision.INDETERMINATE
        assert response.sub_state is SubState.PENDING
        assert store.get_operation(operation_id)["stage"] == Stage.UNKNOWN.value
    finally:
        store.close()


def _ready_sealed_request(cluster: NodeTestCluster, suffix: str) -> SealedCreateRequest:
    pinned = _setup_accepted_terms(cluster, suffix=suffix)
    payment = cluster.sam.app_client.submit_draft(
        _pay_body(pinned.term_cid, f"sealed-pay-{suffix}"),
        idempotency_key=f"sealed-pay-{suffix}",
    )
    assert payment.stage is Stage.CONFIRMED
    return SealedCreateRequest(
        recipient_authority_id="sam",
        term_cid=pinned.term_cid,
        valid_not_before="0",
        valid_expires_at="168",
        plaintext=dict(ACT1_SEALED_PLAINTEXT),
    )


def test_unreadable_sealed_peer_success_is_unknown_and_cached(
    fresh_real_cluster: NodeTestCluster, monkeypatch: pytest.MonkeyPatch
) -> None:
    cluster = fresh_real_cluster
    body = _ready_sealed_request(cluster, "unreadable")
    engine = cluster.alex.engine
    peer = engine.peer_client_for("sam")
    assert peer is not None
    real_post = peer.post_spine_episode

    def apply_then_return_unreadable_answer(envelope: dict[str, Any]) -> Any:
        real_post(envelope)
        BorderEnvelopeResponse.model_validate({})

    with monkeypatch.context() as patch:
        patch.setattr(peer, "post_spine_episode", apply_then_return_unreadable_answer)
        answer = engine.create_sealed(_caller(engine), body, idempotency_key="sealed-unreadable")
    assert answer.stage is Stage.UNKNOWN
    assert engine.store.get_operation(answer.operation_id)["stage"] == Stage.UNKNOWN.value

    with monkeypatch.context() as patch:
        patch.setattr(peer, "post_spine_episode", pytest.fail)
        repeated = engine.create_sealed(_caller(engine), body, idempotency_key="sealed-unreadable")
    assert repeated.stage is Stage.UNKNOWN
    assert repeated.operation_id == answer.operation_id


def test_dispatched_sealed_retry_waits_for_redelivery(
    fresh_real_cluster: NodeTestCluster, monkeypatch: pytest.MonkeyPatch
) -> None:
    cluster = fresh_real_cluster
    body = _ready_sealed_request(cluster, "dispatched")
    engine = cluster.alex.engine
    peer = engine.peer_client_for("sam")
    assert peer is not None

    def stop_before_send(*_args: Any, **_kwargs: Any) -> Any:
        raise Crash

    with monkeypatch.context() as patch, pytest.raises(Crash):
        patch.setattr(peer, "post_spine_episode", stop_before_send)
        engine.create_sealed(_caller(engine), body, idempotency_key="sealed-dispatched")
    rows = [
        row for row in engine.store.list_operations()
        if row["action_kind"] == ActionKind.DELIVER_SEALED.value
    ]
    assert len(rows) == 1 and rows[0]["stage"] == Stage.DISPATCHED.value

    with monkeypatch.context() as patch:
        patch.setattr(peer, "post_spine_episode", pytest.fail)
        answer = engine.create_sealed(_caller(engine), body, idempotency_key="sealed-dispatched")
    assert answer.stage is Stage.UNKNOWN
    assert answer.operation_id == rows[0]["operation_id"]
    assert engine.store.get_operation(answer.operation_id)["stage"] == Stage.UNKNOWN.value


def test_provider_hold_retries_without_inventing_a_payer(
    fresh_real_cluster: NodeTestCluster, monkeypatch: pytest.MonkeyPatch
) -> None:
    cluster = fresh_real_cluster

    def unavailable(_hold_id: str) -> Any:
        raise TimeoutError("ledger unavailable")

    with monkeypatch.context() as patch:
        patch.setattr(cluster.alex.engine.ledger, "get_ledger_hold", unavailable)
        pinned = _setup_accepted_terms(cluster, suffix="unverified-payer")
    assert cluster.alex.engine.store.list_known_holds() == []

    assert cluster.alex.app_client.list_holds().holds == []
    payment = cluster.sam.app_client.submit_draft(
        _pay_body(pinned.term_cid, "pay-after-payer-read-recovers"),
        idempotency_key="pay-after-payer-read-recovers",
    )
    assert payment.stage is Stage.CONFIRMED

    holds = cluster.alex.app_client.list_holds().holds
    assert {hold.hold_id for hold in holds} == {"hold-act1-primary", "hold-act1-secondary"}
    rows = cluster.alex.engine.store.list_known_holds()
    assert {row["payer_account_id"] for row in rows} == {"sam"}


def test_a_poll_asks_about_a_limited_number_of_unpaid_terms() -> None:
    terms = [
        {"term_cid": f"term-{n:03}", "source_account_id": "alex", "terms": {"holds": [{"hold_id": f"hold-{n:03}"}]}}
        for n in range(100)
    ]
    terms.append({"term_cid": "foreign", "source_account_id": "sam", "terms": {"holds": [{"hold_id": "other"}]}})
    asked: list[str] = []
    engine = SimpleNamespace(
        account_id="alex",
        genesis=SimpleNamespace(ledger=SimpleNamespace(genesis_checkpoint_digest="sha256:0")),
        store=SimpleNamespace(
            list_pinned_terms=lambda: terms,
            get_known_hold=lambda hold_id: {} if hold_id == "hold-099" else None,
        ),
        border=SimpleNamespace(_record_provider_holds_for_terms=lambda cid, _payer, _epoch: asked.append(cid)),
    )
    tracker = StatusTracker(engine)  # type: ignore[arg-type]
    tracker._find_provider_holds(1)
    assert len(asked) == 2 * PROVIDER_TERMS_PER_POLL
    assert asked[0] == "term-098", "the newest unpaid terms come first"
    for _ in range(6):
        newest = len(asked)
        tracker._find_provider_holds(1)
        assert asked[newest] == "term-098"
        assert len(asked) - newest <= 2 * PROVIDER_TERMS_PER_POLL
    assert set(asked) == {f"term-{n:03}" for n in range(99)}, "every unpaid one gets its turn"


@pytest.mark.parametrize(("status", "refused"), [(400, True), (422, True), (408, False), (409, False), (429, False), (503, False)])
def test_an_answer_that_asks_for_another_try_is_no_refusal(status: int, refused: bool) -> None:
    assert _is_ledger_refusal(status) is refused


def test_a_step_right_after_the_payment_finds_the_hold_without_a_poll(fresh_real_cluster: NodeTestCluster) -> None:
    cluster = fresh_real_cluster
    pinned = _setup_accepted_terms(cluster, suffix="step-before-poll")
    store = cluster.alex.engine.store
    assert store.list_known_holds() == []
    cluster.alex.engine.border.find_provider_holds(pinned.term_cid)
    assert store.list_known_holds() == [], "nothing is paid yet"

    payment = cluster.sam.app_client.submit_draft(
        _pay_body(pinned.term_cid, "pay-before-any-poll"), idempotency_key="pay-before-any-poll"
    )
    assert payment.stage is Stage.CONFIRMED
    released = cluster.alex.app_client.submit_draft(
        DraftIntentRequest(
            proposal_id="release-before-any-poll",
            action_kind=ActionKind.HOLD_RELEASE,
            recipient_authority_id="sam",
            purpose="openstay:checkout",
            data_scope=["openstay:terms_summary"],
            proposed_params=DraftProposedParams(term_cid=pinned.term_cid),
            expires_at="200",
        ),
        idempotency_key="release-before-any-poll",
    )
    assert released.decision is Decision.ALLOW
    assert {row["payer_account_id"] for row in store.list_known_holds()} == {"sam"}


def test_only_the_account_that_got_the_offer_becomes_a_counterparty_by_accepting(
    fresh_real_cluster: NodeTestCluster,
) -> None:
    cluster = fresh_real_cluster
    engine = cluster.alex.engine
    pinned = _setup_accepted_terms(cluster, suffix="who-accepted")
    engine.emit_event(
        kind="notice.acceptance",
        operation_id="acceptance-from-a-stranger",
        term_cid=pinned.term_cid,
        verification={"verified": True, "sender_authority_id": "mallory", "policy_epoch": "1", "checkpoint_seq": None},
        payload={"term_cid": pinned.term_cid},
    )
    assert engine.store.list_known_holds() == [], "no payment yet"
    assert engine.border._is_verified_counterparty_for_terms(pinned.term_cid, "sam")
    assert not engine.border._is_verified_counterparty_for_terms(pinned.term_cid, "mallory")


def test_a_hold_under_terms_that_were_never_offered_to_the_payer_is_not_recorded(
    fresh_real_cluster: NodeTestCluster, monkeypatch: pytest.MonkeyPatch
) -> None:
    cluster = fresh_real_cluster
    engine = cluster.alex.engine
    pinned = _setup_accepted_terms(cluster, suffix="other-sale")
    payment = cluster.sam.app_client.submit_draft(
        _pay_body(pinned.term_cid, "pay-other-sale"), idempotency_key="pay-other-sale"
    )
    assert payment.stage is Stage.CONFIRMED
    with monkeypatch.context() as patch:
        patch.setattr(engine.store, "offer_was_sent_to", lambda _cid, _account: False)
        engine.border.find_provider_holds(pinned.term_cid)
        assert engine.store.list_known_holds() == []
    engine.border.find_provider_holds(pinned.term_cid)
    assert len(engine.store.list_known_holds()) == 2
    assert not engine.store.offer_was_sent_to(pinned.term_cid, "mallory")

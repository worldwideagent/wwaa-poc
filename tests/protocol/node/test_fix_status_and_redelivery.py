"""A status query sends nothing. Sending the stored bytes again is a separate, explicit request."""

from __future__ import annotations

from json import loads
from typing import Any

import httpx
import pytest
from wwaa_core.actions import ActionKind
from wwaa_core.errors import Decision, ReasonCode, Stage
from wwaa_services.agent_node.api_contract import (
    CallerAuth,
    DraftDecisionResponse,
    DraftIntentRequest,
    DraftProposedParams,
    OperationResponse,
    RedeliverRequest,
)
from wwaa_services.agent_node.border_contract import BorderClient
from wwaa_services.agent_node.runtime.status import StatusUnavailableError
from wwaa_services.agent_node.store.db import NodeStore
from wwaa_services.ledger_node.contract import LedgerOpResponse

from tests.protocol.node.conftest import LocalApiError, NodeTestCluster
from tests.protocol.node.test_m2_promotion import _publish
from tests.protocol.node.test_r10_operation_status_scope import _setup_terms_and_accept

_POSTS = ("post_route_interest", "post_quotes", "post_consultations", "post_spine_episode")


def _offline(*_args: Any, **_kwargs: Any) -> Any:
    raise httpx.ConnectError("fixture target is offline")


def _redeliver(
    cluster: NodeTestCluster, operation: DraftDecisionResponse | OperationResponse, *, key: str, **changes: Any
) -> OperationResponse:
    body = {"intent_digest": operation.action_intent_digest, "confirm_execute": True, **changes}
    return OperationResponse.model_validate(
        cluster.sam.app_client._req(
            "POST", f"/agent/v1/operations/{operation.operation_id}/redeliver", json_body=body, idempotency_key=key,
        )
    )


def _undelivered_discover(cluster: NodeTestCluster, monkeypatch: pytest.MonkeyPatch, pid: str) -> DraftDecisionResponse:
    """Sam signs a request, and the only copy is lost before it reaches Alex."""
    cluster.ensure_alex_provider_mandate()
    cluster.ensure_sam_buyer_mandate()
    with monkeypatch.context() as patch:
        patch.setattr(BorderClient, "post_route_interest", _offline)
        lost = cluster.sam.app_client.submit_draft(
            DraftIntentRequest(
                proposal_id=pid, action_kind=ActionKind.DISCOVER, recipient_authority_id="alex",
                purpose="openstay:discover", data_scope=["openstay:region_coarse"],
                proposed_params=DraftProposedParams(), expires_at="200",
            ),
            idempotency_key=pid,
        )
    assert lost.stage is Stage.UNKNOWN
    return lost


def test_the_digest_in_the_answer_is_the_one_that_a_redelivery_needs(
    fresh_real_cluster: NodeTestCluster, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A draft that was stored without a decision names the intent that is signed later, not the first one."""
    cluster = fresh_real_cluster
    cluster.ensure_alex_provider_mandate()
    cluster.ensure_sam_buyer_mandate()

    def no_status(*_args: Any, **_kwargs: Any) -> Any:
        raise StatusUnavailableError("fixture ledger gives no status")

    draft = DraftIntentRequest(
        proposal_id="digest-of-the-signed", action_kind=ActionKind.DISCOVER, recipient_authority_id="alex",
        purpose="openstay:discover", data_scope=["openstay:region_coarse"],
        proposed_params=DraftProposedParams(), expires_at="200",
    )
    with monkeypatch.context() as patch:
        patch.setattr(cluster.sam.engine.status, "get_account_status", no_status)
        undecided = cluster.sam.app_client.submit_draft(draft, idempotency_key="digest-1")
    assert (undecided.decision, undecided.stage) == (Decision.INDETERMINATE, Stage.DRAFT)
    with monkeypatch.context() as patch:
        patch.setattr(BorderClient, "post_route_interest", _offline)
        lost = cluster.sam.app_client.submit_draft(draft, idempotency_key="digest-2")
    assert (lost.stage, lost.operation_id) == (Stage.UNKNOWN, undecided.operation_id)
    assert lost.action_intent_digest != undecided.action_intent_digest

    stored = cluster.sam.engine.store.get_operation(lost.operation_id)
    assert stored is not None and stored["action_intent_digest"] == lost.action_intent_digest
    assert _redeliver(cluster, lost, key="digest-3").stage is Stage.CONFIRMED


def _undelivered_payment(cluster: NodeTestCluster, monkeypatch: pytest.MonkeyPatch, pid: str) -> DraftDecisionResponse:
    term_cid = _setup_terms_and_accept(cluster, suffix=pid)
    with monkeypatch.context() as patch:
        patch.setattr(cluster.sam.engine.ledger, "submit_ledger_op", _offline)
        lost = cluster.sam.app_client.submit_draft(
            DraftIntentRequest(
                proposal_id=pid, action_kind=ActionKind.PAY_HOLD, recipient_authority_id="alex",
                purpose="openstay:book", data_scope=["openstay:terms_summary"],
                proposed_params=DraftProposedParams(term_cid=term_cid), expires_at="200",
            ),
            idempotency_key=pid,
        )
    assert lost.stage is Stage.UNKNOWN
    return lost


def test_status_query_sends_nothing_for_any_action(cluster: NodeTestCluster, monkeypatch) -> None:
    lost = _undelivered_discover(cluster, monkeypatch, "status-only")
    store = cluster.sam.engine.store
    saved = store.get_operation(lost.operation_id)
    sent: list[str] = []

    def record(name: str) -> Any:
        def call(*_args: Any, **_kwargs: Any) -> Any:
            sent.append(name)
            raise httpx.ReadTimeout("fixture reply lost")
        return call

    def lookup_fails(*_args: Any, **_kwargs: Any) -> Any:
        raise httpx.ReadTimeout("fixture lookup lost")

    monkeypatch.setattr(cluster.sam.engine.ledger, "submit_ledger_op", record("ledger"))
    monkeypatch.setattr(cluster.sam.engine.ledger, "get_ledger_operation", lookup_fails)
    for name in _POSTS:
        monkeypatch.setattr(BorderClient, name, record(name))
    monkeypatch.setattr(BorderClient, "get_border_operation", lookup_fails)

    targets = ("ledger", "border_interest", "border_quotes", "border_spine", "border_consultations")
    for index, kind in enumerate(ActionKind):
        for target in targets:
            op_id = f"op-{index}-{target.replace('_', '-')}"
            store.save_operation({
                **saved, "operation_id": op_id, "original_operation_id": op_id,
                "action_kind": kind.value, "target_kind": target,
            })
            answer = cluster.sam.app_client.reconcile_operation(op_id, idempotency_key="status-" + op_id)
            assert answer.stage is Stage.UNKNOWN
    assert sent == []


def test_lost_request_executes_only_after_explicit_redelivery(cluster: NodeTestCluster, monkeypatch) -> None:
    lost = _undelivered_discover(cluster, monkeypatch, "redeliver-peer")
    signed = cluster.sam.delegate_sign_count()

    asked = cluster.sam.app_client.reconcile_operation(lost.operation_id, idempotency_key="ask")
    assert asked.stage is Stage.UNKNOWN
    assert cluster.alex.engine.store.get_inbound_border_op(lost.operation_id) is None

    done = _redeliver(cluster, lost, key="send-again")
    assert done.stage is Stage.CONFIRMED
    assert done.decision is Decision.ALLOW
    assert done.operation_id == lost.operation_id
    assert cluster.alex.engine.store.get_inbound_border_op(lost.operation_id) is not None
    assert cluster.sam.delegate_sign_count() == signed
    history = [row["event_name"] for row in cluster.sam.engine.store.get_operation_history(lost.operation_id)]
    assert history[-2:] == ["REDISPATCH", "CONFIRM"]


@pytest.mark.parametrize("lookup_works", [True, False])
def test_redelivered_payment_is_applied_once(cluster: NodeTestCluster, monkeypatch, lookup_works: bool) -> None:
    lost = _undelivered_payment(cluster, monkeypatch, "redeliver-pay")
    ledger = cluster.sam.engine.ledger
    remaining = cluster.sam.app_client.get_principal().budgets[0].remaining_amount
    submit = ledger.submit_ledger_op

    def apply_then_lose_reply(*args: Any, **kwargs: Any) -> Any:
        submit(*args, **kwargs)
        raise httpx.ReadTimeout("fixture reply lost")

    with monkeypatch.context() as patch:
        patch.setattr(ledger, "submit_ledger_op", apply_then_lose_reply)
        unsure = _redeliver(cluster, lost, key="pay-again-1")
    assert unsure.stage is Stage.UNKNOWN
    assert unsure.exposure and unsure.decision is Decision.INDETERMINATE
    applied = len(cluster.ledger_backend._all_txs)

    with monkeypatch.context() as patch:
        # Either the recorded result is found before sending, or the ledger recognises the operation id.
        patch.setattr(ledger, "submit_ledger_op" if lookup_works else "get_ledger_operation", _offline)
        paid = _redeliver(cluster, lost, key="pay-again-2")
    assert paid.stage is Stage.CONFIRMED
    assert len(cluster.ledger_backend._all_txs) == applied
    assert cluster.sam.app_client.get_principal().budgets[0].remaining_amount == remaining


@pytest.mark.parametrize(
    ("changes", "status"),
    [
        ({"intent_digest": "s512:" + "0" * 128}, 409),
        ({"confirm_execute": False}, 400),
        ({"confirm_execute": None}, 400),
    ],
)
def test_redelivery_needs_the_original_intent_and_consent(
    cluster: NodeTestCluster, monkeypatch, changes: dict[str, Any], status: int
) -> None:
    lost = _undelivered_discover(cluster, monkeypatch, "redeliver-consent")
    with pytest.raises(LocalApiError) as refused:
        _redeliver(cluster, lost, key="no-consent", **changes)
    assert refused.value.status_code == status
    assert cluster.alex.engine.store.get_inbound_border_op(lost.operation_id) is None


def test_redelivery_stops_after_authority_ends(cluster: NodeTestCluster, monkeypatch) -> None:
    lost = _undelivered_discover(cluster, monkeypatch, "redeliver-authority")
    store = cluster.sam.engine.store

    def refused_with(reason: ReasonCode, key: str) -> None:
        with pytest.raises(LocalApiError) as refused:
            _redeliver(cluster, lost, key=key)
        assert refused.value.status_code == 409
        assert refused.value.body["reason_codes"] == [reason.value]
        assert refused.value.body["operation_id"] == lost.operation_id
        assert store.get_operation(lost.operation_id)["stage"] == Stage.UNKNOWN.value
        assert cluster.alex.engine.store.get_inbound_border_op(lost.operation_id) is None

    with monkeypatch.context() as patch:
        patch.setattr(store, "list_mandates", lambda **_kwargs: [])
        refused_with(ReasonCode.MANDATE_EXPIRED, "no-mandate")
    cluster.advance_clock(200)
    refused_with(ReasonCode.VALIDITY_EXPIRED, "expired")


def test_payment_from_another_node_is_never_sent_again(cluster: NodeTestCluster, monkeypatch) -> None:
    lost = _undelivered_payment(cluster, monkeypatch, "redeliver-moved")
    cluster.sam.engine.store.set_meta("transferred_operation", lost.operation_id)
    monkeypatch.setattr(cluster.sam.engine.ledger, "submit_ledger_op", pytest.fail)
    with pytest.raises(LocalApiError) as refused:
        _redeliver(cluster, lost, key="moved")
    assert refused.value.status_code == 409


def test_finished_operation_is_returned_without_sending(cluster: NodeTestCluster, monkeypatch) -> None:
    lost = _undelivered_discover(cluster, monkeypatch, "redeliver-finished")
    assert _redeliver(cluster, lost, key="first").stage is Stage.CONFIRMED
    monkeypatch.setattr(BorderClient, "post_route_interest", pytest.fail)
    assert _redeliver(cluster, lost, key="second").stage is Stage.CONFIRMED


def test_a_crash_while_sending_again_loses_nothing(cluster: NodeTestCluster, monkeypatch) -> None:
    lost = _undelivered_payment(cluster, monkeypatch, "redeliver-crash")
    engine = cluster.sam.engine
    submit = engine.ledger.submit_ledger_op

    class Crash(BaseException):
        """Stands for the end of the process: no handler may turn it into an answer."""

    def apply_then_crash(*args: Any, **kwargs: Any) -> Any:
        submit(*args, **kwargs)
        raise Crash

    caller = CallerAuth(account_id="sam", node_id="sam-node", app_id="crash-test", capabilities=["draft"])
    body = RedeliverRequest(intent_digest=lost.action_intent_digest, confirm_execute=True)
    with monkeypatch.context() as patch:
        patch.setattr(engine.ledger, "submit_ledger_op", apply_then_crash)
        with pytest.raises(Crash):
            engine.redeliver_operation(caller, lost.operation_id, body, idempotency_key="crash")
    row = engine.store.get_operation(lost.operation_id)
    assert row["stage"] == Stage.UNKNOWN.value
    assert row["budget_reservation"]

    applied = len(cluster.ledger_backend._all_txs)
    paid = engine.redeliver_operation(caller, lost.operation_id, body, idempotency_key="crash")
    assert paid.stage is Stage.CONFIRMED
    assert len(cluster.ledger_backend._all_txs) == applied


def test_a_rejected_redelivery_frees_the_reservation_once(cluster: NodeTestCluster, monkeypatch) -> None:
    lost = _undelivered_payment(cluster, monkeypatch, "redeliver-reject")
    held = cluster.sam.app_client.get_principal().budgets[0].remaining_amount
    ledger = cluster.sam.engine.ledger

    def rejects(body: Any, **_kwargs: Any) -> LedgerOpResponse:
        return LedgerOpResponse(
            operation_id=body.operation_id, status="REJECTED",
            reason_codes=[ReasonCode.BUDGET_EXCEEDED], replayed=False,
        )

    monkeypatch.setattr(ledger, "submit_ledger_op", rejects)
    denied = _redeliver(cluster, lost, key="reject-1")
    assert denied.stage is Stage.DENIED
    assert denied.reason_codes == [ReasonCode.BUDGET_EXCEEDED]
    freed = cluster.sam.app_client.get_principal().budgets[0].remaining_amount
    assert int(freed) > int(held)
    assert _redeliver(cluster, lost, key="reject-2").stage is Stage.DENIED
    assert cluster.sam.app_client.get_principal().budgets[0].remaining_amount == freed


@pytest.mark.parametrize("envelope", [None, {"type": "vouch.instruction", "payload": {}, "att": []}])
def test_an_operation_without_signed_bytes_is_refused_with_a_reason(
    cluster: NodeTestCluster, monkeypatch, envelope: dict[str, Any] | None
) -> None:
    """The node settles a hold with the evidence of both parties, so that row carries no signature."""
    lost = _undelivered_discover(cluster, monkeypatch, "redeliver-unsigned")
    store = cluster.sam.engine.store
    unsigned = {
        **store.get_operation(lost.operation_id), "operation_id": "op-unsigned", "target_kind": "ledger",
        "original_operation_id": "op-unsigned", "dispatched_envelope": envelope,
    }
    store.save_operation(unsigned)
    monkeypatch.setattr(cluster.sam.engine.ledger, "submit_ledger_op", pytest.fail)
    with pytest.raises(LocalApiError) as refused:
        _redeliver(cluster, cluster.sam.app_client.get_operation("op-unsigned"), key="unsigned")
    assert refused.value.status_code == 409
    assert "no signed bytes" in refused.value.body["detail"]
    assert store.get_operation("op-unsigned")["stage"] == Stage.UNKNOWN.value


def test_a_ledger_registration_is_not_kept_as_the_offer(fresh_real_cluster: NodeTestCluster, monkeypatch) -> None:
    """The node answers an interest request with the kept offer, so it must be a signed advert."""
    kept: list[str] = []
    set_meta = NodeStore.set_meta

    def record(self: NodeStore, key: str, value: str) -> None:
        if key == "latest_signed_advert_envelope":
            kept.append(loads(value)["type"])
        set_meta(self, key, value)

    monkeypatch.setattr(NodeStore, "set_meta", record)
    _publish(fresh_real_cluster)
    assert kept == ["route.advert"]

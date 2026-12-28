"""The answer, the stored operation and the signer's own log name one and the same evaluation."""

from __future__ import annotations

import json
import threading
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace
from typing import Any

import httpx
import pytest
from wwaa_core.errors import Decision, ReasonCode, Stage
from wwaa_services.agent_node.api_contract import CallerAuth, DraftIntentRequest

from tests.protocol.node.conftest import LocalApiError, NodeHandle, NodeTestCluster, SignerHandle
from tests.protocol.node.test_ask_the_owner import HIGHEST, PRINCIPAL, Dispute, crash_before_signing
from tests.protocol.node.test_audit_after_a_stop import _stop_before_signing
from tests.protocol.node.test_fix_status_and_redelivery import _offline, _redeliver
from tests.protocol.node.test_r5_ruling19_events_spine import _setup_open_act1_holds

WAIT_S = 30.0


def _caller(name: str) -> CallerAuth:
    return CallerAuth(account_id=name, node_id=f"{name}-node", app_id=f"{name}-app", capabilities=["draft"])


def _names_what_was_signed(node: NodeHandle, signer: SignerHandle, operation_id: str) -> dict[str, Any]:
    """The stored digest and epoch belong to the stored envelope, by the signer's own log."""
    row = node.engine.store.get_operation(operation_id)
    assert row is not None and row["dispatched_envelope"] is not None
    ctx = row["dispatched_envelope"]["att"][0]["ctx"]
    entries = [json.loads(line) for line in (signer.keys_dir / "audit.jsonl").read_text().splitlines()]
    signed = {
        (e["payload_digest"], e["action_intent_digest"])
        for e in entries if e["result"] == "SIGNED" and e["op"] == "SIGN_WWAP_ENVELOPE"
    }
    assert (ctx["payload_digest"], row["action_intent_digest"]) in signed
    assert row["recorded_epoch"] == int(ctx["validity_and_fence"]["not_before"])
    return row


def _claim(cluster: NodeTestCluster) -> DraftIntentRequest:
    """Sam's claim names the epoch at which it is made, so each evaluation has its own digest."""
    dispute = Dispute.__new__(Dispute)
    dispute.cluster, dispute.count = cluster, 0
    dispute.term_cid = _setup_open_act1_holds(cluster, suffix="digest").term_cid
    dispute.limit(cluster.sam, PRINCIPAL)
    return dispute.body(cluster.sam, "claim", in_reply_to=None)


@pytest.mark.parametrize("keys", [("claim", "claim"), ("claim-1", "claim-2")], ids=["same-key", "other-key"])
def test_two_requests_at_once_name_the_digest_that_was_sent(
    fresh_real_cluster: NodeTestCluster, monkeypatch: pytest.MonkeyPatch, keys: tuple[str, str]
) -> None:
    """The app sends its claim again while the first request waits for the signer. The ledger's answer is lost."""
    cluster = fresh_real_cluster
    draft, sam = _claim(cluster), cluster.sam
    real_sign = sam.engine.signer.sign_gated_send
    at_signer, slow_go, sending, fast_go = (threading.Event() for _ in range(4))
    signs: list[Any] = []
    sent: list[Any] = []

    def sign(evaluation: Any, **kwargs: Any) -> Any:
        signs.append(evaluation.decision_record["action_intent_digest"])
        if len(signs) == 1:
            at_signer.set()
            assert slow_go.wait(WAIT_S)
        return real_sign(evaluation, **kwargs)

    def lose(body: Any, **_kwargs: Any) -> Any:
        sent.append(body.envelope)
        sending.set()
        assert fast_go.wait(WAIT_S)
        raise httpx.ConnectError("fixture ledger is gone")

    with monkeypatch.context() as patch, ThreadPoolExecutor(max_workers=2) as pool:
        patch.setattr(sam.engine.signer, "sign_gated_send", sign)
        patch.setattr(sam.engine.ledger, "submit_ledger_op", lose)
        try:
            slow = pool.submit(sam.app_client.submit_draft, draft, idempotency_key=keys[0])
            assert at_signer.wait(WAIT_S)
            cluster.advance_clock(1)
            fast = pool.submit(sam.app_client.submit_draft, draft, idempotency_key=keys[1])
            assert sending.wait(WAIT_S)
            slow_go.set()
            slower = slow.result(timeout=WAIT_S)
            fast_go.set()
            faster = fast.result(timeout=WAIT_S)
        finally:
            slow_go.set()
            fast_go.set()
    assert len(set(signs)) == 2 and faster.stage is Stage.UNKNOWN
    row = _names_what_was_signed(sam, cluster.sam_signer, faster.operation_id)
    assert sent == [row["dispatched_envelope"]]
    assert slower.action_intent_digest == faster.action_intent_digest == row["action_intent_digest"] == signs[1]
    assert _redeliver(cluster, slower, key="slow-again").stage is Stage.CONFIRMED


def test_a_redelivery_with_the_digest_from_before_the_stop_sends_nothing(
    fresh_real_cluster: NodeTestCluster, monkeypatch: pytest.MonkeyPatch
) -> None:
    cluster = fresh_real_cluster
    draft, engine = _claim(cluster), cluster.sam.engine
    left = _stop_before_signing(
        cluster.sam, lambda: engine.gate_runner.submit_draft(_caller("sam"), draft, idempotency_key="claim")
    )
    cluster.advance_clock(1)
    sam = cluster.restart_node("sam")
    with monkeypatch.context() as patch:
        patch.setattr(sam.engine.ledger, "submit_ledger_op", _offline)
        lost = sam.app_client.submit_draft(draft, idempotency_key="claim")
    assert lost.stage is Stage.UNKNOWN and lost.action_intent_digest != left["action_intent_digest"]
    row = _names_what_was_signed(sam, cluster.sam_signer, lost.operation_id)
    assert row["action_intent_digest"] == lost.action_intent_digest

    sent: list[Any] = []
    real_submit = sam.engine.ledger.submit_ledger_op
    monkeypatch.setattr(
        sam.engine.ledger, "submit_ledger_op", lambda body, **kw: (sent.append(body), real_submit(body, **kw))[1]
    )
    with pytest.raises(LocalApiError):
        _redeliver(cluster, lost, key="old", intent_digest=left["action_intent_digest"])
    assert sent == []
    # Another start changes neither digest nor epoch.
    sam = cluster.restart_node("sam")
    assert _names_what_was_signed(sam, cluster.sam_signer, lost.operation_id)["recorded_epoch"] == row["recorded_epoch"]
    assert _redeliver(cluster, lost, key="new").stage is Stage.CONFIRMED
    assert _names_what_was_signed(sam, cluster.sam_signer, lost.operation_id)["action_intent_digest"] == (
        lost.action_intent_digest
    )


def test_an_approved_fault_after_a_stop_names_what_the_owner_approved(
    fresh_real_cluster: NodeTestCluster, monkeypatch: pytest.MonkeyPatch
) -> None:
    dispute = Dispute(fresh_real_cluster)
    cluster = dispute.cluster
    dispute.limit(cluster.alex, HIGHEST - 1)
    told = dispute.propose()
    asked = dispute.accept(told)
    request = asked.approval.approval_request_digest
    cluster.approve_via_owner_console(cluster.alex, request)
    crash_before_signing(dispute, monkeypatch, told, "accept")
    cluster.advance_clock(1)
    done = dispute.accept(told)
    assert (done.decision, done.stage) == (Decision.ALLOW, Stage.CONFIRMED), done.reason_codes
    row = _names_what_was_signed(cluster.alex, cluster.alex_signer, done.operation_id)
    assert row["action_intent_digest"] == done.action_intent_digest == request
    assert row["approval"]["approval_request_digest"] == request


def test_a_refusal_by_the_signer_after_a_stop_names_the_refused_evaluation(
    fresh_real_cluster: NodeTestCluster, monkeypatch: pytest.MonkeyPatch
) -> None:
    cluster = fresh_real_cluster
    draft, engine = _claim(cluster), cluster.sam.engine
    left = _stop_before_signing(
        cluster.sam, lambda: engine.gate_runner.submit_draft(_caller("sam"), draft, idempotency_key="claim")
    )
    cluster.advance_clock(1)
    sam = cluster.restart_node("sam")
    seen: list[Any] = []

    def refuse(evaluation: Any, **_kwargs: Any) -> Any:
        seen.append(evaluation.decision_record["action_intent_digest"])
        return SimpleNamespace(ok=False, signature=None, key_id=None, code=ReasonCode.GRANT_RESTRICTED)

    with monkeypatch.context() as patch:
        patch.setattr(sam.engine.signer, "sign_gated_send", refuse)
        denied = sam.app_client.submit_draft(draft, idempotency_key="claim")
    row = sam.engine.store.get_operation(denied.operation_id)
    assert denied.stage is Stage.DENIED and seen == [denied.action_intent_digest]
    assert row["action_intent_digest"] == denied.action_intent_digest != left["action_intent_digest"]
    again = sam.app_client.submit_draft(draft, idempotency_key="other")
    assert (again.stage, again.action_intent_digest) == (Stage.DENIED, denied.action_intent_digest)

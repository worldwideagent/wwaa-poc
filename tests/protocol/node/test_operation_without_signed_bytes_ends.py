"""An operation that was stored and never signed must end. One with signed bytes must never end that way.

A node stores an operation as RESERVED, asks the signer, and stores the signed bytes. If it stops in
between, only the same draft could finish the operation. Before, it was RESERVED for ever if that draft
never came again: it used up a part of the owner's limit, and the account could not be exported.
"""

from __future__ import annotations

import sqlite3
import threading
import time
from collections.abc import Callable, Iterator
from concurrent.futures import Future, ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest
from wwaa_core.actions import ActionKind
from wwaa_core.dst import FIXTURE_ASSET_ID
from wwaa_core.errors import Decision, ReasonCode, Stage, SubState
from wwaa_core.types.signing import SignerResult
from wwaa_services.agent_node.api_contract import (
    ApiProblemError,
    AppSchemaRegisterRequest,
    AppTermsObject,
    AssetLimitView,
    DraftIntentRequest,
    MandateRequestInput,
    ProtocolTermsInput,
    SealedCreateRequest,
    TermsDraftRequest,
)
from wwaa_services.agent_node.store import NodeStore
from wwaa_services.isolated_signer.client import SignerCallResult
from wwaa_services.ledger_node.contract import LedgerClientError

from tests.protocol.node.conftest import NodeHandle, NodeTestCluster
from tests.protocol.node.test_ask_the_owner import HIGHEST, PRINCIPAL, Dispute
from tests.protocol.node.test_key_change import Moving
from tests.protocol.node.test_one_statement_for_one_observation import (
    _discover_draft,
    _stop_after_dispatched_commit,
)
from tests.protocol.node.test_operation_events import _caller, _op_events, _pay_draft
from tests.protocol.node.test_r5_ruling19_events_spine import _setup_open_act1_holds
from tests.protocol.node.test_r12_events_and_signals import _setup_accepted_terms
from tests.protocol.node.test_statement_of_the_other_party import JOIN_TIMEOUT_S, Crash, _stop_before_signing
from tests.stubnode.act1 import ACT1_DEFAULT_APP_TERMS, ACT1_SEALED_PLAINTEXT

EXPIRY = 20
REFUSED = SignerCallResult(
    req_id="refused", result=SignerResult.REFUSED, code=ReasonCode.POLICY_EPOCH_SUPERSEDED,
    key_id=None, signature=None, audit_seq=0, shared_secret=None, public_key=None,
)


def _until(draft: DraftIntentRequest, epoch: int = EXPIRY) -> DraftIntentRequest:
    return draft.model_copy(update={"expires_at": str(epoch)})


def _operation(node: NodeHandle, proposal_id: str) -> dict[str, Any]:
    [row] = [op for op in node.engine.store.list_operations(limit=200) if op["proposal_id"] == proposal_id]
    return row


def _reserved_by(node: NodeHandle) -> list[str]:
    """Return the operations that hold a part of the owner's limit."""
    held = node.engine.store.load_budget_ledger(node.account_id).reservations
    return [reservation.operation_id for _, reservation in held]


def _remaining(node: NodeHandle) -> int:
    return int(node.app_client.get_principal().budgets[0].remaining_amount)


def _forget_the_expiry(node: NodeHandle, operation_id: str) -> None:
    """Make the row what an earlier version has left."""
    with node.engine.store.write_tx():
        node.engine.store._conn.execute(
            "UPDATE operations SET draft_expires_at = NULL WHERE operation_id = ?", (operation_id,)
        )


def _assert_ended(node: NodeHandle, operation_id: str, reason: ReasonCode) -> dict[str, Any]:
    """Ended once, with nothing reserved. The history is one chain and the owner's apps were told once."""
    store = node.engine.store
    row = store.get_operation(operation_id)
    assert row is not None
    assert (row["stage"], row["decision"], row["reason_codes"]) == ("DENIED", "DENY", [reason.value])
    assert row["dispatched_envelope"] is None and row["budget_reservation"] is None and row["exposure"] == []
    assert operation_id not in _reserved_by(node)
    history = store.get_operation_history(operation_id)
    assert [entry["to_stage"] for entry in history].count("DENIED") == 1
    assert all(a["to_stage"] == b["from_stage"] for a, b in zip(history, history[1:], strict=False))
    [event] = _op_events(node.engine, operation_id)
    assert (event["payload"]["stage"], event["payload"]["decision"]) == ("DENIED", "DENY")
    return row


def _assert_unknown_to_the_ledger(cluster: NodeTestCluster, operation_id: str) -> None:
    with pytest.raises(LedgerClientError) as missing:
        cluster.ledger_client.get_ledger_operation(operation_id, account_id="sam")
    assert missing.value.status_code == 404


@contextmanager
def _waiting_for_the_signer(
    node: NodeHandle, monkeypatch: pytest.MonkeyPatch, request: Callable[[], Any], *, refuses: bool = False
) -> Iterator[Future[Any]]:
    """Run the request in another thread. Its first call of the signer waits until the block ends."""
    in_signer, go_on = threading.Event(), threading.Event()
    real_sign = node.engine.signer.sign_gated_send

    def wait_once(evaluation: Any, **kwargs: Any) -> Any:
        if in_signer.is_set():
            return real_sign(evaluation, **kwargs)
        in_signer.set()
        if not go_on.wait(JOIN_TIMEOUT_S):
            raise TimeoutError("the signer was not released")
        return REFUSED if refuses else real_sign(evaluation, **kwargs)

    with monkeypatch.context() as patch, ThreadPoolExecutor(max_workers=1) as pool:
        patch.setattr(node.engine.signer, "sign_gated_send", wait_once)
        answer = pool.submit(request)
        try:
            assert in_signer.wait(JOIN_TIMEOUT_S), "the request did not reach the signer"
            yield answer
        finally:
            go_on.set()


def test_before_the_expiry_the_same_draft_still_completes(
    fresh_real_cluster: NodeTestCluster, monkeypatch: pytest.MonkeyPatch
) -> None:
    cluster = fresh_real_cluster
    draft = _until(_pay_draft(_setup_accepted_terms(cluster, suffix="early").term_cid, "early"))
    signed_before = cluster.sam.delegate_sign_count()
    _stop_before_signing(cluster.sam, draft, "early", monkeypatch)
    left = _operation(cluster.sam, "early")
    assert left["stage"] == "RESERVED" and left["budget_reservation"] is not None

    sam = cluster.restart_node("sam")
    cluster.advance_clock(EXPIRY - 1)
    assert sam.engine.store.get_operation(left["operation_id"]) == left
    assert _op_events(sam.engine, left["operation_id"]) == []

    done = sam.app_client.submit_draft(draft, idempotency_key="early")
    assert (done.operation_id, done.stage) == (left["operation_id"], Stage.CONFIRMED)
    assert sam.delegate_sign_count() == signed_before + 1


def test_a_poll_ends_an_expired_operation_once(
    fresh_real_cluster: NodeTestCluster, monkeypatch: pytest.MonkeyPatch
) -> None:
    cluster = fresh_real_cluster
    draft = _until(_pay_draft(_setup_accepted_terms(cluster, suffix="late").term_cid, "late"))
    whole, signed_before = _remaining(cluster.sam), cluster.sam.delegate_sign_count()
    _stop_before_signing(cluster.sam, draft, "late", monkeypatch)
    operation_id = _operation(cluster.sam, "late")["operation_id"]

    sam = cluster.restart_node("sam")
    assert _remaining(sam) < whole
    cluster.advance_clock(EXPIRY)
    ended = _assert_ended(sam, operation_id, ReasonCode.MANDATE_EXPIRED)
    assert _remaining(sam) == whole

    # Nothing changes any more: not with a second poll, a second start or the same draft.
    sam.engine.status.sync_holds_and_clock()
    sam = cluster.restart_node("sam")
    sam.engine.status.sync_holds_and_clock()
    for key in ("late", "late-other-key"):
        answer = sam.app_client.submit_draft(draft, idempotency_key=key)
        assert (answer.operation_id, answer.stage) == (operation_id, Stage.DENIED)
        assert (answer.decision, answer.reason_codes) == (Decision.DENY, [ReasonCode.MANDATE_EXPIRED])
    assert _assert_ended(sam, operation_id, ReasonCode.MANDATE_EXPIRED) == ended
    assert sam.delegate_sign_count() == signed_before


def test_signed_bytes_are_never_ended(fresh_real_cluster: NodeTestCluster, monkeypatch: pytest.MonkeyPatch) -> None:
    """The bytes may be on their way, whatever the clock says."""
    cluster = fresh_real_cluster
    draft = _until(_pay_draft(_setup_accepted_terms(cluster, suffix="signed").term_cid, "signed"))
    with monkeypatch.context() as patch, pytest.raises(Crash):
        _stop_after_dispatched_commit(cluster.sam, "signed", patch)
        cluster.sam.engine.submit_draft(_caller(cluster.sam.engine), draft, idempotency_key="signed")

    sent = _operation(cluster.sam, "signed")
    for stage in (Stage.DISPATCHED, Stage.UNKNOWN):
        before = _operation(cluster.sam, "signed")
        assert before["stage"] == stage.value and before["dispatched_envelope"] is not None
        cluster.advance_clock(EXPIRY)
        cluster.sam.engine.gate_runner.end_unsent_operations(EXPIRY, every=ReasonCode.WRITER_FENCED)
        assert _operation(cluster.sam, "signed") == before
        assert _op_events(cluster.sam.engine, sent["operation_id"]) == []
        assert _reserved_by(cluster.sam) == [sent["operation_id"]]
        cluster.restart_node("sam")


def test_bytes_that_are_signed_after_the_list_was_read_are_not_ended(
    fresh_real_cluster: NodeTestCluster, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A request at work stores its signed bytes between the look at the list and the end of the operation."""
    cluster, sam = fresh_real_cluster, fresh_real_cluster.sam
    draft = _until(_pay_draft(_setup_accepted_terms(cluster, suffix="list").term_cid, "list"))
    _stop_before_signing(sam, draft, "list", monkeypatch)
    real_list = sam.engine.store.reserved_operations_without_envelope

    def read_then_sign() -> list[dict[str, Any]]:
        listed = real_list()
        assert len(listed) == 1
        with monkeypatch.context() as patch, pytest.raises(Crash):
            _stop_after_dispatched_commit(sam, "list", patch)
            sam.engine.submit_draft(_caller(sam.engine), draft, idempotency_key="list")
        return listed

    with monkeypatch.context() as patch:
        patch.setattr(sam.engine.store, "reserved_operations_without_envelope", read_then_sign)
        sam.engine.gate_runner.end_unsent_operations(0, every=ReasonCode.WRITER_FENCED)
    signed = _operation(sam, "list")
    assert signed["stage"] == "DISPATCHED" and signed["dispatched_envelope"] is not None
    assert _reserved_by(sam) == [signed["operation_id"]]
    assert _op_events(sam.engine, signed["operation_id"]) == []


def test_a_poll_leaves_an_old_row_without_an_expiry(
    fresh_real_cluster: NodeTestCluster, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The node does not know until when that draft could be sent. The export ends such a row."""
    cluster = fresh_real_cluster
    draft = _until(_pay_draft(_setup_accepted_terms(cluster, suffix="old").term_cid, "old"))
    _stop_before_signing(cluster.sam, draft, "old", monkeypatch)
    _forget_the_expiry(cluster.sam, _operation(cluster.sam, "old")["operation_id"])
    left = _operation(cluster.sam, "old")

    cluster.restart_node("sam")
    cluster.advance_clock(EXPIRY + 10)
    assert _operation(cluster.sam, "old") == left
    assert _op_events(cluster.sam.engine, left["operation_id"]) == []


def _another_payment(cluster: NodeTestCluster) -> DraftIntentRequest:
    """Accept other terms under the mandates of ``Moving`` and return the draft that pays them."""
    app = cluster.alex.app_client
    schema = app.register_app_schema(
        AppSchemaRegisterRequest(schema_document={"type": "object"}), idempotency_key="other-schema"
    )
    terms = app.registered_act1_terms()
    line = {
        **terms["holds"][1], "hold_id": "hold-other", "amount": "50000000",
        "default_action": "release", "claim_window_epochs": "24",
    }
    terms.update(holds=[line], price=line["amount"], bond_ref=next(iter(cluster.genesis.initial_bond_terms)))
    cid = app.submit_terms_draft(
        TermsDraftRequest(
            protocol_terms=ProtocolTermsInput.model_validate(terms),
            app_terms=AppTermsObject.model_validate(
                {**ACT1_DEFAULT_APP_TERMS, "app_schema_cid": schema.app_schema_cid}
            ),
        ),
        idempotency_key="other-terms",
    ).term_cid
    pay = _pay_draft(cid, "other-pay")
    for node, kind, recipient, purpose, scope in (
        (cluster.alex, ActionKind.PUBLISH, "sam", "openstay:discover", "openstay:region_coarse"),
        (cluster.alex, ActionKind.QUOTE_OFFER, "sam", "openstay:quote", "openstay:terms_summary"),
        (cluster.sam, ActionKind.QUOTE_ACCEPT, "alex", "openstay:book", "openstay:terms_summary"),
    ):
        name = f"other-{kind.value.lower()}"
        done = node.app_client.submit_draft(
            pay.model_copy(update={
                "proposal_id": name, "action_kind": kind, "recipient_authority_id": recipient,
                "purpose": purpose, "data_scope": [scope],
            }),
            idempotency_key=name,
        )
        assert done.stage is Stage.CONFIRMED, (kind, done.reason_codes)
    return pay


@pytest.mark.parametrize("left", ["by-a-stop", "by-an-old-version", "at-work"])
def test_the_export_ends_what_was_never_signed(
    fresh_real_cluster: NodeTestCluster, monkeypatch: pytest.MonkeyPatch, left: str
) -> None:
    """The draft could still be sent for a long time, but the new client must not find its operation."""
    cluster, sam = fresh_real_cluster, fresh_real_cluster.sam
    moving = Moving(cluster, cluster.sam_signer.keys_dir)
    held_by_the_dispute = _reserved_by(sam)
    draft = _another_payment(cluster)
    if left == "at-work":
        with _waiting_for_the_signer(
            sam, monkeypatch, lambda: sam.engine.submit_draft(_caller(sam.engine), draft, idempotency_key="other-pay")
        ) as answer:
            exported = moving.ask_to_move()
        assert (answer.result().stage, answer.result().reason_codes) == (Stage.DENIED, [ReasonCode.WRITER_FENCED])
    else:
        _stop_before_signing(sam, draft, "other-pay", monkeypatch)
        if left == "by-an-old-version":
            _forget_the_expiry(sam, _operation(sam, "other-pay")["operation_id"])
        exported = moving.ask_to_move()

    assert exported.status == "NEEDS_APPROVAL"
    operation_id = _operation(sam, "other-pay")["operation_id"]
    _assert_ended(sam, operation_id, ReasonCode.WRITER_FENCED)
    _assert_unknown_to_the_ledger(cluster, operation_id)
    assert _reserved_by(sam) == held_by_the_dispute


def test_the_export_still_waits_for_signed_bytes(
    fresh_real_cluster: NodeTestCluster, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An acceptance reserves nothing, so only its stage can stop the export."""
    cluster = fresh_real_cluster
    moving = Moving(cluster, cluster.sam_signer.keys_dir)
    accept = _another_payment(cluster).model_copy(
        update={"proposal_id": "signed", "action_kind": ActionKind.QUOTE_ACCEPT}
    )
    with monkeypatch.context() as patch, pytest.raises(Crash):
        _stop_after_dispatched_commit(cluster.sam, "signed", patch)
        cluster.sam.engine.submit_draft(_caller(cluster.sam.engine), accept, idempotency_key="signed")
    cluster.restart_node("sam")
    unknown = _operation(cluster.sam, "signed")
    assert unknown["stage"] == "UNKNOWN"
    with pytest.raises(ApiProblemError, match="another unsettled operation would be excluded"):
        moving.ask_to_move()
    assert _operation(cluster.sam, "signed") == unknown


@pytest.mark.parametrize("signer", ["signs", "refuses"])
def test_a_payment_that_ended_while_the_signer_worked_is_not_sent(
    fresh_real_cluster: NodeTestCluster, monkeypatch: pytest.MonkeyPatch, signer: str
) -> None:
    """The late answer of the signer changes nothing, also not what another payment has reserved by then."""
    cluster, sam = fresh_real_cluster, fresh_real_cluster.sam
    cid = _setup_accepted_terms(cluster, suffix=signer).term_cid
    draft = _until(_pay_draft(cid, "slow"))
    with _waiting_for_the_signer(
        sam, monkeypatch, lambda: sam.engine.submit_draft(_caller(sam.engine), draft, idempotency_key="slow"),
        refuses=signer == "refuses",
    ) as answer:
        cluster.advance_clock(EXPIRY)
        ended = _assert_ended(sam, _operation(sam, "slow")["operation_id"], ReasonCode.MANDATE_EXPIRED)
        # A reservation is named after the terms, so this one has the same name as the one that has ended.
        paid = sam.app_client.submit_draft(_pay_draft(cid, "next"), idempotency_key="next")
        assert paid.stage is Stage.CONFIRMED

    assert (answer.result().stage, answer.result().reason_codes) == (Stage.DENIED, [ReasonCode.MANDATE_EXPIRED])
    assert _assert_ended(sam, ended["operation_id"], ReasonCode.MANDATE_EXPIRED) == ended
    _assert_unknown_to_the_ledger(cluster, ended["operation_id"])
    assert _reserved_by(sam) == [paid.operation_id]
    assert sam.engine.allow_decision_count == sam.engine.signer_accept_count


@pytest.mark.parametrize("signer", ["signs", "refuses"])
def test_a_sealed_delivery_that_ended_while_the_signer_worked_is_not_sent(
    fresh_real_cluster: NodeTestCluster, monkeypatch: pytest.MonkeyPatch, signer: str
) -> None:
    cluster, alex = fresh_real_cluster, fresh_real_cluster.alex
    cid = _setup_accepted_terms(cluster, suffix=signer).term_cid
    assert cluster.sam.app_client.submit_draft(_pay_draft(cid, "paid"), idempotency_key="paid").stage is Stage.CONFIRMED
    body = SealedCreateRequest(
        recipient_authority_id="sam", term_cid=cid, valid_not_before="0", valid_expires_at=str(EXPIRY),
        plaintext=dict(ACT1_SEALED_PLAINTEXT),
    )

    def send() -> Any:
        return alex.engine.create_sealed(_caller(alex.engine), body, idempotency_key="sealed")

    with _waiting_for_the_signer(alex, monkeypatch, send, refuses=signer == "refuses") as answer:
        [waiting] = alex.engine.store.list_operations(stage="RESERVED")
        cluster.advance_clock(EXPIRY)

    first = answer.result()
    assert (first.stage, first.decision, first.sealed_id) == (Stage.DENIED, Decision.DENY, None)
    assert first.reason_codes == [ReasonCode.MANDATE_EXPIRED]
    ended = _assert_ended(alex, waiting["operation_id"], ReasonCode.MANDATE_EXPIRED)
    assert send() == first
    assert _assert_ended(alex, waiting["operation_id"], ReasonCode.MANDATE_EXPIRED) == ended
    received, _, _ = cluster.sam.engine.store.list_border_notifications(after_seq=0, limit=200)
    assert "access.release" not in {item["envelope_type"] for item in received}
    assert alex.engine.allow_decision_count == alex.engine.signer_accept_count


@pytest.mark.parametrize("gate", ["allows", "allows on another basis", "refuses", "has no answer"])
def test_a_payment_that_ended_while_the_gate_looked_keeps_its_answer(
    fresh_real_cluster: NodeTestCluster, monkeypatch: pytest.MonkeyPatch, gate: str
) -> None:
    """The same draft comes again after a stop, and a poll ends its operation before the request goes on."""
    cluster, sam = fresh_real_cluster, fresh_real_cluster.sam
    draft = _until(_pay_draft(_setup_accepted_terms(cluster, suffix="gate").term_cid, "gate"))
    signed_before = sam.delegate_sign_count()
    _stop_before_signing(sam, draft, "gate", monkeypatch)
    operation_id = _operation(sam, "gate")["operation_id"]
    if gate == "allows on another basis":
        with sam.engine.store.write_tx():
            row = _operation(sam, "gate")
            row["budget_reservation"]["fee_amount"] = "1"
            sam.engine.store.save_operation(row)

    evaluate = sam.engine.gate_runner.evaluate_only

    def look_while_a_poll_ends_it(*args: Any, **kwargs: Any) -> Any:
        monkeypatch.undo()
        if gate == "refuses":
            cluster.advance_clock(EXPIRY)
            return evaluate(*args, **kwargs)
        seen = evaluate(*args, **kwargs)
        cluster.advance_clock(EXPIRY)
        if gate == "has no answer":
            waits = replace(
                seen[0], decision=Decision.INDETERMINATE, sub_state=SubState.PENDING,
                reason_codes=(ReasonCode.STATUS_WATERMARK_STALE,),
            )
            return (waits, *seen[1:])
        return seen

    monkeypatch.setattr(sam.engine.gate_runner, "evaluate_only", look_while_a_poll_ends_it)
    answer = sam.app_client.submit_draft(draft, idempotency_key="gate")
    assert (answer.stage, answer.reason_codes) == (Stage.DENIED, [ReasonCode.MANDATE_EXPIRED])
    _assert_ended(sam, operation_id, ReasonCode.MANDATE_EXPIRED)
    assert _reserved_by(sam) == []
    assert sam.delegate_sign_count() == signed_before


def test_the_same_draft_at_the_same_time_does_not_end_the_operation(
    fresh_real_cluster: NodeTestCluster, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The second request finds the terms funded, by the first one. That is no reason to deny the payment.

    Before, its refusal took the place of the operation, and the reservation stayed for ever.
    """
    cluster, sam = fresh_real_cluster, fresh_real_cluster.sam
    draft = _pay_draft(_setup_accepted_terms(cluster, suffix="twice").term_cid, "twice")
    at_gate, go_on = threading.Event(), threading.Event()
    evaluate = sam.engine.gate_runner.evaluate_only

    def look_late(*args: Any, **kwargs: Any) -> Any:
        if not at_gate.is_set():
            at_gate.set()
            assert go_on.wait(JOIN_TIMEOUT_S)
        return evaluate(*args, **kwargs)

    def send(key: str) -> Any:
        return sam.engine.submit_draft(_caller(sam.engine), draft, idempotency_key=key)

    with monkeypatch.context() as patch, ThreadPoolExecutor(max_workers=1) as pool:
        patch.setattr(sam.engine.gate_runner, "evaluate_only", look_late)
        second = pool.submit(send, "second")
        assert at_gate.wait(JOIN_TIMEOUT_S)
        with _waiting_for_the_signer(sam, monkeypatch, lambda: send("first")) as first:
            go_on.set()
            assert second.result(timeout=JOIN_TIMEOUT_S).stage is Stage.RESERVED
        assert first.result().stage is Stage.CONFIRMED
    assert send("second").stage is Stage.CONFIRMED
    assert _reserved_by(sam) == [first.result().operation_id]


@pytest.mark.parametrize("faster_one", ["has finished", "waits for the signer"])
def test_the_same_payment_twice_after_both_have_passed_the_gate(
    fresh_real_cluster: NodeTestCluster, monkeypatch: pytest.MonkeyPatch, faster_one: str
) -> None:
    """The slower request finds the reservation of the faster one. It is the same payment, so that is no error."""
    cluster, sam = fresh_real_cluster, fresh_real_cluster.sam
    draft = _pay_draft(_setup_accepted_terms(cluster, suffix="both").term_cid, "both")
    signed_before = sam.delegate_sign_count()
    looked, go_on = threading.Event(), threading.Event()
    evaluate = sam.engine.gate_runner.evaluate_only
    real_submit, sent = sam.engine.ledger.submit_ledger_op, []

    def stop_after_the_gate(*args: Any, **kwargs: Any) -> Any:
        seen = evaluate(*args, **kwargs)
        if not looked.is_set():
            looked.set()
            assert go_on.wait(JOIN_TIMEOUT_S)
        return seen

    def submit(op: Any, **kwargs: Any) -> Any:
        sent.append(op.envelope)
        return real_submit(op, **kwargs)

    def send(key: str) -> Any:
        return sam.engine.submit_draft(_caller(sam.engine), draft, idempotency_key=key)

    monkeypatch.setattr(sam.engine.ledger, "submit_ledger_op", submit)
    with monkeypatch.context() as patch, ThreadPoolExecutor(max_workers=1) as pool:
        patch.setattr(sam.engine.gate_runner, "evaluate_only", stop_after_the_gate)
        slower = pool.submit(send, "slower")
        try:
            assert looked.wait(JOIN_TIMEOUT_S)
            if faster_one == "has finished":
                faster = send("faster")
            else:
                with _waiting_for_the_signer(sam, monkeypatch, lambda: send("faster")) as waiting:
                    go_on.set()
                    slower.result(timeout=JOIN_TIMEOUT_S)
                faster = waiting.result()
        finally:
            go_on.set()
        assert slower.result(timeout=JOIN_TIMEOUT_S).stage is faster.stage is Stage.CONFIRMED
    assert slower.result().operation_id == faster.operation_id
    assert _reserved_by(sam) == [faster.operation_id]
    assert sent == [_operation(sam, "both")["dispatched_envelope"]]
    # The one that waited has signed too, but nobody else has seen its signature.
    assert sam.delegate_sign_count() == signed_before + (1 if faster_one == "has finished" else 2)


def test_the_same_claim_twice_sends_one_envelope(
    fresh_real_cluster: NodeTestCluster, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A claim names its epoch. Both requests sign, an hour apart, and only the stored envelope goes out."""
    dispute = Dispute.__new__(Dispute)
    dispute.cluster, dispute.count = fresh_real_cluster, 0
    dispute.term_cid = _setup_open_act1_holds(fresh_real_cluster, suffix="claim").term_cid
    sam = fresh_real_cluster.sam
    dispute.limit(sam, PRINCIPAL)
    body = dispute.body(sam, "claim", in_reply_to=None)
    real_submit, sent = sam.engine.ledger.submit_ledger_op, []

    def submit(op: Any, **kwargs: Any) -> Any:
        sent.append(op.envelope)
        return real_submit(op, **kwargs)

    def send(key: str) -> Any:
        return sam.engine.submit_draft(_caller(sam.engine), body, idempotency_key=key)

    monkeypatch.setattr(sam.engine.ledger, "submit_ledger_op", submit)
    with _waiting_for_the_signer(sam, monkeypatch, lambda: send("slower")) as slower:
        fresh_real_cluster.advance_clock(1)
        faster = send("faster")
        assert faster.stage is Stage.CONFIRMED
    assert slower.result() == faster
    row = _operation(sam, "claim")
    assert sent == [row["dispatched_envelope"]] and sent[0]["payload"]["opened_at"] == "1"


def test_an_admission_is_not_sent_if_the_owner_has_to_decide_meanwhile(
    fresh_real_cluster: NodeTestCluster, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The same draft comes again while the first request waits for the signer, after the owner's no."""
    dispute = Dispute(fresh_real_cluster)
    cluster, alex = dispute.cluster, dispute.cluster.alex
    dispute.limit(alex, HIGHEST)
    told = dispute.propose()
    body = dispute.body(alex, "accept", fault_authority_id="alex", disposition_digest=told["disposition_digest"])

    def send() -> Any:
        return alex.engine.submit_draft(_caller(alex.engine), body, idempotency_key="first")

    with _waiting_for_the_signer(alex, monkeypatch, send) as first:
        assert dispute.budget()[1] > 0
        asked = dispute.accept(dispute.propose("propose-lower", expires_at="100"), "accept-lower")
        cluster.build_owner_console().decline_request(
            approval_request_digest=asked.approval.approval_request_digest
        )
        again = dispute.accept(told)
        assert (again.stage, again.sub_state) == (Stage.RESERVED, SubState.NEEDS_APPROVAL)
        assert dispute.budget() == (0, 0)
    assert (first.result().stage, first.result().sub_state) == (Stage.RESERVED, SubState.NEEDS_APPROVAL)
    row = _operation(alex, "accept")
    assert row["stage"] == "RESERVED" and row["dispatched_envelope"] is None
    assert dispute.budget() == (0, 0)


@pytest.mark.parametrize("signer", ["signs", "refuses"])
def test_the_operation_rests_on_the_reservation_that_was_signed(
    fresh_real_cluster: NodeTestCluster, monkeypatch: pytest.MonkeyPatch, signer: str
) -> None:
    """While the first request waits for the signer, the same draft comes again under a mandate with another budget."""
    cluster, sam = fresh_real_cluster, fresh_real_cluster.sam
    draft = _pay_draft(_setup_accepted_terms(cluster, suffix=signer).term_cid, "basis")

    def send(key: str) -> Any:
        return sam.engine.submit_draft(_caller(sam.engine), draft, idempotency_key=key)

    with _waiting_for_the_signer(sam, monkeypatch, lambda: send("one"), refuses=signer == "refuses") as first:
        asked = sam.app_client.request_mandate(
            MandateRequestInput(
                allowed_actions=[ActionKind.PAY_HOLD], recipient_rules=["alex"], purpose_rules=["openstay:book"],
                data_scope=["openstay:terms_summary"],
                per_asset_limits=[AssetLimitView(asset_id=FIXTURE_ASSET_ID, max_amount="900000000")],
                fee_limits=[], budget_authority_id="budget-second", window_epochs="200", expires_at="200",
            ),
            idempotency_key="second-budget",
        )
        cluster.approve_via_owner_console(sam, asked.approval.approval_request_digest)
        # The second request stops before it signs, so only its reservation is stored.
        _stop_before_signing(sam, draft, "two", monkeypatch)
        moved = _operation(sam, "basis")
        assert moved["budget_reservation"]["budget_authority_id"] == "budget-second"
    assert first.result().stage is Stage.CONFIRMED, first.result().reason_codes
    [(_, held)] = sam.engine.store.load_budget_ledger("sam").reservations
    row = _operation(sam, "basis")
    assert row["budget_reservation"] == moved["budget_reservation"]
    assert held.operation_id == row["operation_id"]


def test_an_operation_without_a_route_waits_and_then_ends(
    fresh_real_cluster: NodeTestCluster, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The recipient cannot be reached when the draft comes again. A stored operation is no draft any more."""
    cluster, sam = fresh_real_cluster, fresh_real_cluster.sam
    cluster.ensure_alex_provider_mandate()
    cluster.ensure_sam_buyer_mandate()
    draft = _until(_discover_draft("route", "alex"))
    _stop_before_signing(sam, draft, "route", monkeypatch)
    left = _operation(sam, "route")
    monkeypatch.setattr(sam.engine, "peer_client_for", lambda _account_id: None)

    waits = sam.app_client.submit_draft(draft, idempotency_key="route")
    assert (waits.operation_id, waits.stage) == (left["operation_id"], Stage.RESERVED)
    assert _operation(sam, "route") == left
    cluster.advance_clock(EXPIRY)
    _assert_ended(sam, left["operation_id"], ReasonCode.MANDATE_EXPIRED)
    assert sam.app_client.submit_draft(draft, idempotency_key="route").stage is Stage.DENIED


def test_a_draft_may_name_any_expiry(real_cluster: NodeTestCluster) -> None:
    """The API allows twenty digits, and SQLite holds fewer."""
    real_cluster.ensure_alex_provider_mandate()
    real_cluster.ensure_sam_buyer_mandate()
    draft = _until(_discover_draft("far", "alex"), 10**20 - 1)
    assert real_cluster.sam.app_client.submit_draft(draft, idempotency_key="far").stage is Stage.CONFIRMED


def test_two_processes_open_an_older_database_at_once(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "node.sqlite3"
    with NodeStore(path) as store:
        store._conn.execute("ALTER TABLE operations DROP COLUMN draft_expires_at")
    first_reads = threading.Event()

    class Slow(sqlite3.Connection):
        """The second process looks at the columns while the first one is about to add its own."""

        def execute(self, sql: str, *args: Any) -> Any:
            if sql.startswith("ALTER TABLE operations") and not first_reads.is_set():
                first_reads.set()
                time.sleep(0.5)
            return super().execute(sql, *args)

    real = sqlite3.connect
    monkeypatch.setattr(sqlite3, "connect", lambda *args, **kwargs: real(*args, factory=Slow, **kwargs))
    with ThreadPoolExecutor(max_workers=2) as pool:
        first = pool.submit(NodeStore, path)
        assert first_reads.wait(JOIN_TIMEOUT_S)
        second = pool.submit(NodeStore, path)
        for opened in (first, second):
            opened.result(timeout=JOIN_TIMEOUT_S).close()


def test_an_older_database_gets_the_new_column(tmp_path: Path) -> None:
    path = tmp_path / "node.sqlite3"
    row: dict[str, Any] = {
        "operation_id": "old", "original_operation_id": "old", "proposal_id": "old", "action_kind": "PAY_HOLD",
        "decision": "ALLOW", "sub_state": None, "stage": "RESERVED", "recorded_epoch": 0,
    }
    with NodeStore(path) as store:
        store.save_operation(row)
        columns = {info["name"] for info in store._conn.execute("PRAGMA table_info(operations)")}
        if "draft_expires_at" in columns:
            store._conn.execute("ALTER TABLE operations DROP COLUMN draft_expires_at")
    for _ in range(2):
        with NodeStore(path) as store:
            old = store.get_operation("old")
            assert old is not None and old["draft_expires_at"] is None

    with NodeStore(path) as store:
        store.save_operation({**row, "operation_id": "new", "draft_expires_at": EXPIRY})
        # A later record does not name the expiry again, and the first one stays.
        store.save_operation({**row, "operation_id": "new", "stage": "DENIED"})
        new = store.get_operation("new")
        assert new is not None and (new["stage"], new["draft_expires_at"]) == ("DENIED", EXPIRY)


@pytest.mark.parametrize("meanwhile", ["the fault is booked", "another question is asked"])
def test_a_request_that_comes_too_late_leaves_the_owners_questions_alone(
    fresh_real_cluster: NodeTestCluster, monkeypatch: pytest.MonkeyPatch, meanwhile: str
) -> None:
    """The gate found the limit too low. Then the mandate changes, and the same draft is faster."""
    dispute = Dispute(fresh_real_cluster)
    alex = dispute.cluster.alex
    dispute.limit(alex, 1)
    told = dispute.propose()
    evaluate, faster = alex.engine.gate_runner.evaluate_only, []

    def look_and_wait(*args: Any, **kwargs: Any) -> Any:
        seen = evaluate(*args, **kwargs)
        monkeypatch.undo()
        if meanwhile == "the fault is booked":
            dispute.limit(alex, HIGHEST)
        else:
            dispute.limit(alex, 1, expires_at="150")
        faster.append(dispute.accept(told))
        return seen

    monkeypatch.setattr(alex.engine.gate_runner, "evaluate_only", look_and_wait)
    slower = dispute.accept(told)
    assert (slower.operation_id, slower.stage) == (faster[0].operation_id, faster[0].stage)
    still_open = [row.approval_request_digest for row in dispute.questions() if row.status == "PENDING"]
    if meanwhile == "the fault is booked":
        assert slower.stage is Stage.CONFIRMED and still_open == []
    else:
        named = alex.app_client.get_operation(slower.operation_id).approval
        assert slower.sub_state is SubState.NEEDS_APPROVAL and named is not None
        assert still_open == [named.approval_request_digest] == [faster[0].approval.approval_request_digest]


def test_a_request_without_a_route_does_not_disturb_the_same_draft(
    fresh_real_cluster: NodeTestCluster, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The recipient becomes known after the look at the route, and the same draft goes out meanwhile."""
    cluster, sam = fresh_real_cluster, fresh_real_cluster.sam
    cluster.ensure_alex_provider_mandate()
    cluster.ensure_sam_buyer_mandate()
    draft = _discover_draft("late-route", "alex")

    def unknown_at_first(_account: str) -> None:
        monkeypatch.undo()
        assert sam.app_client.submit_draft(draft, idempotency_key="faster").stage is Stage.CONFIRMED

    monkeypatch.setattr(sam.engine, "peer_client_for", unknown_at_first)
    assert sam.app_client.submit_draft(draft, idempotency_key="slower").stage is Stage.CONFIRMED


def test_a_current_database_opens_while_another_process_writes(tmp_path: Path) -> None:
    """Only a missing column needs the write lock at the start."""
    writer = NodeStore(tmp_path / "node.sqlite3")
    with writer.write_tx():
        NodeStore(tmp_path / "node.sqlite3").close()
    writer.close()


@pytest.mark.parametrize("name", ["stage", "decision", "budget_reservation"])
def test_a_request_sees_each_change_of_what_it_relies_on(real_cluster: NodeTestCluster, name: str) -> None:
    """Another request may change only one of the three: an action without an amount has no reservation."""
    store, runner = real_cluster.sam.engine.store, real_cluster.sam.engine.gate_runner
    op_id = f"op-changed-{name}"
    assert not runner._changed_since(op_id, None)
    store.save_operation({
        "operation_id": op_id, "original_operation_id": op_id, "proposal_id": op_id, "stage": Stage.RESERVED.value,
        "action_kind": ActionKind.HOLD_RELEASE.value, "decision": Decision.ALLOW.value, "recorded_epoch": 1,
    })
    seen = store.get_operation(op_id)
    assert runner._changed_since(op_id, None) and not runner._changed_since(op_id, seen)
    assert runner._changed_since(op_id, {**seen, name: "something else"})

"""Atomic operation updates, event ordering against final receipts, and poll-first settlement."""

from __future__ import annotations

import copy
from collections.abc import Callable, Iterator
from contextlib import closing, contextmanager
from pathlib import Path
from typing import Any

import httpx
import pytest
from wwaa_core.actions import ActionKind
from wwaa_core.dst import digest_text
from wwaa_core.errors import Decision, ReasonCode, Stage
from wwaa_core.types import record_digest
from wwaa_services.agent_node.api_contract import (
    AppSchemaRegisterRequest,
    AppTermsObject,
    DraftIntentRequest,
    DraftProposedParams,
    OperationResponse,
    ProtocolTermsInput,
    ReconcileRequest,
    SealedCreateRequest,
    TermsDraftRequest,
)
from wwaa_services.agent_node.border_contract import BorderClient
from wwaa_services.agent_node.hooks_contract import NodeFaultRequest
from wwaa_services.agent_node.runtime.gate_runner import GateRunner
from wwaa_services.agent_node.store import NodeStore
from wwaa_services.ledger_node.contract import LedgerOpResponse

from tests.protocol.node.conftest import NodeTestCluster, SessionCryptoCluster
from tests.protocol.node.test_final_receipt import _assert_complete, _close_on_the_ledger, _payment, _receipts
from tests.protocol.node.test_fix_status_and_redelivery import _redeliver, _undelivered_payment
from tests.protocol.node.test_payment_record_crash import COST, FIRST_ENDS, HOLDS, Crash
from tests.protocol.node.test_r12_events_and_signals import _setup_accepted_terms
from tests.stubnode.act1 import ACT1_DEFAULT_APP_TERMS, ACT1_DEFAULT_PROTOCOL_TERMS, ACT1_SEALED_PLAINTEXT

STOPS = ("append_operation_history", "save_operation", "append_event")
PLACES = ("first_dispatch", "reconcile_final", "reconcile_rejected", "peer_confirmed", "deliver_sealed")


def _pay_draft(term_cid: str, pid: str) -> DraftIntentRequest:
    return DraftIntentRequest(
        proposal_id=pid,
        action_kind=ActionKind.PAY_HOLD,
        recipient_authority_id="alex",
        purpose="openstay:book",
        data_scope=["openstay:terms_summary"],
        proposed_params=DraftProposedParams(term_cid=term_cid),
        expires_at="200",
    )


def _caller(engine: Any) -> Any:
    assert (caller := engine.authenticate_app(engine.app_token)) is not None
    return caller


def _drop_ack(cluster: NodeTestCluster, key: str) -> None:
    req = NodeFaultRequest(fault="drop_ack_once", active=True)
    cluster.sam.hooks_client.trigger_node_fault(req, idempotency_key=key)


def _op_events(engine: Any, op_id: str) -> list[dict[str, Any]]:
    evs = engine.store.list_events(after_seq=0, limit=500, kinds=["operation.updated"])[0]
    return [ev for ev in evs if ev["operation_id"] == op_id]


def _stage_events(engine: Any, op_id: str, stage: str) -> list[dict[str, Any]]:
    return [ev for ev in _op_events(engine, op_id) if ev["payload"].get("stage") == stage]


def _stop_on_write(store: Any, method: str, stage: str) -> None:
    """Crash right before the store writes the target stage, its history row, or its event."""
    real = getattr(store, method)

    def stop(*args: Any, **kw: Any) -> Any:
        if (
            (method == "save_operation" and (args[0] if args else kw["op"])["stage"] == stage)
            or (method == "append_operation_history" and kw.get("to_stage") == stage)
            or (
                method == "append_event"
                and kw.get("kind") == "operation.updated"
                and (kw.get("payload") or {}).get("stage") == stage
            )
        ):
            raise Crash
        return real(*args, **kw)

    setattr(store, method, stop)


def _setup_unknown_with_closed_holds(
    cluster: NodeTestCluster, monkeypatch: pytest.MonkeyPatch, suffix: str
) -> tuple[Any, str]:
    """Crash before CONFIRMED after holds are saved, restart Sam, and close both holds on the ledger."""
    monkeypatch.setitem(ACT1_DEFAULT_PROTOCOL_TERMS["holds"][0], "max_hold_epochs", str(FIRST_ENDS))
    pinned = _setup_accepted_terms(cluster, suffix=suffix)
    engine = cluster.sam.engine
    _stop_on_write(engine.store, "save_operation", Stage.CONFIRMED.value)
    with pytest.raises(Crash):
        engine.submit_draft(_caller(engine), _pay_draft(pinned.term_cid, f"{suffix}-pay"), idempotency_key=suffix)
    engine = cluster.restart_node("sam").engine
    payment = _payment(engine)
    assert payment["stage"] == Stage.UNKNOWN.value and payment["bom_revision_digest"] is None
    assert sorted(h["hold_id"] for h in engine.store.list_known_holds()) == sorted(HOLDS)
    cluster.advance_clock(1)
    _close_on_the_ledger(cluster)
    return engine, payment["operation_id"]


def _prepare_place(
    cluster: NodeTestCluster, place: str, tag: str
) -> tuple[str, str, str, str | None, Callable[[Any], Any]]:
    if place == "peer_confirmed":
        cluster.ensure_alex_provider_mandate()
        cluster.ensure_sam_buyer_mandate()
        _drop_ack(cluster, f"drop-{tag}")
        disc_req = DraftIntentRequest(
            proposal_id=f"d-{tag}",
            action_kind=ActionKind.DISCOVER,
            recipient_authority_id="alex",
            purpose="openstay:discover",
            data_scope=["openstay:region_coarse"],
            proposed_params=DraftProposedParams(),
            expires_at="200",
        )
        disc = cluster.sam.app_client.submit_draft(disc_req, idempotency_key=f"d-{tag}")
        assert disc.stage is Stage.UNKNOWN
        return (
            "sam",
            ActionKind.DISCOVER.value,
            Stage.CONFIRMED.value,
            disc.operation_id,
            lambda e: e.reconcile_operation(_caller(e), disc.operation_id, ReconcileRequest(), idempotency_key=tag),
        )
    pinned = _setup_accepted_terms(cluster, suffix=tag)
    draft = _pay_draft(pinned.term_cid, f"pay-{tag}")
    if place == "first_dispatch":
        return (
            "sam",
            ActionKind.PAY_HOLD.value,
            Stage.CONFIRMED.value,
            None,
            lambda e: e.submit_draft(_caller(e), draft, idempotency_key=f"pay-{tag}"),
        )
    if place == "deliver_sealed":
        assert cluster.sam.app_client.submit_draft(draft, idempotency_key=f"p-{tag}").stage is Stage.CONFIRMED
        req = SealedCreateRequest(
            recipient_authority_id="sam",
            term_cid=pinned.term_cid,
            valid_not_before="0",
            valid_expires_at="168",
            plaintext=dict(ACT1_SEALED_PLAINTEXT),
        )
        return (
            "alex",
            ActionKind.DELIVER_SEALED.value,
            Stage.CONFIRMED.value,
            None,
            lambda e: e.create_sealed(_caller(e), req, idempotency_key=f"s-{tag}"),
        )
    _drop_ack(cluster, f"drop-{tag}")
    if place == "reconcile_rejected":
        cluster.ledger_backend.inject_next_op_status = "REJECTED"
        cluster.ledger_backend.inject_next_op_reasons = [ReasonCode.BUDGET_EXCEEDED]
    pay = cluster.sam.app_client.submit_draft(draft, idempotency_key=f"p-{tag}")
    assert pay.stage is Stage.UNKNOWN
    target = Stage.DENIED.value if place == "reconcile_rejected" else Stage.CONFIRMED.value
    return (
        "sam",
        ActionKind.PAY_HOLD.value,
        target,
        pay.operation_id,
        lambda e: e.reconcile_operation(_caller(e), pay.operation_id, ReconcileRequest(), idempotency_key=tag),
    )


def _setup_poll_payment(
    cluster: NodeTestCluster,
    monkeypatch: pytest.MonkeyPatch,
    mode: str,
    step: int,
    draft: DraftIntentRequest,
) -> Any:
    """Prepare the pre-existing UNKNOWN payment for modes that do not confirm on first dispatch."""
    if mode == "dispatch":
        return None
    if mode == "send_again":
        blocked = 0

        def fail_first_send(*_args: Any, **_kw: Any) -> Any:
            nonlocal blocked
            blocked += 1
            raise httpx.ConnectError("first send lost")

        with monkeypatch.context() as patch:
            patch.setattr(cluster.sam.engine.ledger, "submit_ledger_op", fail_first_send)
            pay = cluster.sam.app_client.submit_draft(draft, idempotency_key=f"pay-{mode}-{step}")
        assert blocked == 1 and pay.stage is Stage.UNKNOWN
        return pay
    _drop_ack(cluster, f"drop-{mode}-{step}")
    pay = cluster.sam.app_client.submit_draft(draft, idempotency_key=f"pay-{mode}-{step}")
    assert pay.stage is Stage.UNKNOWN
    cluster.advance_clock(1)
    _close_on_the_ledger(cluster)
    return pay


def _assert_poll_step_outcome(
    cluster: NodeTestCluster,
    mode: str,
    resp: Any,
    st: dict[str, Any],
) -> None:
    """Verify final settled state, event order, receipts, history, and budget after one poll step."""
    engine = cluster.sam.engine
    store = engine.store
    if st["beat"]:
        assert resp.stage is Stage.SETTLED and _payment(engine)["stage"] == "SETTLED"
        assert resp.decision is Decision.ALLOW and resp.reason_codes == []
        assert mode == "dispatch" or (resp.exposure == [] and len(resp.receipts) == 2)
        # The log says that the gate let the payment pass, also when the poll was faster.
        logged = [row for row in store.list_flow_log(limit=500) if row["operation_id"] == resp.operation_id]
        assert mode != "dispatch" or [(row["stage"], row["decision"]) for row in logged] == [("SETTLED", "ALLOW")]
    engine.status.sync_holds_and_clock()
    assert st["in_tx"] == [], f"signer or network call inside write_tx: {st['in_tx']}"
    payment = _payment(engine)
    op_id = payment["operation_id"]
    assert payment["stage"] == "SETTLED" and payment["exposure"] == []
    assert payment["decision"] == Decision.ALLOW.value and payment["reason_codes"] == []
    assert payment["bom_revision_digest"] and resp.bom_revision_digest == payment["bom_revision_digest"]
    assert store.get_bom(payment["bom_revision_digest"]) is not None
    [final_ev] = _receipts(engine)
    assert all(
        ev["payload"]["stage"] == "SETTLED"
        for ev in _op_events(engine, op_id)
        if int(ev["seq"]) > int(final_ev["seq"])
    )
    digests = {r["receipt_digest"] for r in payment["receipts"]}
    assert st["receipt"] in digests and st["poll_receipts"] <= digests and len(payment["receipts"]) == 2
    pair = (final_ev["payload"]["checkpoint_seq"], final_ev["payload"]["finality_basis"])
    assert any((r["checkpoint_seq"], r["finality_basis"]) == pair for r in payment["receipts"])
    history = store.get_operation_history(op_id)
    assert [r["event_name"] for r in history].count("SETTLE") == 1 and history[-1]["to_stage"] == "SETTLED"
    if mode == "send_again" and st["beat"]:
        # REDISPATCH logs UNKNOWN -> DISPATCHED while the stored stage remains UNKNOWN,
        # so a faster poll writes SETTLE starting from UNKNOWN instead of DISPATCHED.
        assert all(a["to_stage"] == b["from_stage"] for a, b in zip(history[:-1], history[1:-1], strict=False))
        assert (history[-2]["event_name"], history[-2]["from_stage"], history[-2]["to_stage"]) == (
            "REDISPATCH",
            "UNKNOWN",
            "DISPATCHED",
        )
        assert (history[-1]["event_name"], history[-1]["from_stage"], history[-1]["to_stage"]) == (
            "SETTLE",
            "UNKNOWN",
            "SETTLED",
        )
    else:
        assert all(a["to_stage"] == b["from_stage"] for a, b in zip(history, history[1:], strict=False))
    assert not st["beat"] or all(r["to_stage"] != "CONFIRMED" for r in history)
    ledger = store.load_budget_ledger("sam")
    assert (sum(v for _, v in ledger.spent), ledger.reservations) == (COST, ())
    after_rec = cluster.sam.app_client.reconcile_operation(op_id, idempotency_key="after")
    assert after_rec.stage is Stage.SETTLED and after_rec.decision is Decision.ALLOW
    assert after_rec.reason_codes == []
    assert st["in_tx"] == [], f"signer or network call inside write_tx: {st['in_tx']}"


def _run_poll_step(
    dest: Path,
    crypto_cluster: SessionCryptoCluster,
    monkeypatch: pytest.MonkeyPatch,
    mode: str,
    step: int,
) -> tuple[bool, bool]:
    """Run one poll-interleaving step and return whether the poll ran and whether it settled first."""
    with closing(NodeTestCluster(tmp_path=dest, crypto=crypto_cluster, use_real_ledger=True)) as cluster:
        pinned = _setup_accepted_terms(cluster, suffix=f"{mode}-{step}")
        draft = _pay_draft(pinned.term_cid, f"pay-{mode}-{step}")
        pay = _setup_poll_payment(cluster, monkeypatch, mode, step, draft)

        engine, store = cluster.sam.engine, cluster.sam.engine.store
        l_name = "submit_ledger_op" if mode in {"dispatch", "send_again"} else "get_ledger_operation"
        real_ledger, real_tx = getattr(engine.ledger, l_name), store.write_tx
        st: dict[str, Any] = {
            "armed": False,
            "polled": False,
            "beat": False,
            "receipt": None,
            "sent": 0,
            "depth": 0,
            "tx": 0,
            "poll_receipts": set(),
            "in_tx": [],
        }

        def guard(fn: Callable[..., Any], label: str) -> Callable[..., Any]:
            def wrapped(*args: Any, **kw: Any) -> Any:
                if st["depth"] > 0:
                    st["in_tx"].append(label)
                return fn(*args, **kw)

            return wrapped

        def after_ledger(*args: Any, **kw: Any) -> Any:
            ans = real_ledger(*args, **kw)
            same = pay is None or getattr(ans, "operation_id", None) == pay.operation_id
            if mode == "send_again" and same:
                st["sent"] += 1
            if not st["armed"] and same and getattr(ans, "status", None) == "FINAL":
                if ans.receipt is not None:
                    st["receipt"] = digest_text(record_digest("vouch.receipt", ans.receipt))
                if mode in {"dispatch", "send_again"}:
                    # Close holds right after PAY_HOLD finalizes so the in-between poll can settle them.
                    _close_on_the_ledger(cluster)
                st["armed"] = True
            return ans

        @contextmanager
        def hooked_tx() -> Iterator[None]:
            # Only trigger before an outer transaction; inner calls already hold the store lock.
            if st["armed"] and not st["polled"] and st["depth"] == 0:
                st["tx"] += 1
                if st["tx"] == step:
                    st["polled"] = True
                    before = _payment(engine)["stage"]
                    engine.status.sync_holds_and_clock()
                    after = _payment(engine)
                    if before not in {"CONFIRMED", "SETTLED"} and after["stage"] == "SETTLED":
                        st["beat"] = True
                        st["poll_receipts"].update(r["receipt_digest"] for r in after["receipts"])
            st["depth"] += 1
            try:
                with real_tx():
                    yield
            finally:
                st["depth"] -= 1

        with monkeypatch.context() as patch:
            # R4: no signer call and no ledger or peer request may run while an outer write_tx is open.
            patch.setattr(engine.ledger, "_request", guard(engine.ledger._request, "ledger"))
            patch.setattr(BorderClient, "_request", guard(BorderClient._request, "peer"))
            patch.setattr(engine.signer, "call_raw_frame", guard(engine.signer.call_raw_frame, "signer"))
            patch.setattr(
                engine.memory,
                "_sign_spine_decision",
                guard(engine.memory._sign_spine_decision, "memory_sign"),
            )
            patch.setattr(engine.ledger, l_name, after_ledger)
            patch.setattr(store, "write_tx", hooked_tx)

            resp: Any = (
                cluster.sam.app_client.submit_draft(draft, idempotency_key=f"pay-{mode}-{step}")
                if mode == "dispatch"
                else cluster.sam.app_client.reconcile_operation(pay.operation_id, idempotency_key=f"rec-{step}")
                if mode == "reconcile"
                else _redeliver(cluster, pay, key=f"redeliver-{step}")
            )
            assert st["in_tx"] == [], f"signer or network call inside write_tx: {st['in_tx']}"
            assert st["armed"] and st["receipt"] is not None
            assert mode != "send_again" or st["sent"] == 1
            if not st["polled"]:
                return False, False
            _assert_poll_step_outcome(cluster, mode, resp, st)
            return True, bool(st["beat"])


@pytest.mark.parametrize("mode", ["dispatch", "reconcile", "redeliver", "send_again"])
def test_poll_during_confirmation_keeps_settled_and_orders_events(
    tmp_path: Path, crypto_cluster: SessionCryptoCluster, monkeypatch: pytest.MonkeyPatch, mode: str
) -> None:
    """R2, R3, R4: a poll before each outer write_tx keeps SETTLED, event order, and lock hygiene."""
    monkeypatch.setitem(ACT1_DEFAULT_PROTOCOL_TERMS["holds"][0], "max_hold_epochs", str(FIRST_ENDS))
    saw_beat = False
    for step in range(1, 30):
        polled, beat = _run_poll_step(tmp_path / f"{mode}-{step}", crypto_cluster, monkeypatch, mode, step)
        if not polled:
            break
        saw_beat = saw_beat or beat
    else:
        pytest.fail("exceeded transaction bound without exhausting store.write_tx calls")
    assert saw_beat


@pytest.mark.parametrize("place", PLACES)
def test_stop_during_stage_write_keeps_change_and_event_together(
    tmp_path: Path, crypto_cluster: SessionCryptoCluster, place: str
) -> None:
    """R1: crashing at stage, history, or event rolls back all three, and reconcile tells of it once."""
    for stop_at in STOPS:
        with closing(NodeTestCluster(tmp_path=tmp_path / f"{place}-{stop_at}", crypto=crypto_cluster)) as cluster:
            who, action_kind, target, op_id, run = _prepare_place(cluster, place, f"{place}-{stop_at}")
            node = getattr(cluster, who)
            _stop_on_write(node.engine.store, stop_at, target)
            with pytest.raises(Crash):
                run(node.engine)
            node = cluster.restart_node(who)
            if op_id is None:
                [row] = [o for o in node.engine.store.list_operations() if o["action_kind"] == action_kind]
                op_id = row["operation_id"]
            op = node.engine.store.get_operation(op_id)
            assert op is not None
            evs = _stage_events(node.engine, op_id, target)
            hist_now = [h for h in node.engine.store.get_operation_history(op_id) if h["to_stage"] == target]
            if op["stage"] == target:
                assert len(evs) == 1 and len(hist_now) == 1
            else:
                assert op["stage"] == Stage.UNKNOWN.value and evs == [] and hist_now == []
                assert place != "reconcile_rejected" or node.engine.store.load_budget_ledger("sam").reservations
            for key in ("rec-1", "rec-2"):
                assert node.app_client.reconcile_operation(op_id, idempotency_key=key).stage.value == target
            op = node.engine.store.get_operation(op_id)
            assert op is not None and op["stage"] == target and len(_stage_events(node.engine, op_id, target)) == 1
            history = node.engine.store.get_operation_history(op_id)
            assert all(a["to_stage"] == b["from_stage"] for a, b in zip(history, history[1:], strict=False))
            hist_done = [h for h in history if h["to_stage"] == target]
            assert len(hist_done) == 1
            if place == "reconcile_rejected":
                ledger = node.engine.store.load_budget_ledger("sam")
                assert (ledger.spent, ledger.reservations) == ((), ())


@pytest.mark.parametrize(
    ("outcome", "expected_stage", "expected_decision", "expected_event"),
    [
        ("FINAL", Stage.CONFIRMED, Decision.ALLOW, "CONFIRM"),
        ("REJECTED", Stage.DENIED, Decision.DENY, "DENY"),
    ],
)
def test_redeliver_send_again_keeps_unbroken_history_and_single_event(
    cluster: NodeTestCluster,
    monkeypatch: pytest.MonkeyPatch,
    outcome: str,
    expected_stage: Stage,
    expected_decision: Decision,
    expected_event: str,
) -> None:
    """A real redelivery (_send_again) ends REDISPATCH + CONFIRM/DENY in an unbroken chain and emits once."""
    lost = _undelivered_payment(cluster, monkeypatch, f"send-again-{outcome.lower()}")
    engine = cluster.sam.engine
    store = engine.store
    op_id = lost.operation_id
    before_evs = _op_events(engine, op_id)

    if outcome == "REJECTED":
        def rejects(body: Any, **_kwargs: Any) -> LedgerOpResponse:
            return LedgerOpResponse(
                operation_id=body.operation_id,
                status="REJECTED",
                reason_codes=[ReasonCode.BUDGET_EXCEEDED],
                replayed=False,
            )

        monkeypatch.setattr(engine.ledger, "submit_ledger_op", rejects)

    resp = _redeliver(cluster, lost, key=f"redeliver-{outcome.lower()}-1")
    assert resp.stage is expected_stage and resp.decision is expected_decision
    if outcome == "REJECTED":
        assert resp.reason_codes == [ReasonCode.BUDGET_EXCEEDED]
        assert store.load_budget_ledger("sam").reservations == ()
    else:
        assert resp.reason_codes == [] and resp.bom_revision_digest
        assert store.get_bom(resp.bom_revision_digest) is not None

    history = store.get_operation_history(op_id)
    assert all(a["to_stage"] == b["from_stage"] for a, b in zip(history, history[1:], strict=False))
    assert [row["event_name"] for row in history[-2:]] == ["REDISPATCH", expected_event]
    assert history[-2]["from_stage"] == Stage.UNKNOWN.value
    assert history[-2]["to_stage"] == Stage.DISPATCHED.value
    assert history[-1]["to_stage"] == expected_stage.value

    after_evs = _op_events(engine, op_id)
    new_evs = after_evs[len(before_evs):]
    assert len(new_evs) == 1
    assert new_evs[0]["payload"]["stage"] == expected_stage.value
    assert new_evs[0]["payload"]["decision"] == expected_decision.value

    again = _redeliver(cluster, lost, key=f"redeliver-{outcome.lower()}-2")
    assert again.stage is expected_stage
    assert _op_events(engine, op_id) == after_evs


def test_polling_alone_settles_after_stop_before_confirmed(
    fresh_real_cluster: NodeTestCluster, monkeypatch: pytest.MonkeyPatch
) -> None:
    """R5: polling settles after a crash, and a later reconcile adds BOM and ledger receipt quietly."""
    engine, op_id = _setup_unknown_with_closed_holds(fresh_real_cluster, monkeypatch, "r5")
    for _ in range(2):
        engine.status.sync_holds_and_clock()
        _assert_complete(engine)

    # Polling alone settled the payment without the spending BOM or the ledger's PAY_HOLD receipt.
    settled = _payment(engine)
    assert settled["decision"] == Decision.ALLOW.value
    assert settled["sub_state"] is None and settled["reason_codes"] == []
    op_view = fresh_real_cluster.sam.app_client.get_operation(op_id)
    assert op_view.stage is Stage.SETTLED and op_view.decision is Decision.ALLOW
    assert op_view.sub_state is None and op_view.reason_codes == []
    assert settled["bom_revision_digest"] is None
    poll_receipts = {r["receipt_digest"] for r in settled["receipts"]}
    assert len(poll_receipts) == 1
    ledger_op = engine.ledger.get_ledger_operation(op_id, account_id="sam")
    assert ledger_op.status == "FINAL" and ledger_op.receipt is not None
    ledger_receipt = digest_text(record_digest("vouch.receipt", ledger_op.receipt))
    assert ledger_receipt not in poll_receipts

    before_history = engine.store.get_operation_history(op_id)
    before_op_evs = _op_events(engine, op_id)
    # A node of an earlier version left the decision open when it settled a payment by polling.
    unclear = {"decision": "INDETERMINATE", "sub_state": "PENDING", "reason_codes": ["EFFECT_UNKNOWN"]}
    engine.store.save_operation({**settled, **unclear})

    for key in ("r5-reconcile-1", "r5-reconcile-2"):
        resp = fresh_real_cluster.sam.app_client.reconcile_operation(op_id, idempotency_key=key)
        assert resp.stage is Stage.SETTLED and resp.decision is Decision.ALLOW
        assert resp.reason_codes == [] and resp.exposure == []
        assert resp.bom_revision_digest
        payment = _payment(engine)
        assert payment["stage"] == Stage.SETTLED.value and payment["decision"] == Decision.ALLOW.value
        assert payment["reason_codes"] == [] and payment["exposure"] == []
        assert payment["bom_revision_digest"] == resp.bom_revision_digest
        assert engine.store.get_bom(payment["bom_revision_digest"]) is not None
        digests = {r["receipt_digest"] for r in payment["receipts"]}
        assert ledger_receipt in digests and poll_receipts <= digests and len(payment["receipts"]) == 2
        assert {r.receipt_digest for r in resp.receipts} == digests
        assert engine.store.get_operation_history(op_id) == before_history
        assert _op_events(engine, op_id) == before_op_evs


def test_final_receipt_names_bom_saved_before_settle_tx(
    fresh_real_cluster: NodeTestCluster, monkeypatch: pytest.MonkeyPatch
) -> None:
    """receipt.final carries the bom_revision_digest present when the settle transaction runs."""
    engine, op_id = _setup_unknown_with_closed_holds(fresh_real_cluster, monkeypatch, "bom-race")
    store = engine.store

    real_get = store.get_operation
    armed = True
    reconciled: list[OperationResponse] = []

    def reconcile_after_first_read(operation_id: str) -> dict[str, Any] | None:
        nonlocal armed
        row = real_get(operation_id)
        holds = store.list_known_holds()
        if (
            armed
            and operation_id == op_id
            and row is not None
            and row["bom_revision_digest"] is None
            and holds
            and all(h["state"] in {"SETTLED", "RELEASED"} for h in holds)
        ):
            armed = False
            reconciled.append(
                engine.reconcile_operation(_caller(engine), op_id, ReconcileRequest(), idempotency_key="mid-poll-rec")
            )
        return row

    with monkeypatch.context() as patch:
        patch.setattr(store, "get_operation", reconcile_after_first_read)
        engine.status.sync_holds_and_clock()

    assert len(reconciled) == 1
    assert reconciled[0].stage is Stage.CONFIRMED and reconciled[0].bom_revision_digest
    payment = _payment(engine)
    assert payment["stage"] == Stage.SETTLED.value
    assert payment["bom_revision_digest"] == reconciled[0].bom_revision_digest
    assert store.get_bom(payment["bom_revision_digest"]) is not None
    [final_ev] = _receipts(engine)
    assert final_ev["payload"]["bom_revision_digest"] == payment["bom_revision_digest"]
    history = store.get_operation_history(op_id)
    assert all(a["to_stage"] == b["from_stage"] for a, b in zip(history, history[1:], strict=False))
    [confirmed_ev] = _stage_events(engine, op_id, Stage.CONFIRMED.value)
    assert int(confirmed_ev["seq"]) < int(final_ev["seq"])


@pytest.mark.parametrize("action", ["reconcile", "redeliver"])
def test_no_ledger_answer_while_poll_settles_returns_settled(
    fresh_real_cluster: NodeTestCluster, monkeypatch: pytest.MonkeyPatch, action: str
) -> None:
    """When get_ledger_operation fails after a poll settles the payment, both calls answer SETTLED and send nothing."""
    engine, op_id = _setup_unknown_with_closed_holds(fresh_real_cluster, monkeypatch, f"no-answer-{action}")
    # Not through the application's GET: that polls the ledger and would settle the payment too early.
    op_view = engine.gate_runner._op_row_to_response(_payment(engine))
    assert op_view.stage is Stage.UNKNOWN
    real_submit = engine.ledger.submit_ledger_op
    settled_once = False
    submit_calls = 0

    def settle_then_fail(*_args: Any, **_kw: Any) -> Any:
        nonlocal settled_once
        if not settled_once:
            assert _payment(engine)["stage"] == Stage.UNKNOWN.value
            settled_once = True
            engine.status.sync_holds_and_clock()
        raise httpx.ConnectError("ledger unavailable")

    def count_submit(*args: Any, **kw: Any) -> Any:
        nonlocal submit_calls
        submit_calls += 1
        return real_submit(*args, **kw)

    key = f"no-answer-{action}-key"
    with monkeypatch.context() as patch:
        patch.setattr(engine.ledger, "get_ledger_operation", settle_then_fail)
        patch.setattr(engine.ledger, "submit_ledger_op", count_submit)
        if action == "reconcile":
            first = fresh_real_cluster.sam.app_client.reconcile_operation(op_id, idempotency_key=key)
            second = fresh_real_cluster.sam.app_client.reconcile_operation(op_id, idempotency_key=key)
        else:
            first = _redeliver(fresh_real_cluster, op_view, key=key)
            second = _redeliver(fresh_real_cluster, op_view, key=key)

    assert settled_once and submit_calls == 0
    for resp in (first, second):
        assert resp.stage is Stage.SETTLED and resp.decision is Decision.ALLOW
        assert resp.sub_state is None and resp.reason_codes == []
    assert second == first
    _assert_complete(engine)


def test_a_payment_settled_just_before_the_second_sending_is_not_sent(
    fresh_real_cluster: NodeTestCluster, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A poll settles the payment after the check of the authority: no bytes go out, and no REDISPATCH is written."""
    engine, op_id = _setup_unknown_with_closed_holds(fresh_real_cluster, monkeypatch, "late-poll")
    op_view = engine.gate_runner._op_row_to_response(_payment(engine))
    sent: list[str] = []

    def no_answer(*_args: Any, **_kw: Any) -> Any:
        raise httpx.ConnectError("ledger unavailable")

    def poll_instead_of_check(_op: dict[str, Any]) -> None:
        assert _payment(engine)["stage"] == Stage.UNKNOWN.value
        engine.status.sync_holds_and_clock()

    def note_sending(body: Any, **_kw: Any) -> Any:
        sent.append(body.operation_id)
        raise httpx.ConnectError("ledger unavailable")

    with monkeypatch.context() as patch:
        patch.setattr(engine.ledger, "get_ledger_operation", no_answer)
        patch.setattr(engine.ledger, "submit_ledger_op", note_sending)
        patch.setattr(engine.gate_runner, "_require_current_authority", poll_instead_of_check)
        resp = _redeliver(fresh_real_cluster, op_view, key="late-poll-redeliver")
    assert sent == []
    assert resp.stage is Stage.SETTLED and resp.decision is Decision.ALLOW
    history = engine.store.get_operation_history(op_id)
    assert history[-1]["event_name"] == "SETTLE" and "REDISPATCH" not in [row["event_name"] for row in history]
    _assert_complete(engine)


@pytest.mark.parametrize("poll_between", [True, False], ids=["poll in between", "no poll"])
def test_concurrent_reconcile_adds_and_tells_nothing_twice(
    fresh_real_cluster: NodeTestCluster, monkeypatch: pytest.MonkeyPatch, poll_between: bool
) -> None:
    """A slower reconcile does not replace the BOM that receipt.final names, and announces nothing again."""
    monkeypatch.setitem(ACT1_DEFAULT_PROTOCOL_TERMS["holds"][0], "max_hold_epochs", str(FIRST_ENDS))
    pinned = _setup_accepted_terms(fresh_real_cluster, suffix="two-rec-bom")
    _drop_ack(fresh_real_cluster, "drop-two-rec-bom")
    pay = fresh_real_cluster.sam.app_client.submit_draft(
        _pay_draft(pinned.term_cid, "two-rec-bom"), idempotency_key="two-rec-bom"
    )
    assert pay.stage is Stage.UNKNOWN
    fresh_real_cluster.advance_clock(1)
    _close_on_the_ledger(fresh_real_cluster)

    engine = fresh_real_cluster.sam.engine
    store = engine.store
    real_build = engine.gate_runner._build_spending_bom
    fired = False
    bom_b: str | None = None
    resp_a: OperationResponse | None = None

    def interleave_reconcile_a(*args: Any, **kw: Any) -> str:
        nonlocal fired, bom_b, resp_a
        digest = real_build(*args, **kw)
        if not fired:
            fired = True
            bom_b = digest
            resp_a = engine.reconcile_operation(
                _caller(engine), pay.operation_id, ReconcileRequest(), idempotency_key="two-rec-a"
            )
            if poll_between:
                engine.status.sync_holds_and_clock()
        return digest

    with monkeypatch.context() as patch:
        patch.setattr(engine.gate_runner, "_build_spending_bom", interleave_reconcile_a)
        resp_b = engine.reconcile_operation(
            _caller(engine), pay.operation_id, ReconcileRequest(), idempotency_key="two-rec-b"
        )

    assert fired and resp_a is not None
    assert resp_a.stage is Stage.CONFIRMED and resp_a.bom_revision_digest is not None
    # Two calls to _build_spending_bom capture distinct decision revisions, so their BOM digests differ.
    assert bom_b is not None and bom_b != resp_a.bom_revision_digest
    assert resp_b.stage is (Stage.SETTLED if poll_between else Stage.CONFIRMED)
    engine.status.sync_holds_and_clock()
    payment = _payment(engine)
    assert payment["stage"] == Stage.SETTLED.value and len(payment["receipts"]) == 2
    assert len(_stage_events(engine, pay.operation_id, Stage.CONFIRMED.value)) == 1
    names = [row["event_name"] for row in store.get_operation_history(pay.operation_id)]
    assert (names.count("CONFIRM"), names.count("SETTLE")) == (1, 1)
    [final_ev] = _receipts(engine)
    expected_bom = resp_a.bom_revision_digest
    assert payment["bom_revision_digest"] == expected_bom
    assert final_ev["payload"]["bom_revision_digest"] == expected_bom
    assert resp_b.bom_revision_digest == expected_bom
    assert store.get_bom(expected_bom) is not None


def _unknown_quote_accept(cluster: NodeTestCluster) -> tuple[str, str]:
    """Publish and offer terms, then lose the acknowledgement of their acceptance."""
    cluster.ensure_alex_provider_mandate()
    cluster.ensure_sam_buyer_mandate()
    schema = cluster.alex.app_client.register_app_schema(
        AppSchemaRegisterRequest(schema_document={"type": "object"}),
        idempotency_key="more-schema",
    )
    app_terms = copy.deepcopy(ACT1_DEFAULT_APP_TERMS)
    app_terms["app_schema_cid"] = schema.app_schema_cid
    proto = cluster.alex.app_client.registered_act1_terms()
    if cluster.genesis.initial_bond_terms:
        proto["bond_ref"] = next(iter(cluster.genesis.initial_bond_terms))
    proto["holds"][0]["default_action"] = "settle"
    proto["holds"][0]["settle_slot"] = proto["observation_slots"][0]
    proto["holds"][1]["default_action"] = "release"
    proto["holds"][1]["claim_window_epochs"] = "24"
    pinned = cluster.alex.app_client.submit_terms_draft(
        TermsDraftRequest(
            protocol_terms=ProtocolTermsInput.model_validate(proto),
            app_terms=AppTermsObject.model_validate(app_terms),
        ),
        idempotency_key="more-terms",
    )
    for proposal_id, kind, purpose, scope in (
        ("more-publish", ActionKind.PUBLISH, "openstay:discover", "openstay:region_coarse"),
        ("more-offer", ActionKind.QUOTE_OFFER, "openstay:quote", "openstay:terms_summary"),
    ):
        response = cluster.alex.app_client.submit_draft(
            DraftIntentRequest(
                proposal_id=proposal_id,
                action_kind=kind,
                recipient_authority_id="sam",
                purpose=purpose,
                data_scope=[scope],
                proposed_params=DraftProposedParams(term_cid=pinned.term_cid),
                expires_at="200",
            ),
            idempotency_key=proposal_id,
        )
        assert response.decision is Decision.ALLOW
        assert response.stage is Stage.CONFIRMED

    assert cluster.sam.engine.store.get_pinned_terms(pinned.term_cid) is None
    _drop_ack(cluster, "more-drop-accept")
    accepted = cluster.sam.app_client.submit_draft(
        DraftIntentRequest(
            proposal_id="more-accept",
            action_kind=ActionKind.QUOTE_ACCEPT,
            recipient_authority_id="alex",
            purpose="openstay:book",
            data_scope=["openstay:terms_summary"],
            proposed_params=DraftProposedParams(term_cid=pinned.term_cid),
            expires_at="200",
        ),
        idempotency_key="more-accept",
    )
    assert accepted.stage is Stage.UNKNOWN
    assert cluster.sam.engine.store.get_pinned_terms(pinned.term_cid) is None
    return accepted.operation_id, pinned.term_cid


def test_peer_confirm_hook_crash_leaves_operation_open(
    cluster: NodeTestCluster, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A crash before pinning terms leaves QUOTE_ACCEPT open for a complete retry.

    This guards hook ordering: if the hook ran after saving the outcome, the crash would save
    CONFIRMED and the terms would never be pinned.
    """
    op_id, term_cid = _unknown_quote_accept(cluster)
    engine = cluster.sam.engine

    def stop_pinning(*_args: Any, **_kwargs: Any) -> None:
        raise Crash

    with monkeypatch.context() as patch:
        patch.setattr(GateRunner, "_pin_accepted_peer_terms", stop_pinning)
        with pytest.raises(Crash):
            engine.reconcile_operation(
                _caller(engine), op_id, ReconcileRequest(), idempotency_key="more-peer-rec-1"
            )

    node = cluster.restart_node("sam")
    row = node.engine.store.get_operation(op_id)
    assert row is not None and row["stage"] == Stage.UNKNOWN.value
    assert node.engine.store.get_pinned_terms(term_cid) is None
    assert [ev for ev in _op_events(node.engine, op_id) if ev["payload"].get("stage") == "CONFIRMED"] == []

    reconciled = node.engine.reconcile_operation(
        _caller(node.engine), op_id, ReconcileRequest(), idempotency_key="more-peer-rec-2"
    )
    assert reconciled.stage is Stage.CONFIRMED
    assert node.engine.store.get_pinned_terms(term_cid) is not None
    confirmed = [ev for ev in _op_events(node.engine, op_id) if ev["payload"].get("stage") == "CONFIRMED"]
    assert len(confirmed) == 1


def test_recovery_stage_and_history_survive_restart_together(
    cluster: NodeTestCluster, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A crash at CRASH_RECOVERY rolls back UNKNOWN with its history row before another restart."""
    pinned = _setup_accepted_terms(cluster, suffix="more-recovery")
    engine = cluster.sam.engine

    def stop_sending(*_args: Any, **_kwargs: Any) -> Any:
        raise Crash

    with monkeypatch.context() as patch:
        patch.setattr(engine.ledger, "submit_ledger_op", stop_sending)
        with pytest.raises(Crash):
            engine.submit_draft(
                _caller(engine), _pay_draft(pinned.term_cid, "more-recovery-pay"),
                idempotency_key="more-recovery-pay",
            )
    op_id = _payment(engine)["operation_id"]
    assert _payment(engine)["stage"] == Stage.DISPATCHED.value

    real_append = NodeStore.append_operation_history

    def stop_recovery(self: NodeStore, **kwargs: Any) -> int:
        if kwargs.get("event_name") == "CRASH_RECOVERY":
            raise Crash
        return real_append(self, **kwargs)

    with monkeypatch.context() as patch:
        patch.setattr(NodeStore, "append_operation_history", stop_recovery)
        with pytest.raises(Crash):
            cluster.restart_node("sam")

    # The failed build rolls back its write transaction, so the next restart can open the store.
    store = cluster.restart_node("sam").engine.store
    row = store.get_operation(op_id)
    assert row is not None and row["stage"] == Stage.UNKNOWN.value
    history = store.get_operation_history(op_id)
    recoveries = [item for item in history if item["event_name"] == "CRASH_RECOVERY"]
    assert len(recoveries) == 1
    assert (recoveries[0]["from_stage"], recoveries[0]["to_stage"]) == (
        Stage.DISPATCHED.value, Stage.UNKNOWN.value
    )
    assert all(a["to_stage"] == b["from_stage"] for a, b in zip(history, history[1:], strict=False))


def test_transferred_settled_payment_skips_ledger_lookup(
    fresh_real_cluster: NodeTestCluster, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A transferred settled payment stays unchanged; clearing its marker restores evidence lookup."""
    engine, op_id = _setup_unknown_with_closed_holds(fresh_real_cluster, monkeypatch, "carried")
    for _ in range(2):
        engine.status.sync_holds_and_clock()

    settled = _payment(engine)
    assert settled["stage"] == Stage.SETTLED.value and settled["bom_revision_digest"] is None
    store = engine.store
    store.set_meta("transferred_operation", op_id)
    before = store.get_operation(op_id)
    assert before is not None
    lookups: list[str] = []
    real_lookup = engine.ledger.get_ledger_operation

    def counted_lookup(operation_id: str, **kwargs: Any) -> Any:
        lookups.append(operation_id)
        return real_lookup(operation_id, **kwargs)

    monkeypatch.setattr(engine.ledger, "get_ledger_operation", counted_lookup)
    answer = engine.reconcile_operation(
        _caller(engine), op_id, ReconcileRequest(), idempotency_key="more-transferred-rec-1"
    )
    assert answer.stage is Stage.SETTLED
    assert lookups == []
    assert store.get_operation(op_id) == before

    store.set_meta("transferred_operation", "")
    answer = engine.reconcile_operation(
        _caller(engine), op_id, ReconcileRequest(), idempotency_key="more-transferred-rec-2"
    )
    assert answer.stage is Stage.SETTLED
    assert lookups == [op_id]
    assert answer.bom_revision_digest
    saved = store.get_operation(op_id)
    assert saved is not None and saved["bom_revision_digest"] == answer.bom_revision_digest
    assert store.get_bom(answer.bom_revision_digest) is not None

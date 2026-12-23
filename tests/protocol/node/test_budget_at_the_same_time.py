"""Two threads of one node change the budget record at the same time. Neither may undo what the other did.

One thread closes or gives back an earlier reservation. It stops after it has read the record, and a
draft of the other thread reserves in that moment. Before, the first thread then saved what it had
read, and the new reservation was gone: the agent could spend the same limit twice.
"""

from __future__ import annotations

import threading
from collections.abc import Callable
from concurrent.futures import Future, ThreadPoolExecutor
from typing import Any

import pytest
from wwaa_core.broker.budget import BudgetKey, BudgetReservation, reserve
from wwaa_core.dst import FIXTURE_ASSET_ID
from wwaa_core.errors import Stage
from wwaa_services.agent_node.api_contract import CallerAuth, DraftIntentRequest

from tests.protocol.node.conftest import NodeHandle, NodeTestCluster
from tests.protocol.node.test_ask_the_owner import HIGHEST, REAL, Dispute
from tests.protocol.node.test_r5_ruling19_events_spine import _setup_open_act1_holds

EARLIER = "earlier"  # an operation, whose reservation ends while the draft reserves
WHOLE_PRICE = 500_402_792  # what the node reserves for the payment with its two holds


def make_earlier_reservation(node: NodeHandle, term_cid: str) -> dict[str, Any]:
    key = BudgetKey(node.account_id, "budget-earlier", FIXTURE_ASSET_ID)
    store = node.engine.store
    info = {
        "reservation_id": "res:earlier", "budget_authority_id": key.budget_authority_id,
        "asset_id": key.asset_id, "amount": "5", "fee_amount": "0", "term_cid": None,
    }
    with store.write_tx():
        store.save_budget_ledger(reserve(
            store.load_budget_ledger(node.account_id),
            BudgetReservation("res:earlier", key, EARLIER, 5),
            5,
        ))
        store.save_operation({
            "operation_id": EARLIER, "original_operation_id": EARLIER, "proposal_id": EARLIER,
            "action_kind": "PAY_HOLD", "stage": "CONFIRMED", "decision": "ALLOW", "sub_state": None,
            "reason_codes": [], "term_cid": term_cid, "budget_reservation": info,
            "exposure": [{"asset_id": key.asset_id, "exponent": 6, "amount": "5"}],
            "signer_invoked": True, "reconciled": False, "dispatched_envelope": None,
            "target_kind": "ledger", "target_endpoint": "nobody", "recorded_epoch": 0,
        })
    return {**info, "term_cid": term_cid}


def closes(node: NodeHandle, info: dict[str, Any]) -> None:
    """The holds of an earlier payment have ended, and the node books what it cost."""
    epoch = node.engine.status.current_ledger_epoch(allow_cached=True)
    node.engine.status._finalize_operation_after_holds(EARLIER, info["term_cid"], [], epoch, {})


def gives_back(node: NodeHandle, info: dict[str, Any]) -> None:
    """The signer or the ledger has refused an earlier payment."""
    node.engine.gate_runner._release_budget_reservation(info)


def draft_while_the_other_thread_has_read(
    node: NodeHandle, monkeypatch: pytest.MonkeyPatch, other: Callable[[], None], body: DraftIntentRequest
) -> Any:
    """Send the draft. When its gate has said yes, and before it reserves, ``other`` reads the record and stops."""
    engine, has_read, has_reserved = node.engine, threading.Event(), threading.Event()
    load, save = engine.store.load_budget_ledger, engine.store.save_budget_ledger
    look = engine.gate_runner.evaluate_only
    started: list[Future[None]] = []
    drafting = threading.get_ident()

    def load_and_stop(principal_id: str) -> Any:
        ledger = load(principal_id)
        if threading.get_ident() != drafting and not has_read.is_set():
            has_read.set()
            # A thread that reads inside its transaction lets no other one reserve. Then this wait runs out.
            has_reserved.wait(1.5)
        return ledger

    def save_and_tell(ledger: Any) -> None:
        save(ledger)
        if threading.get_ident() == drafting:
            has_reserved.set()

    def look_then_start_the_other(*args: Any, **kwargs: Any) -> Any:
        seen = look(*args, **kwargs)
        if not started:
            started.append(pool.submit(other))
            assert has_read.wait(20), "the other thread never read the record"
        return seen

    caller = CallerAuth(
        account_id=node.account_id, node_id=node.engine.node_id, app_id=f"{node.account_id}-app", capabilities=["draft"]
    )
    with ThreadPoolExecutor(1) as pool, monkeypatch.context() as patch:
        patch.setattr(engine.store, "load_budget_ledger", load_and_stop)
        patch.setattr(engine.store, "save_budget_ledger", save_and_tell)
        patch.setattr(engine.gate_runner, "evaluate_only", look_then_start_the_other)
        done = engine.submit_draft(caller, body, idempotency_key=f"race-{body.proposal_id}")
        assert has_reserved.is_set()
        started[0].result(timeout=20)
    return done


def record(node: NodeHandle) -> tuple[dict[str, int], dict[str, int]]:
    """Return what is reserved, by operation, and what is spent, by budget."""
    ledger = node.engine.store.load_budget_ledger(node.account_id)
    return (
        {held.operation_id: held.amount for _, held in ledger.reservations},
        {key.budget_authority_id: amount for key, amount in ledger.spent if amount},
    )


@pytest.mark.parametrize("other", [closes, gives_back])
def test_the_reservation_of_a_payment_remains(
    fresh_real_cluster: NodeTestCluster, monkeypatch: pytest.MonkeyPatch, other: Callable[..., None]
) -> None:
    sam = fresh_real_cluster.sam
    send, paid = sam.app_client.submit_draft, []

    def pay_in_a_race(body: DraftIntentRequest, *, idempotency_key: str) -> Any:
        if body.action_kind.value != "PAY_HOLD":
            return send(body, idempotency_key=idempotency_key)
        info = make_earlier_reservation(sam, str(body.proposed_params.term_cid))
        paid.append(draft_while_the_other_thread_has_read(sam, monkeypatch, lambda: other(sam, info), body))
        return paid[0]

    monkeypatch.setattr(sam.app_client, "submit_draft", pay_in_a_race)
    _setup_open_act1_holds(fresh_real_cluster, suffix="race")

    assert paid[0].stage is Stage.CONFIRMED
    assert record(sam) == ({paid[0].operation_id: WHOLE_PRICE}, {})


@pytest.mark.parametrize("other", [closes, gives_back])
def test_the_reservation_of_a_fault_remains_and_its_cost_is_spent(
    fresh_real_cluster: NodeTestCluster, monkeypatch: pytest.MonkeyPatch, other: Callable[..., None]
) -> None:
    dispute = Dispute(fresh_real_cluster)
    alex = fresh_real_cluster.alex
    dispute.limit(alex, HIGHEST)
    told = dispute.propose()
    body = dispute.body(alex, "accept", fault_authority_id="alex", disposition_digest=told["disposition_digest"])
    info = make_earlier_reservation(alex, dispute.term_cid)

    seen: list[dict[str, int]] = []
    sign = alex.engine.signer.sign_gated_send
    monkeypatch.setattr(
        alex.engine.signer, "sign_gated_send", lambda *a, **k: (seen.append(record(alex)[0]), sign(*a, **k))[1]
    )
    done = draft_while_the_other_thread_has_read(alex, monkeypatch, lambda: other(alex, info), body)

    assert done.stage is Stage.CONFIRMED, done.reason_codes
    [while_signing] = seen
    assert while_signing[done.operation_id] == HIGHEST, "nothing else can use the limit while the fault is on its way"
    assert record(alex) == ({}, {"budget-dispute-alex": REAL})

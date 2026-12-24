"""A payment opens two holds. The payer's node ends at some point while it records them."""

from __future__ import annotations

from typing import Any

import pytest
from wwaa_core.demurrage_q64 import value_at
from wwaa_core.errors import Stage
from wwaa_core.vouch.holds import open_hold
from wwaa_services.agent_node.api_contract import CallerAuth, DraftIntentRequest

from tests.protocol.node.conftest import NodeTestCluster
from tests.protocol.node.test_r5_ruling19_events_spine import _setup_open_act1_holds
from tests.stubnode.act1 import ACT1_DEFAULT_PROTOCOL_TERMS

HOLDS = ["hold-act1-primary", "hold-act1-secondary"]
FIRST_ENDS, SECOND_ENDS = 72, 168
# What the rules for holds say that Sam pays: all of the first, and of the second what time took away.
FIRST = open_hold(400_000_000, 0, FIRST_ENDS).hold.account
SECOND = open_hold(100_000_000, 0, SECOND_ENDS, claim_window=24).hold.account
COST = FIRST.booked + SECOND.booked - value_at(SECOND, SECOND_ENDS)

# The calls of the node's store and memory that follow the ledger's answer, in their order.
POINTS = {
    "before the first record": ("upsert_known_hold", 1),
    "between the two records": ("upsert_known_hold", 2),
    "after the second record": ("promote_own_state_record", 1),
    "inside the first note in memory": ("_sign_spine_decision", 1),
    "after the first note in memory": ("promote_own_state_record", 2),
    "before the record of what was spent": ("build_spending_bom", 1),
    "inside the record of what was spent": ("save_bom", 1),
}
# When the node looks at the payment again, and what it then knows of the holds, if it knows them.
ASKED = {
    "at once": (0, ["OPEN", "OPEN"]),
    "after the first hold has closed": (80, ["SETTLED", "OPEN"]),
    "after both have closed": (200, ["SETTLED", "RELEASED"]),
}


class Crash(BaseException):
    """The node's process ends here. No handler for ordinary errors sees it."""


@pytest.mark.parametrize("asked", ASKED)
@pytest.mark.parametrize("point", ["no crash", *POINTS])
def test_no_hold_is_forgotten(
    fresh_real_cluster: NodeTestCluster, monkeypatch: pytest.MonkeyPatch, point: str, asked: str
) -> None:
    monkeypatch.setitem(ACT1_DEFAULT_PROTOCOL_TERMS["holds"][0], "max_hold_epochs", str(FIRST_ENDS))
    cluster = fresh_real_cluster
    if point == "no crash":
        _setup_open_act1_holds(cluster, suffix="two")
    else:
        name, nth = POINTS[point]
        engine = cluster.sam.engine
        owner = engine.store if hasattr(engine.store, name) else engine.memory
        real, calls = getattr(owner, name), []

        def stop(*args: Any, **kwargs: Any) -> Any:
            if any(o["action_kind"] == "PAY_HOLD" for o in engine.store.list_operations()):
                calls.append(name)
            if len(calls) == nth:
                raise Crash
            return real(*args, **kwargs)

        def without_http(body: DraftIntentRequest, *, idempotency_key: str) -> Any:
            """The web layer in between runs in a thread of its own, which would never end."""
            caller = CallerAuth(account_id="sam", node_id="sam-node", app_id="sam-app", capabilities=["draft"])
            return engine.submit_draft(caller, body, idempotency_key=idempotency_key)

        with monkeypatch.context() as patch, pytest.raises(Crash):
            patch.setattr(cluster.sam.app_client, "submit_draft", without_http)
            patch.setattr(owner, name, stop)
            _setup_open_act1_holds(cluster, suffix="two")
        cluster.restart_node("sam")

    def known() -> dict[str, str]:
        return {h["hold_id"]: h["state"] for h in cluster.sam.engine.store.list_known_holds()}

    def budget() -> tuple[int, int]:
        ledger = cluster.sam.engine.store.load_budget_ledger("sam")
        return sum(v for _, v in ledger.spent), sum(r.amount for _, r in ledger.reservations)

    assert known() in ({}, dict.fromkeys(HOLDS, "OPEN")), "all or none"
    [payment] = [o for o in cluster.sam.engine.store.list_operations() if o["action_kind"] == "PAY_HOLD"]
    hours, expected = ASKED[asked]
    states = dict(zip(HOLDS, expected, strict=True))
    if hours:
        cluster.advance_clock(hours)
        cluster.sam.app_client.get_principal()
    assert known() in ({}, states)
    spent, reserved = budget()
    assert spent == COST or reserved >= COST, "the owner's limit never counts less than the payment costs"

    was_known = bool(known())
    cluster.sam.app_client.reconcile_operation(payment["operation_id"], idempotency_key="look")
    if was_known:
        assert known() == states, "a hold that has closed is not opened again"
    cluster.sam.app_client.get_principal()
    assert known() == states
    cluster.advance_clock(200)
    cluster.sam.app_client.get_principal()

    assert known() == dict(zip(HOLDS, ["SETTLED", "RELEASED"], strict=True))
    assert cluster.sam.engine.store.get_operation(payment["operation_id"])["stage"] == Stage.SETTLED.value
    assert budget() == (COST, 0)
    closed = [
        e.payload["hold_id"]
        for e in cluster.sam.app_client.get_events(limit=200).events
        if e.kind == "hold.updated" and e.payload["state"] != "OPEN"
    ]
    assert sorted(closed) == HOLDS, "the app hears of each hold once"

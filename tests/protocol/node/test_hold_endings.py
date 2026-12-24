"""How a node reports a hold that did not simply settle or go back.

Ledger: FakeLedgerSequencer up to the open holds; their endings are replayed as the ledger would answer.
Every figure must come from the postings (Ruling 20), and a coverage breach is never settled or returned.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest
from wwaa_core.actions import ActionKind
from wwaa_core.canonical import format_display, parse_amount
from wwaa_core.dst import FIXTURE_ASSET_ID
from wwaa_ledger.txtypes import LedgerOp
from wwaa_services.ledger_node.contract import LedgerHoldResponse, LedgerOpenClaim

from tests.protocol.node.conftest import NodeTestCluster
from tests.protocol.node.test_r5_ruling19_events_spine import _setup_open_act1_holds

PRIMARY, SECONDARY = "hold-act1-primary", "hold-act1-secondary"


def _tx(op: str, hold_id: str, locked: int, credits: dict[str, int]) -> dict[str, Any]:
    """One balanced payout: what is neither credited here nor returned to the bond is decay."""
    decay = locked - sum(credits.values())
    postings = [{"account_ref": f"hold:{hold_id}", "direction": "DEBIT", "amount": str(locked)}]
    postings += [{"account_ref": ref, "direction": "CREDIT", "amount": str(amount)} for ref, amount in credits.items()]
    if decay:
        postings.append({"account_ref": "commons:collector", "direction": "CREDIT", "amount": str(decay)})
    return {"op": op, "postings": postings}


class _Endings:
    """Answer the reads of both nodes as if the ledger had closed the named holds."""

    def __init__(self, cluster: NodeTestCluster) -> None:
        self.nodes = (cluster.sam, cluster.alex)
        self.holds: dict[str, LedgerHoldResponse] = {}
        self.txs: list[dict[str, Any]] = []
        self.history_fails = False
        self.original = cluster.sam.engine.ledger.get_ledger_hold
        for node in self.nodes:
            node.engine.ledger.get_ledger_hold = self._hold
            node.engine.ledger.get_ledger_journal = self._journal

    def _hold(self, hold_id: str) -> LedgerHoldResponse:
        return self.holds.get(hold_id) or self.original(hold_id)

    def _journal(self, *, after_seq: str | None = None, limit: int = 50, op: LedgerOp | None = None) -> Any:
        if self.history_fails:
            raise RuntimeError("ledger transport down")
        assert op is not None and after_seq is None and limit == 200
        rows = [
            SimpleNamespace(checkpoint_seq="1", transaction=tx, payer_amount=str(sum(
                int(p["amount"]) for p in tx["postings"]
                if (p["account_ref"], p["direction"]) == ("spendable:sam", "CREDIT")
            )))
            for tx in self.txs if tx["op"] == op.value
        ]
        return SimpleNamespace(entries=rows, has_more=False, next_after_seq=None)

    def close(self, hold_id: str, state: str, *txs: dict[str, Any], **changes: Any) -> LedgerHoldResponse:
        opened = self.original(hold_id)
        assert opened.state == "OPEN"
        self.txs.extend(txs)
        self.holds[hold_id] = opened.model_copy(
            update={"state": state, "booked": "0", "live_amount": "0", "principal_amount": "0", **changes}
        )
        return opened


@pytest.fixture
def endings(cluster: NodeTestCluster) -> _Endings:
    _setup_open_act1_holds(cluster, suffix="endings")
    return _Endings(cluster)


def _last_event(node: Any, hold_id: str) -> dict[str, Any]:
    node.app_client.list_holds()
    events = [ev for ev in node.app_client.get_events(limit=200).events if ev.kind == "hold.updated"]
    return next(ev.payload for ev in reversed(events) if ev.payload.get("hold_id") == hold_id)


def _amounts(payload: dict[str, Any]) -> dict[str, int]:
    figures = {key: parse_amount(value) for key, value in payload.items() if f"{key}_display" in payload}
    for key, value in figures.items():
        assert payload[f"{key}_display"] == format_display(value, FIXTURE_ASSET_ID)
    return {key: value for key, value in figures.items() if key not in {"principal_amount", "locked_amount"}}


def test_a_disposition_names_what_each_party_got(cluster: NodeTestCluster, endings: _Endings) -> None:
    locked = parse_amount(endings.original(SECONDARY).locked_amount)
    endings.close(
        SECONDARY,
        "RELEASED",
        _tx("HOLD_DISPOSE", SECONDARY, locked, {"spendable:alex": 30_000_000, "spendable:sam": 70_020_000}),
        bond_lien_released="89554",
    )
    for node in (cluster.sam, cluster.alex):
        payload = _last_event(node, SECONDARY)
        assert payload["state"] == "RELEASED"
        assert _amounts(payload) == {
            "payee_amount": 30_000_000,
            "returned": 70_020_000,
            "demurrage": locked - 100_020_000,
            "bond_lien_released": 89_554,
        }


def test_a_refund_after_a_breach_names_what_the_payer_got(cluster: NodeTestCluster, endings: _Endings) -> None:
    """The seller's lien made the decay good. A new calculation from the terms would show the decayed amount."""
    locked = parse_amount(endings.original(SECONDARY).locked_amount)
    tx = _tx("HOLD_REFUND_BREACH", SECONDARY, locked, {"spendable:sam": locked})
    tx["postings"] += [
        {"account_ref": f"lien:{SECONDARY}", "direction": "DEBIT", "amount": "89595"},
        {"account_ref": "bond_free:alex", "direction": "CREDIT", "amount": "30000"},
        {"account_ref": "commons:collector", "direction": "CREDIT", "amount": "59595"},
    ]
    endings.close(SECONDARY, "RELEASED", tx, bond_lien_released="30000")
    assert _amounts(_last_event(cluster.sam, SECONDARY)) == {
        "payee_amount": 0,
        "returned": locked,
        "demurrage": 0,
        "bond_lien_released": 30_000,
    }


def test_a_plain_release_still_names_only_what_came_back(cluster: NodeTestCluster, endings: _Endings) -> None:
    locked = parse_amount(endings.original(SECONDARY).locked_amount)
    endings.close(
        SECONDARY,
        "RELEASED",
        _tx("HOLD_RELEASE", SECONDARY, locked, {"spendable:sam": locked - 44_767}),
        bond_lien_released="89554",
    )
    assert _amounts(_last_event(cluster.sam, SECONDARY)) == {"returned": locked - 44_767, "demurrage": 44_767}


def test_without_the_history_nothing_is_said_until_it_can_be_read(
    cluster: NodeTestCluster, endings: _Endings
) -> None:
    locked = parse_amount(endings.original(SECONDARY).locked_amount)
    endings.close(SECONDARY, "RELEASED", _tx("HOLD_RELEASE", SECONDARY, locked, {"spendable:sam": locked - 44_767}))
    endings.history_fails = True
    assert [hold.state for hold in cluster.sam.app_client.list_holds().holds] == ["OPEN", "RELEASED"]
    events = cluster.sam.app_client.get_events(limit=200).events
    assert not [ev for ev in events if ev.kind == "hold.updated" and ev.payload["state"] == "RELEASED"]
    endings.history_fails = False
    assert _last_event(cluster.sam, SECONDARY)["state"] == "RELEASED"
    # A history that does not add up to the locked amount is no better than none.
    endings.txs.clear()
    first = parse_amount(endings.original(PRIMARY).locked_amount)
    endings.close(PRIMARY, "SETTLED", _tx("HOLD_SETTLE", PRIMARY, first - 1, {"spendable:alex": 400_000_000}))
    cluster.sam.app_client.list_holds()
    events = cluster.sam.app_client.get_events(limit=200).events
    assert not [ev for ev in events if ev.kind == "hold.updated" and ev.payload["state"] == "SETTLED"]


def test_a_coverage_breach_is_neither_settled_nor_returned(cluster: NodeTestCluster, endings: _Endings) -> None:
    first = parse_amount(endings.original(PRIMARY).locked_amount)
    second = parse_amount(endings.original(SECONDARY).locked_amount)
    operations = cluster.sam.app_client.list_operations().operations
    pay = next(op for op in operations if op.action_kind is ActionKind.PAY_HOLD)
    before = cluster.sam.app_client.get_operation(pay.operation_id)
    endings.close(
        PRIMARY,
        "SETTLED",
        _tx("HOLD_SETTLE", PRIMARY, first, {"spendable:alex": 400_000_000, "spendable:sam": 178_986}),
        bond_lien_released="313418",
    )
    endings.close(
        SECONDARY,
        "COVERAGE_BREACH",
        _tx("HOLD_DISPOSE", SECONDARY, second, {"spendable:alex": 39_990_000, "spendable:sam": 59_985_000}),
        bond_lien_released="60000",
        open_claims=[
            LedgerOpenClaim(account_ref="spendable:alex", amount="10000"),
            LedgerOpenClaim(account_ref="spendable:sam", amount="15000"),
        ],
    )
    # Both parties are told, with the amount that is open and how much of it is secured.
    for node in (cluster.sam, cluster.alex):
        payload = _last_event(node, SECONDARY)
        assert payload["state"] == "COVERAGE_BREACH"
        assert _amounts(payload) == {
            "payee_amount": 39_990_000,
            "returned": 59_985_000,
            "demurrage": second - 99_975_000,
            "bond_lien_released": 60_000,
            "breach_open": 25_000,
            "breach_secured": 0,
        }
        entry = next(hold for hold in node.app_client.list_holds().holds if hold.hold_id == SECONDARY)
        assert entry.state == "COVERAGE_BREACH"
        assert [
            (claim.account_ref, claim.amount, claim.amount_display, claim.secured_amount)
            for claim in entry.open_claims
        ] == [("spendable:alex", "10000", "0.010000 KNC", "0"), ("spendable:sam", "15000", "0.015000 KNC", "0")]

    # The payment does not turn into a settled one and gets no final receipt, but its cost is booked once.
    after = cluster.sam.app_client.get_operation(pay.operation_id)
    assert (after.stage, after.exposure, after.receipts) == (before.stage, [], before.receipts)
    assert str(after.stage.value) == "CONFIRMED" and before.exposure
    events = cluster.sam.app_client.get_events(limit=200).events
    assert not [ev for ev in events if ev.kind == "receipt.final"]
    cost = first + second - 178_986 - 59_985_000
    for _ in range(2):
        budgets = [line for line in cluster.sam.app_client.get_principal().budgets if parse_amount(line.spent_amount)]
        assert [(line.spent_amount, line.held_amount) for line in budgets] == [(str(cost), "0")]
        cluster.sam.app_client.list_holds()


def test_a_coverage_breach_waits_for_a_checked_checkpoint(
    cluster: NodeTestCluster, endings: _Endings, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A breach is told only after its payout rows are covered by a checked checkpoint."""
    locked = parse_amount(endings.original(SECONDARY).locked_amount)
    operations = cluster.sam.app_client.list_operations().operations
    pay = next(op for op in operations if op.action_kind is ActionKind.PAY_HOLD)
    before = cluster.sam.app_client.get_operation(pay.operation_id)
    endings.close(
        SECONDARY,
        "COVERAGE_BREACH",
        _tx("HOLD_DISPOSE", SECONDARY, locked, {"spendable:sam": locked}),
        open_claims=[LedgerOpenClaim(account_ref="spendable:sam", amount="10000")],
    )
    checked = cluster.sam.engine.status.verify_latest_checkpoint()
    assert checked is not None

    def unreachable_checkpoint() -> Any:
        raise TimeoutError("checkpoint out of reach")

    with monkeypatch.context() as patch:
        for node in endings.nodes:
            patch.setattr(node.engine.ledger, "get_latest_checkpoint", unreachable_checkpoint)
        for _ in range(2):
            for node in endings.nodes:
                node.engine.status.sync_holds_and_clock()
                events = node.app_client.get_events(limit=200).events
                assert not [
                    ev for ev in events if ev.kind == "hold.updated" and ev.payload["state"] == "COVERAGE_BREACH"
                ]
            after = cluster.sam.app_client.get_operation(pay.operation_id)
            assert before.exposure and after.exposure == before.exposure

    for node in endings.nodes:
        node.engine.status.sync_holds_and_clock()
        events = node.app_client.get_events(limit=200).events
        [breach] = [
            ev for ev in events if ev.kind == "hold.updated" and ev.payload["state"] == "COVERAGE_BREACH"
        ]
        assert breach.payload["hold_id"] == SECONDARY
        assert breach.verification.verified is True
        assert breach.verification.checkpoint_seq == str(checked.body["sequence"])


def test_what_the_lien_cannot_pay_after_a_proven_fault_is_told_as_an_open_claim(
    cluster: NodeTestCluster, endings: _Endings
) -> None:
    """The lien paid all it had (``late_lien_below_shortfall`` in the golden file); the rest is still owed."""
    locked = parse_amount(endings.original(SECONDARY).locked_amount)
    tx = _tx("HOLD_DISPOSE", SECONDARY, locked, {"spendable:sam": 99_977_634})
    tx["postings"] += [
        {"account_ref": f"lien:{SECONDARY}", "direction": "DEBIT", "amount": "11183"},
        {"account_ref": "spendable:sam", "direction": "CREDIT", "amount": "11183"},
    ]
    endings.close(
        SECONDARY,
        "COVERAGE_BREACH",
        tx,
        bond_lien_released="0",
        open_claims=[LedgerOpenClaim(account_ref="spendable:sam", amount="22368")],
    )
    for node in (cluster.sam, cluster.alex):
        payload = _last_event(node, SECONDARY)
        assert payload["state"] == "COVERAGE_BREACH"
        assert _amounts(payload) == {
            "payee_amount": 0,
            "returned": 99_988_817,
            "demurrage": locked - 99_988_817,
            "bond_lien_released": 0,
            "breach_open": 22_368,
            "breach_secured": 0,
        }
        entry = next(hold for hold in node.app_client.list_holds().holds if hold.hold_id == SECONDARY)
        assert [(claim.account_ref, claim.amount) for claim in entry.open_claims] == [("spendable:sam", "22368")]

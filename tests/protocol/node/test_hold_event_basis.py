"""Basis of hold.updated verification, final-receipt coverage, and earnings checkpoint fallback.

An event says verified only for a checkpoint that the node has checked and that covers the
postings of the hold. These tests run against the real ledger, in the same process.
"""

from __future__ import annotations

import secrets
from collections import Counter
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

import pytest
from wwaa_core.canonical import parse_index
from wwaa_core.dst import FIXTURE_ASSET_EXPONENT, FIXTURE_ASSET_ID
from wwaa_ledger.quorum import SigningProfile, verify_quorum
from wwaa_ledger.txtypes import LedgerOp
from wwaa_services.agent_node.api_contract import AgentEvent
from wwaa_services.agent_node.hooks_contract import ClockAdvanceRequest
from wwaa_services.agent_node.runtime.status import StatusUnavailableError
from wwaa_services.ledger_node.contract import FinalizedCheckpointView

from tests.protocol.node.conftest import NodeTestCluster
from tests.protocol.node.test_final_receipt import (
    ENDED,
    FIRST,
    SECOND,
    _assert_complete,
    _close_on_the_ledger,
    _payment,
    _receipts,
    _told,
)
from tests.protocol.node.test_payment_record_crash import FIRST_ENDS, HOLDS
from tests.protocol.node.test_r5_ruling19_events_spine import _setup_open_act1_holds
from tests.stubnode.act1 import ACT1_DEFAULT_PROTOCOL_TERMS

BOGUS_CHECKPOINT_SEQ = "999999"
BOGUS_CHECKPOINT_DIGEST = "s512:" + ("ee" * 64)
_PAYOUT_OPS = (
    LedgerOp.HOLD_SETTLE,
    LedgerOp.HOLD_RELEASE,
    LedgerOp.HOLD_DISPOSE,
    LedgerOp.HOLD_REFUND_BREACH,
)


def _open_holds_without_polling(
    cluster: NodeTestCluster, monkeypatch: pytest.MonkeyPatch, *, suffix: str
) -> NodeTestCluster:
    """Open the two Act 1 holds without letting the payee poll and emit OPEN events yet."""
    monkeypatch.setitem(ACT1_DEFAULT_PROTOCOL_TERMS["holds"][0], "max_hold_epochs", str(FIRST_ENDS))
    _setup_open_act1_holds(cluster, suffix=suffix)
    return cluster


def _advance_ledger_only(cluster: NodeTestCluster, hours: int) -> None:
    """Advance the real ledger clock without polling either agent node."""
    assert cluster.inproc_ledger is not None and cluster.inproc_ledger.hooks_client is not None
    cluster.inproc_ledger.hooks_client.advance_clock(
        ClockAdvanceRequest(hours=str(hours)),
        idempotency_key=f"clock-{secrets.token_hex(8)}",
    )


def _last_event_seq(engine: Any) -> int:
    _, last_seq, has_more = engine.store.list_events(after_seq=0, limit=500)
    assert not has_more
    return last_seq


def _events_after(engine: Any, after_seq: int) -> list[dict[str, Any]]:
    events, _, has_more = engine.store.list_events(after_seq=after_seq, limit=500)
    assert not has_more
    return events


def _hold_events(engine: Any, *states: str, after_seq: int = 0) -> list[dict[str, Any]]:
    events, _, has_more = engine.store.list_events(after_seq=after_seq, limit=500, kinds=["hold.updated"])
    assert not has_more
    if not states:
        return events
    return [ev for ev in events if ev["payload"].get("state") in states]


def _max_payout_checkpoint_seq(engine: Any, hold_id: str) -> int:
    """Return the highest checkpoint_seq among final journal rows that paid out of ``hold_id``."""
    hold_account = engine.ledger.get_ledger_hold(hold_id).hold_account
    seqs: list[int] = []
    for op in _PAYOUT_OPS:
        cursor: str | None = None
        while True:
            page = engine.ledger.get_ledger_journal(after_seq=cursor, limit=200, op=op)
            for row in page.entries:
                if row.checkpoint_seq is None:
                    continue
                if any(
                    posting["account_ref"] == hold_account and posting["direction"] == "DEBIT"
                    for posting in row.transaction["postings"]
                ):
                    seqs.append(parse_index(row.checkpoint_seq))
            if not page.has_more:
                break
            assert page.next_after_seq and page.next_after_seq != cursor
            cursor = page.next_after_seq
    assert seqs, f"no payout journal rows found for {hold_id}"
    return max(seqs)


def _forge_checkpoint_signatures(engine: Any, view: FinalizedCheckpointView) -> FinalizedCheckpointView:
    """Return a checkpoint view whose validator votes fail solely on cryptographic signature checks."""
    forged_votes = [
        {**vote, "signature": {**vote["signature"], "sig": vote["signature"]["sig"][::-1]}}
        for vote in view.signatures
    ]
    forged_view = FinalizedCheckpointView.model_validate(
        view.model_copy(update={"signatures": forged_votes}).model_dump(mode="json", by_alias=True)
    )
    cp = forged_view.to_finalized_checkpoint()
    quorum = verify_quorum(
        cp.signatures,
        body=cp.body,
        validator_set=dict(engine.genesis.validators.validator_set),
        key_records=engine.genesis.validator_keys_by_id(),
        signing_profile=SigningProfile.parse(cp.signing_profile),
        expected_execution_domain_digest=engine.genesis.ledger.execution_domain_digest,
    )
    assert not quorum.finalized
    assert len(quorum.rejected) == len(cp.signatures)
    assert all(rej.reason == "cryptographic signature verification failed" for rej in quorum.rejected)
    return forged_view


def _patch_bogus_healthz(
    engine: Any, patch: pytest.MonkeyPatch, calls: list[bool]
) -> None:
    """Make get_healthz report a far-too-high checkpoint sequence and another digest."""
    real_healthz = engine.ledger.get_healthz

    def bogus_healthz() -> Any:
        calls.append(True)
        return real_healthz().model_copy(
            update={
                "latest_checkpoint_seq": BOGUS_CHECKPOINT_SEQ,
                "latest_checkpoint_digest": BOGUS_CHECKPOINT_DIGEST,
            }
        )

    patch.setattr(engine.ledger, "get_healthz", bogus_healthz)


def _guard_ledger_call(name: str, fn: Any, depth: list[int], in_tx: list[str]) -> Any:
    def wrapped(*args: Any, **kwargs: Any) -> Any:
        if depth[0] > 0:
            in_tx.append(name)
        return fn(*args, **kwargs)

    return wrapped


@contextmanager
def _forbid_ledger_in_write_tx(
    engine: Any, monkeypatch: pytest.MonkeyPatch
) -> Iterator[list[str]]:
    """Record any ledger read attempted while ``store.write_tx()`` is open."""
    depth = [0]
    in_tx: list[str] = []
    real_tx = engine.store.write_tx

    @contextmanager
    def tracked_tx() -> Iterator[None]:
        depth[0] += 1
        try:
            with real_tx():
                yield
        finally:
            depth[0] -= 1

    with monkeypatch.context() as patch:
        patch.setattr(engine.store, "write_tx", tracked_tx)
        for name in ("get_healthz", "get_latest_checkpoint", "get_ledger_hold", "get_ledger_journal"):
            patch.setattr(
                engine.ledger,
                name,
                _guard_ledger_call(name, getattr(engine.ledger, name), depth, in_tx),
            )
        yield in_tx


def _assert_closing_basis(engine: Any, expected_seq: str, payout_seqs: dict[str, int]) -> None:
    """Assert each hold has one verified closing event covered by ``expected_seq``."""
    closing = _hold_events(engine, *ENDED.values())
    assert Counter(ev["payload"]["hold_id"] for ev in closing) == dict.fromkeys(HOLDS, 1)
    by_hold = {ev["payload"]["hold_id"]: ev for ev in closing}
    for hold_id, expected_state in ENDED.items():
        ev = by_hold[hold_id]
        assert ev["payload"]["state"] == expected_state
        ver = ev["verification"]
        assert ver["verified"] is True
        assert ver["sender_authority_id"] == engine.genesis.ledger_issuer()
        assert ver["policy_epoch"] is not None
        assert ver["checkpoint_seq"] == expected_seq
        assert parse_index(ver["checkpoint_seq"]) >= payout_seqs[hold_id]


def test_closing_events_name_a_checked_checkpoint(
    fresh_real_cluster: NodeTestCluster, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Closing events on both nodes name a checked checkpoint covering their payouts."""
    _open_holds_without_polling(fresh_real_cluster, monkeypatch, suffix="t1")
    fresh_real_cluster.advance_clock(1)
    _close_on_the_ledger(fresh_real_cluster)

    sam, alex = fresh_real_cluster.sam.engine, fresh_real_cluster.alex.engine
    payout_seqs = {hold_id: _max_payout_checkpoint_seq(sam, hold_id) for hold_id in HOLDS}

    for engine in (sam, alex):
        with _forbid_ledger_in_write_tx(engine, monkeypatch) as in_tx:
            engine.status.sync_holds_and_clock()
            assert in_tx == []
        checked = engine.status.verify_latest_checkpoint()
        assert checked is not None
        expected_seq = str(checked.body["sequence"])
        _assert_closing_basis(engine, expected_seq, payout_seqs)
        # A second poll emits nothing new.
        engine.status.sync_holds_and_clock()
        _assert_closing_basis(engine, expected_seq, payout_seqs)

    _assert_complete(sam)
    checked_sam = sam.status.verify_latest_checkpoint()
    assert checked_sam is not None
    expected_sam_seq = str(checked_sam.body["sequence"])
    [receipt_ev] = _receipts(sam)
    assert receipt_ev["verification"]["verified"] is True
    assert receipt_ev["verification"]["checkpoint_seq"] == expected_sam_seq
    assert parse_index(receipt_ev["verification"]["checkpoint_seq"]) >= max(payout_seqs.values())
    assert receipt_ev["payload"]["checkpoint_seq"] == expected_sam_seq
    assert receipt_ev["payload"]["finality_basis"] == checked_sam.body_digest
    closing_sam = _hold_events(sam, *ENDED.values())
    assert all(int(ev["seq"]) < int(receipt_ev["seq"]) for ev in closing_sam)


@pytest.mark.parametrize("checkpoint_reachable", [True, False], ids=["reachable", "unreachable"])
def test_wrong_health_checkpoint_never_reaches_a_verified_event(
    fresh_real_cluster: NodeTestCluster,
    monkeypatch: pytest.MonkeyPatch,
    checkpoint_reachable: bool,
) -> None:
    """A bogus health checkpoint never enters verified events, and unreachable emits none."""
    _open_holds_without_polling(fresh_real_cluster, monkeypatch, suffix="t2")
    sam, alex = fresh_real_cluster.sam.engine, fresh_real_cluster.alex.engine
    assert not _told(alex, "OPEN")
    sam_before = _last_event_seq(sam)
    alex_before = _last_event_seq(alex)
    healthz_calls: list[bool] = []

    def unreachable_checkpoint() -> Any:
        raise TimeoutError("checkpoint unreachable")

    with monkeypatch.context() as patch:
        _patch_bogus_healthz(sam, patch, healthz_calls)
        _patch_bogus_healthz(alex, patch, healthz_calls)
        if not checkpoint_reachable:
            patch.setattr(sam.ledger, "get_latest_checkpoint", unreachable_checkpoint)
            patch.setattr(alex.ledger, "get_latest_checkpoint", unreachable_checkpoint)

        # Opening on the payee's node happens immediately, unverified, and never uses healthz.
        alex.status.sync_holds_and_clock()
        open_evs = _hold_events(alex, "OPEN", after_seq=alex_before)
        assert Counter(ev["payload"]["hold_id"] for ev in open_evs) == dict.fromkeys(HOLDS, 1)
        for ev in open_evs:
            assert ev["verification"]["verified"] is False
            assert ev["verification"]["checkpoint_seq"] is None

        # Close both holds on the ledger, then poll both nodes under the bogus health answer.
        _close_on_the_ledger(fresh_real_cluster)
        for _ in range(2):
            sam.status.sync_holds_and_clock()
            alex.status.sync_holds_and_clock()

        assert healthz_calls
        sam_new = _events_after(sam, sam_before)
        alex_new = _events_after(alex, alex_before)
        for ev in sam_new + alex_new:
            assert ev["verification"].get("checkpoint_seq") != BOGUS_CHECKPOINT_SEQ
            assert ev["payload"].get("checkpoint_seq") != BOGUS_CHECKPOINT_SEQ
            assert ev["payload"].get("finality_basis") != BOGUS_CHECKPOINT_DIGEST

        if not checkpoint_reachable:
            # Without any reachable checkpoint, no event says verified true at all.
            assert not [ev for ev in sam_new + alex_new if ev["verification"]["verified"]]
            assert sam_new == []
            assert not _told(sam, *ENDED.values())
            assert not _told(alex, *ENDED.values())
            assert not _receipts(sam)
        else:
            checked = sam.status.verify_latest_checkpoint()
            assert checked is not None
            real_seq = str(checked.body["sequence"])
            assert real_seq != BOGUS_CHECKPOINT_SEQ
            payout_seqs = {hold_id: _max_payout_checkpoint_seq(sam, hold_id) for hold_id in HOLDS}
            _assert_closing_basis(sam, real_seq, payout_seqs)
            _assert_closing_basis(alex, real_seq, payout_seqs)
            _assert_complete(sam)
            [receipt_ev] = _receipts(sam)
            assert receipt_ev["verification"]["verified"] is True
            assert receipt_ev["verification"]["checkpoint_seq"] == real_seq
            assert receipt_ev["payload"]["checkpoint_seq"] == real_seq
            assert receipt_ev["payload"]["finality_basis"] == checked.body_digest

    # Once checkpoints become reachable again, even a still-bogus healthz cannot poison completion.
    if not checkpoint_reachable:
        with monkeypatch.context() as patch:
            _patch_bogus_healthz(sam, patch, healthz_calls)
            _patch_bogus_healthz(alex, patch, healthz_calls)
            sam.status.sync_holds_and_clock()
            alex.status.sync_holds_and_clock()
        checked = sam.status.verify_latest_checkpoint()
        assert checked is not None
        real_seq = str(checked.body["sequence"])
        assert real_seq != BOGUS_CHECKPOINT_SEQ
        payout_seqs = {hold_id: _max_payout_checkpoint_seq(sam, hold_id) for hold_id in HOLDS}
        _assert_closing_basis(sam, real_seq, payout_seqs)
        _assert_closing_basis(alex, real_seq, payout_seqs)
        _assert_complete(sam)
        [receipt_ev] = _receipts(sam)
        assert receipt_ev["verification"]["verified"] is True
        assert receipt_ev["verification"]["checkpoint_seq"] == real_seq
        assert receipt_ev["payload"]["checkpoint_seq"] == real_seq
        assert receipt_ev["payload"]["finality_basis"] == checked.body_digest


@pytest.mark.parametrize("checkpoint", ["out of reach", "wrong signatures", "too old"])
def test_without_a_covering_checked_checkpoint_nothing_is_saved_or_told(
    fresh_real_cluster: NodeTestCluster,
    monkeypatch: pytest.MonkeyPatch,
    checkpoint: str,
) -> None:
    """Missing, forged, or stale checkpoints save and emit nothing until genuine returns."""
    _open_holds_without_polling(fresh_real_cluster, monkeypatch, suffix=f"t3-{checkpoint.replace(' ', '-')}")
    fresh_real_cluster.advance_clock(1)

    sam, alex = fresh_real_cluster.sam.engine, fresh_real_cluster.alex.engine
    # Capture a genuine pre-close checkpoint before either hold closes on the ledger.
    stale_cp = sam.ledger.get_latest_checkpoint()
    before_sam_holds = sam.store.list_known_holds()
    before_alex_holds = alex.store.list_known_holds()
    assert {h["hold_id"]: h["state"] for h in before_sam_holds} == dict.fromkeys(HOLDS, "OPEN")
    assert {h["hold_id"]: h["state"] for h in before_alex_holds} == dict.fromkeys(HOLDS, "OPEN")
    before_payment = _payment(sam)
    before_budget = sam.store.load_budget_ledger("sam")
    assert before_budget.reservations and not before_budget.spent

    _close_on_the_ledger(fresh_real_cluster)
    payout_seqs = {hold_id: _max_payout_checkpoint_seq(sam, hold_id) for hold_id in HOLDS}
    real_latest = sam.ledger.get_latest_checkpoint()
    assert parse_index(str(stale_cp.body["sequence"])) < min(payout_seqs.values())

    forged_cp = _forge_checkpoint_signatures(sam, real_latest) if checkpoint == "wrong signatures" else None

    def blocked_checkpoint() -> FinalizedCheckpointView:
        if checkpoint == "out of reach":
            raise TimeoutError("checkpoint out of reach")
        if checkpoint == "wrong signatures":
            assert forged_cp is not None
            return forged_cp
        return stale_cp

    with monkeypatch.context() as patch:
        patch.setattr(sam.ledger, "get_latest_checkpoint", blocked_checkpoint)
        patch.setattr(alex.ledger, "get_latest_checkpoint", blocked_checkpoint)

        if checkpoint == "out of reach":
            with pytest.raises(StatusUnavailableError, match="failed to fetch"):
                sam.status.verify_latest_checkpoint()
        elif checkpoint == "wrong signatures":
            with pytest.raises(StatusUnavailableError, match="quorum failed: insufficient quorum: 0 of"):
                sam.status.verify_latest_checkpoint()
        else:
            checked_stale = sam.status.verify_latest_checkpoint()
            assert checked_stale is not None
            assert checked_stale.body_digest == stale_cp.body_digest

        for _ in range(2):
            sam.status.sync_holds_and_clock()
            alex.status.sync_holds_and_clock()
            assert sam.store.list_known_holds() == before_sam_holds
            assert alex.store.list_known_holds() == before_alex_holds
            assert sam.store.load_budget_ledger("sam") == before_budget
            payment = _payment(sam)
            assert (payment["stage"], payment["exposure"], payment["receipts"]) == (
                before_payment["stage"],
                before_payment["exposure"],
                before_payment["receipts"],
            )
            assert not _told(sam, *ENDED.values())
            assert not _told(alex, *ENDED.values())
            assert not _receipts(sam)

    # Genuine checkpoint is back: one poll tells everything once, and closing events precede receipt.final.
    sam.status.sync_holds_and_clock()
    alex.status.sync_holds_and_clock()
    latest = sam.status.verify_latest_checkpoint()
    assert latest is not None
    latest_seq = str(latest.body["sequence"])
    _assert_closing_basis(sam, latest_seq, payout_seqs)
    _assert_closing_basis(alex, latest_seq, payout_seqs)
    _assert_complete(sam)
    [receipt_ev] = _receipts(sam)
    assert receipt_ev["verification"]["verified"] is True
    assert receipt_ev["verification"]["checkpoint_seq"] == latest_seq
    assert receipt_ev["payload"]["finality_basis"] == latest.body_digest
    closing_sam = _hold_events(sam, *ENDED.values())
    assert all(int(ev["seq"]) < int(receipt_ev["seq"]) for ev in closing_sam)

    # A second poll changes and duplicates nothing.
    sam.status.sync_holds_and_clock()
    alex.status.sync_holds_and_clock()
    _assert_complete(sam)
    assert _told(alex, *ENDED.values()) == dict.fromkeys(HOLDS, 1)


def test_partial_checkpoint_waits_for_the_remaining_hold_and_final_receipt(
    fresh_real_cluster: NodeTestCluster, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A checkpoint covering only the first closing leaves the second hold and receipt waiting."""
    _open_holds_without_polling(fresh_real_cluster, monkeypatch, suffix="partial")
    fresh_real_cluster.advance_clock(1)

    sam, alex = fresh_real_cluster.sam.engine, fresh_real_cluster.alex.engine
    before_payment = _payment(sam)
    before_budget = sam.store.load_budget_ledger("sam")

    # Advance past FIRST's limit only, capture the genuine checkpoint covering FIRST, then close SECOND.
    _advance_ledger_only(fresh_real_cluster, 80)
    assert sam.ledger.get_ledger_hold(FIRST).state == "SETTLED"
    assert sam.ledger.get_ledger_hold(SECOND).state == "OPEN"
    cp_after_first = sam.ledger.get_latest_checkpoint()
    first_cp_seq = str(cp_after_first.body["sequence"])

    _advance_ledger_only(fresh_real_cluster, 120)
    assert sam.ledger.get_ledger_hold(SECOND).state == "RELEASED"
    payout_seqs = {hold_id: _max_payout_checkpoint_seq(sam, hold_id) for hold_id in HOLDS}
    assert parse_index(first_cp_seq) >= payout_seqs[FIRST]
    assert parse_index(first_cp_seq) < payout_seqs[SECOND]

    with monkeypatch.context() as patch:
        patch.setattr(sam.ledger, "get_latest_checkpoint", lambda: cp_after_first)
        patch.setattr(alex.ledger, "get_latest_checkpoint", lambda: cp_after_first)
        for _ in range(2):
            sam.status.sync_holds_and_clock()
            alex.status.sync_holds_and_clock()
            for engine in (sam, alex):
                states = {h["hold_id"]: h["state"] for h in engine.store.list_known_holds()}
                assert states == {FIRST: "SETTLED", SECOND: "OPEN"}
                assert _told(engine, *ENDED.values()) == {FIRST: 1}
                [first_ev] = _hold_events(engine, "SETTLED")
                assert first_ev["verification"]["verified"] is True
                assert first_ev["verification"]["checkpoint_seq"] == first_cp_seq
            assert sam.store.load_budget_ledger("sam") == before_budget
            payment = _payment(sam)
            assert (payment["stage"], payment["exposure"], payment["receipts"]) == (
                before_payment["stage"],
                before_payment["exposure"],
                before_payment["receipts"],
            )
            assert not _receipts(sam)

    sam.status.sync_holds_and_clock()
    alex.status.sync_holds_and_clock()
    latest = sam.status.verify_latest_checkpoint()
    assert latest is not None
    latest_seq = str(latest.body["sequence"])
    assert parse_index(latest_seq) >= payout_seqs[SECOND]
    _assert_complete(sam)
    [second_ev] = _hold_events(sam, "RELEASED")
    assert second_ev["verification"]["verified"] is True
    assert second_ev["verification"]["checkpoint_seq"] == latest_seq
    [receipt_ev] = _receipts(sam)
    assert receipt_ev["verification"]["verified"] is True
    assert receipt_ev["verification"]["checkpoint_seq"] == latest_seq
    assert all(int(ev["seq"]) < int(receipt_ev["seq"]) for ev in _hold_events(sam, *ENDED.values()))
    assert {h["hold_id"]: h["state"] for h in alex.store.list_known_holds()} == ENDED
    assert _told(alex, *ENDED.values()) == dict.fromkeys(HOLDS, 1)


@pytest.mark.parametrize("untold", [1, 2], ids=["one-untold", "both-untold"])
def test_a_closed_row_without_an_event_still_blocks_the_final_receipt(
    fresh_real_cluster: NodeTestCluster, monkeypatch: pytest.MonkeyPatch, untold: int
) -> None:
    """A legacy closed row still owes its event and blocks finalization."""
    _open_holds_without_polling(fresh_real_cluster, monkeypatch, suffix=f"old-row-{untold}")
    fresh_real_cluster.advance_clock(1)
    _close_on_the_ledger(fresh_real_cluster)
    sam = fresh_real_cluster.sam.engine
    before_payment = _payment(sam)
    before_budget = sam.store.load_budget_ledger("sam")
    for number, hold_id in enumerate(HOLDS):
        # A saved row moves to the end of the list, so both are saved to keep their order.
        old = {"state": ENDED[hold_id], "last_event_state": None} if number < untold else {}
        sam.store.upsert_known_hold({**sam.store.get_known_hold(hold_id), **old})
    assert [row["hold_id"] for row in sam.store.list_known_holds()] == HOLDS
    waiting = sam.store.get_known_hold(FIRST)

    real_checkpoint = sam.ledger.get_latest_checkpoint
    calls: list[bool] = []

    def fail_first_checkpoint() -> FinalizedCheckpointView:
        calls.append(True)
        if len(calls) == 1:
            raise TimeoutError("first checkpoint out of reach")
        return real_checkpoint()

    with monkeypatch.context() as patch:
        patch.setattr(sam.ledger, "get_latest_checkpoint", fail_first_checkpoint)
        sam.status.sync_holds_and_clock()
        # The second row uses the next call and is told normally, even when both rows began untold.
        assert len(calls) == 2
        assert _told(sam, *ENDED.values()) == {SECOND: 1}
        assert sam.store.get_known_hold(FIRST) == waiting
        assert sam.store.load_budget_ledger("sam") == before_budget
        payment = _payment(sam)
        assert (payment["stage"], payment["exposure"], payment["receipts"]) == (
            before_payment["stage"], before_payment["exposure"], before_payment["receipts"]
        )
        assert not _receipts(sam)

        sam.status.sync_holds_and_clock()

    _assert_complete(sam)
    [receipt] = _receipts(sam)
    assert all(int(ev["seq"]) < int(receipt["seq"]) for ev in _hold_events(sam, *ENDED.values()))


@pytest.mark.parametrize("checkpoint", ["out of reach", "too old"])
def test_final_receipt_waits_for_its_own_covering_checkpoint(
    fresh_real_cluster: NodeTestCluster, monkeypatch: pytest.MonkeyPatch, checkpoint: str
) -> None:
    """Closing events do not remove the final receipt's own coverage requirement."""
    _open_holds_without_polling(fresh_real_cluster, monkeypatch, suffix="final-waits")
    fresh_real_cluster.advance_clock(1)
    sam = fresh_real_cluster.sam.engine
    stale_checkpoint = sam.ledger.get_latest_checkpoint()
    before_payment = _payment(sam)
    before_budget = sam.store.load_budget_ledger("sam")
    _close_on_the_ledger(fresh_real_cluster)
    latest = sam.ledger.get_latest_checkpoint()
    latest_seq = str(latest.body["sequence"])
    payout_seqs = {hold_id: _max_payout_checkpoint_seq(sam, hold_id) for hold_id in HOLDS}
    assert parse_index(str(stale_checkpoint.body["sequence"])) < max(payout_seqs.values())

    real_checkpoint = sam.ledger.get_latest_checkpoint
    calls: list[bool] = []

    def fail_after_closings() -> FinalizedCheckpointView:
        calls.append(True)
        if len(calls) == 1:
            return real_checkpoint()
        if checkpoint == "out of reach":
            raise TimeoutError("final checkpoint out of reach")
        return stale_checkpoint

    with monkeypatch.context() as patch:
        patch.setattr(sam.ledger, "get_latest_checkpoint", fail_after_closings)
        sam.status.sync_holds_and_clock()
        assert len(calls) == 2
        _assert_closing_basis(sam, latest_seq, payout_seqs)
        assert sam.store.load_budget_ledger("sam") == before_budget
        payment = _payment(sam)
        assert (payment["stage"], payment["exposure"], payment["receipts"]) == (
            before_payment["stage"], before_payment["exposure"], before_payment["receipts"]
        )
        assert not _receipts(sam)

    sam.status.sync_holds_and_clock()
    _assert_complete(sam)
    [receipt] = _receipts(sam)
    assert receipt["verification"]["checkpoint_seq"] == latest_seq
    assert all(int(ev["seq"]) < int(receipt["seq"]) for ev in _hold_events(sam, *ENDED.values()))


@pytest.mark.parametrize("checkpoint_readable", [True, False], ids=["readable", "unreadable"])
def test_opening_event_on_payee_is_unverified_with_null_checkpoint(
    fresh_real_cluster: NodeTestCluster,
    monkeypatch: pytest.MonkeyPatch,
    checkpoint_readable: bool,
) -> None:
    """Payee OPEN hold.updated events are unverified with null checkpoint_seq, even offline."""
    _open_holds_without_polling(fresh_real_cluster, monkeypatch, suffix="t4")
    if not checkpoint_readable:
        # Restart Alex so no checked checkpoint is cached in memory either.
        fresh_real_cluster.restart_node("alex")
    alex = fresh_real_cluster.alex.engine
    assert not _told(alex, "OPEN")

    def unreadable_checkpoint() -> Any:
        raise TimeoutError("checkpoint unreadable")

    with monkeypatch.context() as patch:
        if not checkpoint_readable:
            patch.setattr(alex.ledger, "get_latest_checkpoint", unreadable_checkpoint)
        for _ in range(2):
            alex.status.sync_holds_and_clock()
            open_evs = _hold_events(alex, "OPEN")
            assert Counter(ev["payload"]["hold_id"] for ev in open_evs) == dict.fromkeys(HOLDS, 1)
            for ev in open_evs:
                checked_ev = AgentEvent.model_validate(ev)
                assert checked_ev.verification.verified is False
                assert checked_ev.verification.checkpoint_seq is None
                assert checked_ev.verification.sender_authority_id == alex.genesis.ledger_issuer()
                assert checked_ev.verification.policy_epoch is not None


def test_earnings_ignores_unverified_health_checkpoint_when_checkpoint_is_unreachable(
    real_cluster: NodeTestCluster, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Get_earnings does not count allocations uncovered by any checked checkpoint."""
    alex = real_cluster.alex.engine
    caller = alex.authenticate_app(alex.app_token)
    assert caller is not None
    real_seq = parse_index(str(alex.ledger.get_latest_checkpoint().body["sequence"]))
    uncovered_seq = str(real_seq + 10)
    assert parse_index(uncovered_seq) < parse_index(BOGUS_CHECKPOINT_SEQ)

    alloc_digest = "s512:" + ("a9" * 64)
    sample_digest = "s512:" + ("85" * 64)
    alex.store.save_royalty_allocation(
        allocation_digest=alloc_digest,
        allocation={
            "allocation_digest": alloc_digest,
            "royalty_policy_digest": sample_digest,
            "bom_revision_digest": sample_digest,
            "checkpoint_seq": uncovered_seq,
            "asset_id": FIXTURE_ASSET_ID,
            "exponent": FIXTURE_ASSET_EXPONENT,
            "gross_amount": "10000000",
            "legs": [{"payee_account_id": "alex", "amount": "10000000", "role_label": "poc:payee"}],
            "finalized": True,
        },
        epoch=0,
    )

    healthz_calls: list[bool] = []

    def unreachable_checkpoint() -> Any:
        raise TimeoutError("checkpoint unreachable")

    with monkeypatch.context() as patch:
        _patch_bogus_healthz(alex, patch, healthz_calls)
        patch.setattr(alex.ledger, "get_latest_checkpoint", unreachable_checkpoint)
        earnings = alex.get_earnings(caller)

    assert healthz_calls
    assert earnings.payees == []
    assert earnings.allocation_digests == []
    assert earnings.commons_demurrage is None

"""Operation id and the explicit stage table, including a lost acknowledgement."""

from __future__ import annotations

import copy

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st
from wwaa_core.errors import Stage
from wwaa_core.types import example_for
from wwaa_core.wwap import (
    TERMINAL_STAGES,
    TRANSITIONS,
    EffectConflict,
    EffectTable,
    IllegalTransition,
    LookupAnswer,
    LookupVerdict,
    OpEvent,
    ReconcileOutcome,
    apply_event,
    begin,
    operation_id_for_draft,
    reconcile,
)

_EVENTS = (
    OpEvent.QUALIFY,
    OpEvent.RESERVE,
    OpEvent.DISPATCH,
    OpEvent.LOSE_ACK,
    OpEvent.CONFIRM,
    OpEvent.SETTLE,
)


def _draft() -> dict:
    return example_for("draft_intent")


def _walk(events: tuple[OpEvent, ...]):
    operation = begin(_draft())
    for event in events:
        operation = apply_event(operation, event)
    return operation


def test_operation_id_is_the_draft_digest_and_a_retry_matches() -> None:
    draft = _draft()
    first = operation_id_for_draft(draft)
    assert first == operation_id_for_draft(copy.deepcopy(draft))
    assert len(first) == 128
    assert int(first, 16) >= 0
    changed = copy.deepcopy(draft)
    changed["proposal_id"] = "proposal-2"
    assert operation_id_for_draft(changed) != first
    assert begin(draft).operation_id == begin(copy.deepcopy(draft)).operation_id == first
    assert begin(draft).stage is Stage.DRAFT


def test_table_covers_exactly_the_declared_stages_and_terminals_have_no_exit() -> None:
    mentioned = {stage for stage, _event in TRANSITIONS} | set(TRANSITIONS.values())
    assert mentioned == set(Stage)
    assert TERMINAL_STAGES == frozenset({Stage.SETTLED, Stage.DENIED, Stage.EXPIRED})
    sources = {stage for stage, _event in TRANSITIONS}
    assert TERMINAL_STAGES.isdisjoint(sources)
    assert Stage.CONFIRMED in sources
    assert Stage.UNKNOWN in sources
    assert len(TRANSITIONS) == 16


def test_explicit_path_reaches_every_stage() -> None:
    draft_op = begin(_draft())
    eligible = apply_event(draft_op, OpEvent.QUALIFY)
    reserved = apply_event(eligible, OpEvent.RESERVE)
    dispatched = apply_event(reserved, OpEvent.DISPATCH)
    unknown = apply_event(dispatched, OpEvent.LOSE_ACK)
    confirmed = apply_event(unknown, OpEvent.CONFIRM)
    settled = apply_event(confirmed, OpEvent.SETTLE)
    denied = apply_event(draft_op, OpEvent.DENY)
    expired = apply_event(eligible, OpEvent.EXPIRE)
    reached = {
        draft_op.stage,
        eligible.stage,
        reserved.stage,
        dispatched.stage,
        unknown.stage,
        confirmed.stage,
        settled.stage,
        denied.stage,
        expired.stage,
    }
    assert reached == set(Stage)
    assert {item.operation_id for item in (draft_op, eligible, unknown, settled)} == {draft_op.operation_id}
    assert draft_op.stage is Stage.DRAFT


def test_expire_after_dispatch_is_illegal_and_leaves_the_operation() -> None:
    dispatched = _walk((OpEvent.QUALIFY, OpEvent.RESERVE, OpEvent.DISPATCH))
    unknown = apply_event(dispatched, OpEvent.LOSE_ACK)
    for operation, event in (
        (dispatched, OpEvent.EXPIRE),
        (unknown, OpEvent.EXPIRE),
        (unknown, OpEvent.SETTLE),
    ):
        before = operation.stage
        with pytest.raises(IllegalTransition) as caught:
            apply_event(operation, event)
        assert caught.value.stage is before
        assert operation.stage is before


def test_redispatch_returns_to_dispatched_with_the_same_id() -> None:
    unknown = _walk((OpEvent.QUALIFY, OpEvent.RESERVE, OpEvent.DISPATCH, OpEvent.LOSE_ACK))
    again = apply_event(unknown, OpEvent.REDISPATCH)
    assert again.stage is Stage.DISPATCHED
    assert again.operation_id == unknown.operation_id
    assert apply_event(again, OpEvent.CONFIRM).stage is Stage.CONFIRMED


@settings(max_examples=80)
@given(events=st.lists(st.sampled_from(tuple(OpEvent)), max_size=16))
def test_no_sequence_leaves_an_undeclared_stage(events: list[OpEvent]) -> None:
    operation = begin(_draft())
    for event in events:
        if operation.stage in TERMINAL_STAGES:
            with pytest.raises(IllegalTransition):
                apply_event(operation, event)
            assert operation.stage in TERMINAL_STAGES
            continue
        try:
            nxt = apply_event(operation, event)
        except IllegalTransition as exc:
            assert exc.stage is operation.stage
            assert operation.stage in Stage
            continue
        assert nxt.stage in Stage
        assert nxt.operation_id == operation.operation_id
        operation = nxt
    assert operation.stage in Stage


def _tagged(table: EffectTable):
    def lookup(operation_id: str) -> LookupAnswer:
        row = table.lookup(operation_id)
        if row is None:
            return LookupAnswer(LookupVerdict.UNRESOLVED)
        return LookupAnswer(LookupVerdict.FINAL, row)

    return lookup


def test_lost_acknowledgement_confirms_the_one_existing_effect() -> None:
    operation = _walk((OpEvent.QUALIFY, OpEvent.RESERVE, OpEvent.DISPATCH))
    operation_id = operation.operation_id
    table = EffectTable()
    effect = {"hold_id": "hold-1", "status": "FINAL"}
    assert table.admit(operation_id, effect) == effect
    lost = apply_event(operation, OpEvent.LOSE_ACK)
    assert lost.stage is Stage.UNKNOWN
    found = reconcile(lost, _tagged(table))
    assert found.outcome is ReconcileOutcome.CONFIRMED
    assert found.operation.stage is Stage.CONFIRMED
    assert found.operation.operation_id == operation_id
    assert dict(found.effect) == effect
    assert len(table) == 1
    assert table.admit(operation_id, dict(effect)) == effect
    with pytest.raises(EffectConflict) as caught:
        table.admit(operation_id, {"hold_id": "hold-2", "status": "ACCEPTED"})
    assert caught.value.operation_id == operation_id
    assert len(table) == 1
    again = reconcile(lost, _tagged(table))
    assert again.operation.operation_id == operation_id
    assert again.operation.stage is Stage.CONFIRMED


def test_lost_acknowledgement_without_an_effect_resends_the_same_id() -> None:
    operation = _walk(_EVENTS[:4])
    operation_id = operation.operation_id
    table = EffectTable()
    missing = reconcile(operation, _tagged(table))
    assert missing.outcome is ReconcileOutcome.REDISPATCH
    assert missing.effect is None
    assert missing.operation.stage is Stage.UNKNOWN
    assert missing.operation.operation_id == operation_id
    assert len(table) == 0
    assert begin(_draft()).operation_id == operation_id
    table.admit(operation_id, {"hold_id": "hold-1", "status": "FINAL"})
    found = reconcile(missing.operation, _tagged(table))
    assert found.operation.stage is Stage.CONFIRMED
    assert found.operation.operation_id == operation_id
    assert len(table) == 1


def test_reconcile_requires_unknown() -> None:
    operation = _walk((OpEvent.QUALIFY, OpEvent.RESERVE, OpEvent.DISPATCH))
    with pytest.raises(IllegalTransition):
        reconcile(operation, lambda _operation_id: None)


def test_finding_7_non_none_lookup_is_not_a_final_effect_and_deny_reaches_denied() -> None:
    """A bare record is not final, and DISPATCHED and UNKNOWN can be denied."""
    unknown = _walk((OpEvent.QUALIFY, OpEvent.RESERVE, OpEvent.DISPATCH, OpEvent.LOSE_ACK))
    accepted = reconcile(unknown, lambda _operation_id: {"status": "ACCEPTED"})
    assert accepted.operation.stage is Stage.UNKNOWN
    assert accepted.outcome is ReconcileOutcome.REDISPATCH
    assert accepted.operation.operation_id == unknown.operation_id
    empty = reconcile(unknown, lambda _operation_id: {})
    assert empty.operation.stage is Stage.UNKNOWN
    assert empty.outcome is ReconcileOutcome.REDISPATCH
    unresolved = reconcile(
        unknown,
        lambda _operation_id: LookupAnswer(LookupVerdict.UNRESOLVED, {"status": "ACCEPTED"}),
    )
    assert unresolved.operation.stage is Stage.UNKNOWN
    assert unresolved.outcome is ReconcileOutcome.REDISPATCH
    absent = reconcile(unknown, lambda _operation_id: LookupAnswer(LookupVerdict.UNRESOLVED))
    assert absent.operation.stage is Stage.UNKNOWN
    rejected = reconcile(
        unknown,
        lambda _operation_id: LookupAnswer(LookupVerdict.REJECTION, {"status": "REJECTED"}),
    )
    assert rejected.outcome is ReconcileOutcome.DENIED
    assert rejected.operation.stage is Stage.DENIED
    assert dict(rejected.effect) == {"status": "REJECTED"}
    final = reconcile(
        unknown,
        lambda _operation_id: LookupAnswer(LookupVerdict.FINAL, {"status": "FINAL"}),
    )
    assert final.outcome is ReconcileOutcome.CONFIRMED
    assert final.operation.stage is Stage.CONFIRMED
    assert final.operation.operation_id == unknown.operation_id
    dispatched = _walk((OpEvent.QUALIFY, OpEvent.RESERVE, OpEvent.DISPATCH))
    denied_dispatched = apply_event(dispatched, OpEvent.DENY)
    denied_unknown = apply_event(unknown, OpEvent.DENY)
    assert denied_dispatched.stage is Stage.DENIED
    assert denied_unknown.stage is Stage.DENIED
    assert denied_dispatched.operation_id == denied_unknown.operation_id == unknown.operation_id

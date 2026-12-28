"""What the apps tell the owner of two statements: one more confirmation is safe, and it settles the hold."""

from __future__ import annotations

import pytest
from wwaa_core.errors import ReasonCode, Stage

from tests.protocol.node.conftest import NodeTestCluster
from tests.protocol.node.test_evidence_settlement_recovery import _settlement_count
from tests.protocol.node.test_one_statement_for_one_observation import (
    _behave_like_the_old_version,
    _received_observation_digests,
    _record_signed_statements,
    _stop_after_dispatched_commit,
)
from tests.protocol.node.test_operation_events import _caller
from tests.protocol.node.test_r5_ruling19_events_spine import _setup_open_act1_holds
from tests.protocol.node.test_statement_of_the_other_party import Crash
from tests.protocol.node.test_two_requests_at_once import _observe_draft


def test_a_third_confirmation_sends_only_the_standing_statement_and_settles(
    fresh_real_cluster: NodeTestCluster, monkeypatch: pytest.MonkeyPatch,
) -> None:
    cluster = fresh_real_cluster
    suffix = "third"
    pinned = _setup_open_act1_holds(cluster, suffix=suffix)
    cluster.advance_clock(72)
    sam, alex = cluster.sam, cluster.alex
    signed: list[str] = []
    drafts = [_observe_draft(pinned.term_cid, f"obs-alex-{n}-{suffix}", "sam") for n in ("one", "two", "three")]
    with monkeypatch.context() as old_version:
        _record_signed_statements(alex, old_version, signed, [])
        _behave_like_the_old_version(old_version)
        for number in (0, 1):
            with monkeypatch.context() as patch:
                _stop_after_dispatched_commit(alex, drafts[number].proposal_id, patch)
                with pytest.raises(Crash):
                    alex.engine.submit_draft(
                        _caller(alex.engine), drafts[number], idempotency_key=f"key-{number}-{suffix}"
                    )
            if number == 0:
                alex = cluster.restart_node("alex")
                cluster.advance_clock(24)
    assert len(set(signed)) == 2
    alex = cluster.restart_node("alex")
    rows = {op["proposal_id"]: op for op in alex.engine.store.list_operations(limit=200)}
    assert "EQUIVOCATION_PROVEN" in rows[drafts[1].proposal_id]["reason_codes"]
    standing = rows[drafts[0].proposal_id]
    assert standing["stage"] == Stage.UNKNOWN.value

    # To ask for the recorded outcome sends nothing.
    checked = alex.app_client.reconcile_operation(standing["operation_id"], idempotency_key=f"key-check-{suffix}")
    assert checked.stage is Stage.UNKNOWN
    assert _received_observation_digests(sam, "alex") == []

    # One more confirmation sends the statement that stands, and signs no other one.
    third = alex.app_client.submit_draft(drafts[2], idempotency_key=f"key-2-{suffix}")
    assert third.stage is Stage.CONFIRMED
    assert ReasonCode.EQUIVOCATION_PROVEN not in third.reason_codes and len(set(signed)) == 2
    assert _received_observation_digests(sam, "alex") == [signed[0]]
    hold_account = cluster.ledger_client.get_ledger_hold("hold-act1-primary").hold_account
    answer = sam.app_client.submit_draft(
        _observe_draft(pinned.term_cid, f"obs-sam-{suffix}", "alex"), idempotency_key=f"key-sam-{suffix}"
    )
    assert answer.stage is Stage.CONFIRMED
    assert cluster.ledger_client.get_ledger_hold("hold-act1-primary").state == "SETTLED"
    assert _settlement_count(cluster, hold_account) == 1

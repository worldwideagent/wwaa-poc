"""A policy event names only checkpoint evidence that the node checked itself."""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from wwaa_core.canonical import parse_index
from wwaa_services.agent_node.api_contract import AgentEvent
from wwaa_services.agent_node.runtime.status import StatusUnavailableError
from wwaa_services.ledger_node.contract import PolicyUpdateResponse

from tests.protocol.node.conftest import NodeTestCluster, SessionCryptoCluster, _stop_proc


@pytest.fixture()
def policy_cluster(tmp_path: Path, crypto_cluster: SessionCryptoCluster) -> Iterator[NodeTestCluster]:
    signer = crypto_cluster.spawn_signer_clone("sam-signer", tmp_path / "signer")
    cluster = NodeTestCluster(
        tmp_path=tmp_path / "cluster",
        crypto=crypto_cluster,
        sam_signer_override=signer,
        use_real_ledger=True,
    )
    try:
        yield cluster
    finally:
        cluster.close()
        _stop_proc(signer.proc)


def _apply_key_change(cluster: NodeTestCluster, *, console_first: bool = False) -> None:
    node = cluster.sam
    handoff = node.engine.approvals.request_key_change()
    done = cluster.approve_via_owner_console(
        node,
        handoff.approval_request_digest,
        with_sequencer=console_first,
    )
    assert done.outcome == "APPROVED"
    assert cluster.ledger_client.get_account_status("sam").policy_state["policy_epoch"] == "2"
    assert node.engine.store.get_meta("policy_epoch") == "2"
    assert str(node.signer_stats()["policy_epoch"]) == "2"


def _single_policy_event(cluster: NodeTestCluster) -> AgentEvent:
    node = cluster.sam
    rows, _, has_more = node.engine.store.list_events(kinds=["policy.epoch_changed"], limit=20)
    assert not has_more
    first = [AgentEvent.model_validate(row) for row in rows]
    assert len(first) == 1
    assert first[0].payload == {"policy_epoch": "2", "record_type": "auth.policy_update"}
    assert first[0].verification.policy_epoch == "2"

    node.engine.status.sync_holds_and_clock()
    status = node.engine.status.get_account_status("sam", respect_pause=False)
    assert status.policy_state["policy_epoch"] == "2"
    rows, _, has_more = node.engine.store.list_events(kinds=["policy.epoch_changed"], limit=20)
    assert not has_more
    second = [AgentEvent.model_validate(row) for row in rows]
    assert second == first
    return first[0]


def _contains_value(item: Any, wanted: str) -> bool:
    if isinstance(item, dict):
        return any(_contains_value(value, wanted) for value in item.values())
    if isinstance(item, list):
        return any(_contains_value(value, wanted) for value in item)
    return item == wanted


def _record_checkpoints(node: Any) -> tuple[Any, list[str]]:
    checked: list[str] = []
    real_verify = node.engine.status.verify_latest_checkpoint

    def record() -> Any:
        checkpoint = real_verify()
        assert checkpoint is not None
        checked.append(str(checkpoint.body["sequence"]))
        return checkpoint

    return record, checked


def test_policy_event_names_a_checkpoint_checked_by_the_node(
    policy_cluster: NodeTestCluster,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    node = policy_cluster.sam
    record, checked = _record_checkpoints(node)
    answers: list[PolicyUpdateResponse] = []
    real_submit = node.engine.ledger.submit_policy_update

    def submit(body: Any, **kwargs: Any) -> PolicyUpdateResponse:
        answer = real_submit(body, **kwargs)
        answers.append(answer)
        return answer

    with monkeypatch.context() as patch:
        patch.setattr(node.engine.status, "verify_latest_checkpoint", record)
        patch.setattr(node.engine.ledger, "submit_policy_update", submit)
        _apply_key_change(policy_cluster)

    [answer] = answers
    assert answer.checkpoint_seq is not None
    event = _single_policy_event(policy_cluster)
    assert event.verification.verified is True
    assert event.verification.checkpoint_seq in checked
    assert parse_index(event.verification.checkpoint_seq) >= parse_index(answer.checkpoint_seq)


def test_far_too_high_answer_is_not_a_verification_basis(
    policy_cluster: NodeTestCluster,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    node = policy_cluster.sam
    real_submit = node.engine.ledger.submit_policy_update
    bogus = "999999"

    def submit(body: Any, **kwargs: Any) -> PolicyUpdateResponse:
        return real_submit(body, **kwargs).model_copy(update={"checkpoint_seq": bogus})

    with monkeypatch.context() as patch:
        patch.setattr(node.engine.ledger, "submit_policy_update", submit)
        _apply_key_change(policy_cluster)

    event = _single_policy_event(policy_cluster)
    assert event.verification.verified is False
    assert event.verification.checkpoint_seq is None
    feed = node.app_client.get_events(limit=200)
    assert not feed.has_more
    assert all(not _contains_value(item.model_dump(mode="json"), bogus) for item in feed.events)


@pytest.mark.parametrize("low", ["0", "1"])
def test_too_low_answer_yields_to_the_checked_checkpoint(
    policy_cluster: NodeTestCluster,
    monkeypatch: pytest.MonkeyPatch,
    low: str,
) -> None:
    policy_cluster.advance_clock(1)
    node = policy_cluster.sam
    record, checked = _record_checkpoints(node)
    real_submit = node.engine.ledger.submit_policy_update

    def submit(body: Any, **kwargs: Any) -> PolicyUpdateResponse:
        return real_submit(body, **kwargs).model_copy(update={"checkpoint_seq": low})

    with monkeypatch.context() as patch:
        patch.setattr(node.engine.status, "verify_latest_checkpoint", record)
        patch.setattr(node.engine.ledger, "submit_policy_update", submit)
        _apply_key_change(policy_cluster)

    event = _single_policy_event(policy_cluster)
    higher = [seq for seq in checked if parse_index(seq) > parse_index(low)]
    assert higher
    assert event.verification.verified is True
    assert event.verification.checkpoint_seq == str(max(map(parse_index, higher)))
    assert event.verification.checkpoint_seq != low


def test_an_old_checkpoint_does_not_cover_the_change(
    policy_cluster: NodeTestCluster,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The ledger names too low a number and serves the checkpoint from before the change."""
    policy_cluster.advance_clock(1)
    node = policy_cluster.sam
    old_view = node.engine.ledger.get_latest_checkpoint()
    old_seq = str(old_view.body["sequence"])
    real_submit = node.engine.ledger.submit_policy_update
    real_checkpoint = node.engine.ledger.get_latest_checkpoint
    submitted = False

    def submit(body: Any, **kwargs: Any) -> PolicyUpdateResponse:
        nonlocal submitted
        answer = real_submit(body, **kwargs)
        submitted = True
        return answer.model_copy(update={"checkpoint_seq": old_seq})

    with monkeypatch.context() as patch:
        patch.setattr(node.engine.ledger, "submit_policy_update", submit)
        patch.setattr(node.engine.ledger, "get_latest_checkpoint", lambda: old_view if submitted else real_checkpoint())
        _apply_key_change(policy_cluster)
        checked = node.engine.status.verify_latest_checkpoint()
        assert checked is not None and str(checked.body["sequence"]) == old_seq

    event = _single_policy_event(policy_cluster)
    assert event.verification.verified is False
    assert event.verification.checkpoint_seq is None


def test_unreachable_checkpoint_still_applies_and_emits_unverified(
    policy_cluster: NodeTestCluster,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    node = policy_cluster.sam
    real_submit = node.engine.ledger.submit_policy_update
    real_checkpoint = node.engine.ledger.get_latest_checkpoint
    submitted = False
    failures: list[bool] = []

    def submit(body: Any, **kwargs: Any) -> PolicyUpdateResponse:
        nonlocal submitted
        answer = real_submit(body, **kwargs)
        submitted = True
        return answer

    def unreachable_after_submit() -> Any:
        if submitted:
            failures.append(True)
            raise TimeoutError("checkpoint unavailable")
        return real_checkpoint()

    with monkeypatch.context() as patch:
        patch.setattr(node.engine.ledger, "submit_policy_update", submit)
        patch.setattr(node.engine.ledger, "get_latest_checkpoint", unreachable_after_submit)
        _apply_key_change(policy_cluster)
        with pytest.raises(StatusUnavailableError, match="failed to fetch"):
            node.engine.status.verify_latest_checkpoint()

    assert failures
    event = _single_policy_event(policy_cluster)
    assert event.verification.verified is False
    assert event.verification.checkpoint_seq is None


def test_checkpoint_without_a_quorum_still_applies_and_emits_unverified(
    policy_cluster: NodeTestCluster,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    node = policy_cluster.sam
    real_submit = node.engine.ledger.submit_policy_update
    real_checkpoint = node.engine.ledger.get_latest_checkpoint
    submitted = False

    def submit(body: Any, **kwargs: Any) -> PolicyUpdateResponse:
        nonlocal submitted
        answer = real_submit(body, **kwargs)
        submitted = True
        return answer

    def weak_checkpoint_after_submit() -> Any:
        view = real_checkpoint()
        if submitted:
            assert len(view.signatures) > 1
            return view.model_copy(update={"signatures": view.signatures[:1]})
        return view

    with monkeypatch.context() as patch:
        patch.setattr(node.engine.ledger, "submit_policy_update", submit)
        patch.setattr(node.engine.ledger, "get_latest_checkpoint", weak_checkpoint_after_submit)
        _apply_key_change(policy_cluster)
        with pytest.raises(StatusUnavailableError, match="quorum failed"):
            node.engine.status.verify_latest_checkpoint()

    event = _single_policy_event(policy_cluster)
    assert event.verification.verified is False
    assert event.verification.checkpoint_seq is None


def test_final_answer_without_a_sequence_emits_unverified(
    policy_cluster: NodeTestCluster,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    node = policy_cluster.sam
    real_submit = node.engine.ledger.submit_policy_update

    def submit(body: Any, **kwargs: Any) -> PolicyUpdateResponse:
        answer = real_submit(body, **kwargs)
        assert answer.status == "FINAL"
        return answer.model_copy(update={"checkpoint_seq": None})

    with monkeypatch.context() as patch:
        patch.setattr(node.engine.ledger, "submit_policy_update", submit)
        _apply_key_change(policy_cluster)

    event = _single_policy_event(policy_cluster)
    assert event.verification.verified is False
    assert event.verification.checkpoint_seq is None


def test_already_final_change_keeps_its_checked_status_basis(
    policy_cluster: NodeTestCluster,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    node = policy_cluster.sam
    record, checked = _record_checkpoints(node)
    with monkeypatch.context() as patch:
        patch.setattr(node.engine.status, "verify_latest_checkpoint", record)
        _apply_key_change(policy_cluster, console_first=True)

    event = _single_policy_event(policy_cluster)
    assert event.verification.verified is True
    assert event.verification.checkpoint_seq in checked
    assert event.verification.checkpoint_seq == str(max(map(parse_index, checked)))

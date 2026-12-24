"""A policy update records its mark and policy.epoch_changed event together and once."""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from wwaa_services.agent_node.api_contract import AgentEvent
from wwaa_services.agent_node.mesh_contract import OwnerApprovalSubmission
from wwaa_services.agent_node.runtime.approvals import _APPLIED_UPDATE

from tests.protocol.node.conftest import NodeHandle, NodeTestCluster, SessionCryptoCluster, _stop_proc


class Crash(BaseException):
    """The node stops without running an ordinary exception handler."""


@pytest.fixture()
def policy_cluster(tmp_path: Path, crypto_cluster: SessionCryptoCluster) -> Iterator[NodeTestCluster]:
    """Dedicated Sam signer clone on a real ledger so durable epoch bumps stay isolated."""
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


def _policy_events(node: NodeHandle) -> list[AgentEvent]:
    rows, _, has_more = node.engine.store.list_events(kinds=["policy.epoch_changed"], limit=20)
    assert not has_more
    return [AgentEvent.model_validate(row) for row in rows]


def _direct_delivery(
    node: NodeHandle,
    captured: list[tuple[OwnerApprovalSubmission, str]] | None = None,
) -> Any:
    """Bypass the ASGI threadpool so Crash propagates cleanly to the test."""

    def submit(body: OwnerApprovalSubmission, *, idempotency_key: str) -> Any:
        if captured is not None:
            captured.append((body, idempotency_key))
        return node.engine.approvals.submit_owner_approval(body, idempotency_key=idempotency_key)

    return submit


def test_stop_at_policy_event_recovers_once_on_status_read(
    policy_cluster: NodeTestCluster,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Stopping where policy.epoch_changed would be written rolls back so catch-up emits it once."""
    node = policy_cluster.sam
    digest = node.engine.approvals.request_key_change().approval_request_digest
    real_append = node.engine.store.append_event
    stopped = False

    def stop_at_policy_event(*args: Any, **kwargs: Any) -> Any:
        nonlocal stopped
        if kwargs.get("kind") == "policy.epoch_changed":
            stopped = True
            raise Crash
        return real_append(*args, **kwargs)

    with monkeypatch.context() as patch, pytest.raises(Crash):
        patch.setattr(node.owner_client, "submit_owner_approval", _direct_delivery(node))
        patch.setattr(node.engine.store, "append_event", stop_at_policy_event)
        policy_cluster.approve_via_owner_console(node, digest)
    assert stopped

    restarted = policy_cluster.restart_node("sam")
    account_state, watermark, _, _ = restarted.engine.status.get_gate_context()
    assert account_state is not None and watermark is not None
    assert account_state.policy_state["policy_epoch"] == "2"

    events = _policy_events(restarted)
    assert len(events) == 1
    assert events[0].payload == {"policy_epoch": "2", "record_type": "auth.policy_update"}
    assert events[0].verification.policy_epoch == "2"
    assert events[0].verification.verified is True
    assert events[0].verification.checkpoint_seq is not None

    assert str(restarted.signer_stats()["policy_epoch"]) == "2"
    [enrolled] = policy_cluster.ledger_client.get_account_status("sam").keyset["delegate_key_ids"]
    assert restarted.engine.signer.get_public("delegate", account_id="sam").key_id == enrolled
    assert restarted.engine.store.get_meta(_APPLIED_UPDATE) == digest
    assert restarted.engine.store.get_meta("policy_epoch") == "2"
    row = restarted.engine.store.get_approval(digest)
    assert row is not None and row["status"] == "APPROVED"

    # A second status read must not emit a duplicate event.
    restarted.engine.status.get_gate_context()
    assert _policy_events(restarted) == events


@pytest.mark.parametrize("same_key", [True, False], ids=["same-key", "other-key"])
def test_stop_before_resolve_and_retry_emits_policy_event_once(
    policy_cluster: NodeTestCluster,
    monkeypatch: pytest.MonkeyPatch,
    same_key: bool,
) -> None:
    """Resending an unresolved approval after restart resolves it without a second event."""
    node = policy_cluster.sam
    digest = node.engine.approvals.request_key_change().approval_request_digest
    captured: list[tuple[OwnerApprovalSubmission, str]] = []
    real_resolve = node.engine.store.resolve_approval
    stopped = False

    def stop_before_resolve(*args: Any, **kwargs: Any) -> bool:
        nonlocal stopped
        if kwargs.get("approval_request_digest") == digest:
            stopped = True
            raise Crash
        return real_resolve(*args, **kwargs)

    with monkeypatch.context() as patch, pytest.raises(Crash):
        patch.setattr(node.owner_client, "submit_owner_approval", _direct_delivery(node, captured))
        patch.setattr(node.engine.store, "resolve_approval", stop_before_resolve)
        # The node itself takes the change to the ledger, so its last status read is from before it.
        policy_cluster.approve_via_owner_console(node, digest, with_sequencer=False)
    assert stopped and len(captured) == 1
    assert node.engine.store.get_meta("policy_epoch") == "2"
    submission, original_key = captured[0]

    restarted = policy_cluster.restart_node("sam")
    events_before = _policy_events(restarted)
    assert len(events_before) == 1
    pending = restarted.engine.store.get_approval(digest)
    assert pending is not None and pending["status"] == "PENDING"
    assert restarted.engine.store.get_meta(_APPLIED_UPDATE) == digest

    retry_key = original_key if same_key else "retry-policy-approval-2"
    ack = restarted.owner_client.submit_owner_approval(submission, idempotency_key=retry_key)
    assert ack.accepted is True
    assert ack.status == "APPROVED"
    assert ack.approval_request_digest == digest

    resolved = restarted.engine.store.get_approval(digest)
    assert resolved is not None and resolved["status"] == "APPROVED"
    events_after = _policy_events(restarted)
    assert len(events_after) == 1
    assert events_after == events_before
    assert str(restarted.signer_stats()["policy_epoch"]) == "2"


@pytest.mark.parametrize("stop_at", ["at-event", "at-mark"], ids=["at-event", "at-mark"])
def test_stop_in_the_middle_leaves_neither_mark_nor_event(
    policy_cluster: NodeTestCluster,
    monkeypatch: pytest.MonkeyPatch,
    stop_at: str,
) -> None:
    """A crash mid-transaction rolls back both the applied mark and policy.epoch_changed."""
    node = policy_cluster.sam
    digest = node.engine.approvals.request_key_change().approval_request_digest
    real_append = node.engine.store.append_event
    real_set_meta = node.engine.store.set_meta
    stopped = False

    def stop_at_event(*args: Any, **kwargs: Any) -> Any:
        nonlocal stopped
        if kwargs.get("kind") == "policy.epoch_changed":
            stopped = True
            raise Crash
        return real_append(*args, **kwargs)

    def stop_at_mark(key: str, value: str) -> None:
        nonlocal stopped
        if key == _APPLIED_UPDATE:
            stopped = True
            raise Crash
        real_set_meta(key, value)

    with monkeypatch.context() as patch, pytest.raises(Crash):
        patch.setattr(node.owner_client, "submit_owner_approval", _direct_delivery(node))
        if stop_at == "at-event":
            patch.setattr(node.engine.store, "append_event", stop_at_event)
        else:
            patch.setattr(node.engine.store, "set_meta", stop_at_mark)
        policy_cluster.approve_via_owner_console(node, digest, with_sequencer=False)
    assert stopped

    # Read the store directly right after the crash and again after reopening it.
    assert node.engine.store.get_meta(_APPLIED_UPDATE) is None
    assert node.engine.store.get_meta("policy_epoch") == "1"
    assert _policy_events(node) == []

    restarted = policy_cluster.restart_node("sam")
    assert restarted.engine.store.get_meta(_APPLIED_UPDATE) is None
    assert restarted.engine.store.get_meta("policy_epoch") == "1"
    assert _policy_events(restarted) == []
    pending = restarted.engine.store.get_approval(digest)
    assert pending is not None and pending["status"] == "PENDING"


def test_two_policy_updates_emit_one_event_per_epoch(
    policy_cluster: NodeTestCluster,
) -> None:
    """Two distinct cold-approved updates produce two events, one for each new epoch."""
    node = policy_cluster.sam

    first_digest = node.engine.approvals.request_key_change().approval_request_digest
    first_done = policy_cluster.approve_via_owner_console(node, first_digest)
    assert first_done.outcome == "APPROVED"
    assert policy_cluster.ledger_client.get_account_status("sam").policy_state["policy_epoch"] == "2"

    second_digest = node.engine.approvals.request_key_change().approval_request_digest
    assert second_digest != first_digest
    second_done = policy_cluster.approve_via_owner_console(node, second_digest)
    assert second_done.outcome == "APPROVED"
    assert policy_cluster.ledger_client.get_account_status("sam").policy_state["policy_epoch"] == "3"

    assert str(node.signer_stats()["policy_epoch"]) == "3"
    assert node.engine.store.get_meta(_APPLIED_UPDATE) == second_digest
    assert node.engine.store.get_meta("policy_epoch") == "3"

    events = _policy_events(node)
    assert len(events) == 2
    assert [event.payload for event in events] == [
        {"policy_epoch": "2", "record_type": "auth.policy_update"},
        {"policy_epoch": "3", "record_type": "auth.policy_update"},
    ]
    assert [event.verification.policy_epoch for event in events] == ["2", "3"]
    assert all(
        event.verification.verified and event.verification.checkpoint_seq is not None
        for event in events
    )

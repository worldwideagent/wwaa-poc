"""Concurrent duplicate captures must share one revision without merging distinct content."""

from __future__ import annotations

import threading
from concurrent.futures import ThreadPoolExecutor
from typing import Any

import pytest
from wwaa_core.errors import Decision, Stage
from wwaa_core.spine import MemoryClass
from wwaa_core.types import validate
from wwaa_core.wwap.envelope import payload_digest_for
from wwaa_services.agent_node.api_contract import AppSchemaRegisterRequest, EpisodeIngestRequest
from wwaa_services.agent_node.runtime.procedures import VALIDATION_PURPOSE, evaluate_procedure

from tests.protocol.node.conftest import NodeTestCluster
from tests.protocol.node.test_m2_promotion import _publish
from tests.protocol.node.test_r5_ruling19_events_spine import (
    _setup_open_act1_holds,
    _sign_real_envelope_with_delegate,
)

WAIT_FOR_SECOND_S = 2.0
JOIN_TIMEOUT_S = 20.0


def _capture_at_barrier(
    memory: Any,
    barrier: threading.Barrier,
    *,
    object_id: str,
    payload: dict[str, Any],
) -> Any:
    barrier.wait(timeout=JOIN_TIMEOUT_S)
    return memory.capture_border_episode(
        object_id=object_id,
        payload=payload,
        author_principal="sam",
        purpose="example:observation",
    )


def test_same_statement_in_two_envelopes_captures_once(
    cluster: NodeTestCluster,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A paused border lookup must not let a fresh envelope capture the same revision again."""
    pinned = _setup_open_act1_holds(cluster, suffix="same-border")
    slot = pinned.protocol_terms.observation_slots[0]
    statement = validate(
        "obs.statement",
        {
            "schema": "wwaa-poc/obs.statement/1",
            "subject_ref": pinned.term_cid,
            "role": "openstay:checkout",
            "kind": slot,
            "observed_at": "1",
            "measurements_digest": pinned.protocol_terms.completion_predicate_digest,
            "previous_digest": None,
            "observation_slot": slot,
        },
    )
    signer = cluster.crypto.signers["sam-signer"]
    first_envelope = _sign_real_envelope_with_delegate(
        cluster,
        signer_handle=signer,
        account_id="sam",
        env_type="obs.statement",
        payload=statement,
        audience=cluster.genesis.ledger_issuer(),
    )
    second_envelope = _sign_real_envelope_with_delegate(
        cluster,
        signer_handle=signer,
        account_id="sam",
        env_type="obs.statement",
        payload=statement,
        audience=cluster.genesis.ledger_issuer(),
    )
    assert first_envelope["att"][0]["ctx"]["nonce"] != second_envelope["att"][0]["ctx"]["nonce"]

    engine = cluster.alex.engine
    spine = engine.memory.spine
    statement_digest = payload_digest_for("obs.statement", statement)
    object_id = f"obs-{statement_digest[5:21]}"
    at_gap = threading.Event()
    go_on = threading.Event()
    second_done = threading.Event()
    paused = False
    real_revisions = spine.revisions

    def pause_after_lookup(*args: Any, **kwargs: Any) -> Any:
        nonlocal paused
        revisions = real_revisions(*args, **kwargs)
        if kwargs.get("object_id") == object_id and not paused:
            paused = True
            assert revisions == []
            at_gap.set()
            assert go_on.wait(JOIN_TIMEOUT_S), "timed out waiting to continue the first border request"
        return revisions

    def run_second() -> Any:
        try:
            return engine.border.handle_envelope("consultations", second_envelope)
        finally:
            second_done.set()

    with monkeypatch.context() as patch, ThreadPoolExecutor(max_workers=2) as pool:
        patch.setattr(spine, "revisions", pause_after_lookup)
        first = pool.submit(engine.border.handle_envelope, "consultations", first_envelope)
        try:
            assert at_gap.wait(JOIN_TIMEOUT_S), "the first border request did not reach the memory lookup"
            second = pool.submit(run_second)
            second_done.wait(WAIT_FOR_SECOND_S)
        finally:
            go_on.set()
        first_response = first.result(timeout=JOIN_TIMEOUT_S)
        second_response = second.result(timeout=JOIN_TIMEOUT_S)

    for response in (first_response, second_response):
        assert response.accepted is True
        assert response.stage is Stage.CONFIRMED
        assert response.decision is Decision.ALLOW
    assert first_response.episode_digest == second_response.episode_digest
    revisions = spine.revisions(spine_class=MemoryClass.EPISODES, object_id=object_id)
    assert len(revisions) == 1
    assert revisions[0].revision_id == first_response.episode_digest
    report = spine.verify_chain()
    assert report.ok, report.error


def test_eight_direct_captures_share_one_revision(cluster: NodeTestCluster) -> None:
    """Eight callers released together must all receive the existing content-addressed revision."""
    memory = cluster.alex.engine.memory
    object_id = "eight-callers"
    payload = {"statement": "same-content", "sequence": 1}
    barrier = threading.Barrier(8)

    with ThreadPoolExecutor(max_workers=8) as pool:
        futures = [
            pool.submit(_capture_at_barrier, memory, barrier, object_id=object_id, payload=payload)
            for _ in range(8)
        ]
        revisions = [future.result(timeout=JOIN_TIMEOUT_S) for future in futures]

    assert len({revision.revision_id for revision in revisions}) == 1
    stored = memory.spine.revisions(spine_class=MemoryClass.EPISODES, object_id=object_id)
    assert len(stored) == 1
    assert stored[0].revision_id == revisions[0].revision_id
    report = memory.spine.verify_chain()
    assert report.ok, report.error


def test_different_senders_and_content_remain_distinct(cluster: NodeTestCluster) -> None:
    """Deduplication must compare the author and payload as well as the object id."""
    memory = cluster.alex.engine.memory
    payload = {"statement": "same-content"}

    first_sender = memory.capture_border_episode(
        object_id="two-senders",
        payload=payload,
        author_principal="sam",
        purpose="example:observation",
    )
    second_sender = memory.capture_border_episode(
        object_id="two-senders",
        payload=payload,
        author_principal="alex",
        purpose="example:observation",
    )
    sender_revisions = memory.spine.revisions(spine_class=MemoryClass.EPISODES, object_id="two-senders")
    assert len(sender_revisions) == 2
    assert first_sender.revision_id != second_sender.revision_id

    first_content = memory.capture_border_episode(
        object_id="two-contents",
        payload=payload,
        author_principal="sam",
        purpose="example:observation",
    )
    second_content = memory.capture_border_episode(
        object_id="two-contents",
        payload={"statement": "different-content"},
        author_principal="sam",
        purpose="example:observation",
    )
    content_revisions = memory.spine.revisions(spine_class=MemoryClass.EPISODES, object_id="two-contents")
    assert len(content_revisions) == 2
    assert first_content.revision_id != second_content.revision_id
    report = memory.spine.verify_chain()
    assert report.ok, report.error


def test_procedure_evaluation_writes_one_receipt(
    fresh_real_cluster: NodeTestCluster,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Two validations paused around the receipt lookup must both finish with one receipt."""
    publication = _publish(fresh_real_cluster)
    seed = fresh_real_cluster.genesis.seeded_procedures_for_account("maya")[0]
    node = fresh_real_cluster.alex
    schema = node.app_client.register_app_schema(
        AppSchemaRegisterRequest(schema_document={"type": "object"}),
        idempotency_key="same-procedure-schema",
    )
    source_digest = node.app_client._req(
        "POST",
        "/agent/v1/spine/episodes",
        json_body=EpisodeIngestRequest(
            object_id=seed.procedure_id,
            purpose="rights:module-procedure",
            app_schema_cid=schema.app_schema_cid,
            payload={
                "publication_episode_digest": publication,
                "procedure_digest": seed.procedure_digest,
            },
        ).model_dump(mode="json"),
        idempotency_key="same-procedure-source",
    )["revision_digest"]

    engine = node.engine
    spine = engine.memory.spine
    source = spine.revision(source_digest)
    object_id = f"validation-{source.revision_id[5:37]}"
    at_gap = threading.Event()
    go_on = threading.Event()
    second_done = threading.Event()
    paused = False
    real_revisions = spine.revisions

    def pause_after_lookup(*args: Any, **kwargs: Any) -> Any:
        nonlocal paused
        revisions = real_revisions(*args, **kwargs)
        if kwargs.get("object_id") == object_id and not paused:
            paused = True
            assert revisions == []
            at_gap.set()
            assert go_on.wait(JOIN_TIMEOUT_S), "timed out waiting to continue the first validation"
        return revisions

    def run_second() -> None:
        try:
            evaluate_procedure(engine, source, seed.bom_revision_digest)
        finally:
            second_done.set()

    with monkeypatch.context() as patch, ThreadPoolExecutor(max_workers=2) as pool:
        patch.setattr(spine, "revisions", pause_after_lookup)
        first = pool.submit(evaluate_procedure, engine, source, seed.bom_revision_digest)
        try:
            assert at_gap.wait(JOIN_TIMEOUT_S), "the first validation did not reach the receipt lookup"
            second = pool.submit(run_second)
            second_done.wait(WAIT_FOR_SECOND_S)
        finally:
            go_on.set()
        first.result(timeout=JOIN_TIMEOUT_S)
        second.result(timeout=JOIN_TIMEOUT_S)

    receipts = spine.revisions(spine_class=MemoryClass.EPISODES, object_id=object_id)
    assert len(receipts) == 1
    assert receipts[0].header["purpose"] == VALIDATION_PURPOSE
    assert receipts[0].payload["source_revision_digest"] == source.revision_id
    report = spine.verify_chain()
    assert report.ok, report.error

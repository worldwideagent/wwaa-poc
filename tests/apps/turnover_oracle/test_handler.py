"""Tests for module publication workflow, consultation handler loop, and data port."""

from __future__ import annotations

import pytest
from turnover_oracle.fixtures import FIXTURE_EVAL_EPISODE_DIGEST, InMemoryPublisherPort
from turnover_oracle.handler import ConsultationHandlerLoop, publish_module_to_node
from turnover_oracle.models import AgentEvent
from turnover_oracle.port import PublisherDataPort
from turnover_oracle.predicate import MODULE_ADDRESS, MODULE_TITLE, PREDICATE_VERSION
from turnover_oracle.sdk_port import SdkPublisherDataPort

from tests.stubnode import build_act1_stub_node


@pytest.mark.unit
@pytest.mark.apps
def test_publish_module_submits_unsigned_bom_terms_and_offer_drafts() -> None:
    port = InMemoryPublisherPort.for_fixture_state("unpublished")
    assert isinstance(port, PublisherDataPort)
    assert port.get_module_snapshot().publication_status == "UNPUBLISHED"

    outcome = publish_module_to_node(port, operation_key="pub-test-001")

    assert outcome.draft_result.decision == "ALLOW"
    assert outcome.draft_result.stage == "CONFIRMED"
    assert len(port.submitted_bom_drafts) == 1
    assert len(port.submitted_terms_drafts) == 1
    assert len(port.submitted_drafts) == 1

    bom_key, bom_draft = port.submitted_bom_drafts[0]
    assert bom_key == "pub-test-001:bom"
    assert bom_draft.module_title == MODULE_TITLE
    assert bom_draft.module_address == MODULE_ADDRESS
    assert len(bom_draft.contributors) == 2
    assert {c.contributor_id: c.pool_share_bp for c in bom_draft.contributors} == {
        "acoustic_lab": "6000",
        "hvac_coop": "4000",
    }

    terms_key, terms_draft = port.submitted_terms_drafts[0]
    assert terms_key == "pub-test-001:terms"
    assert terms_draft.protocol_terms["fee_amount"] == "10000000"
    assert terms_draft.app_terms["rights_catalogue"] == {
        "CONSULT_EXECUTE": "ALLOW",
        "AI_TRAINING": "DENY",
        "REDISTRIBUTE": "DENY",
    }

    offer_key, offer_draft = port.submitted_drafts[0]
    assert offer_key == "pub-test-001:publish"
    assert offer_draft.suggested_action == "PUBLISH"
    assert offer_draft.term_cid == outcome.terms_receipt.term_cid
    assert offer_draft.bom_revision_digest == outcome.bom_receipt.bom_revision_digest
    assert "signature" not in offer_draft.model_dump()

    snap = port.get_module_snapshot()
    assert snap.publication_status == "PUBLISHED"
    assert snap.term_cid == outcome.terms_receipt.term_cid
    assert snap.bom is not None
    assert snap.bom.bom_revision_digest == outcome.bom_receipt.bom_revision_digest


@pytest.mark.unit
@pytest.mark.apps
def test_handler_loop_polls_evaluates_and_submits_unsigned_pass_result() -> None:
    port = InMemoryPublisherPort.for_fixture_state("pending_consultation")
    loop = ConsultationHandlerLoop(port)

    handled = loop.process_once()
    assert len(handled) == 1
    rec = handled[0]
    assert rec.error is None
    assert rec.predicate_result is not None
    assert rec.predicate_result.verdict == "PASS"
    assert rec.predicate_result.predicate_version == PREDICATE_VERSION
    assert rec.submission is not None
    assert rec.submission.decision == "ALLOW"

    assert len(port.submitted_drafts) == 1
    idem_key, draft = port.submitted_drafts[0]
    assert idem_key == "eval-result:op-consult-req-001:evt-eval-001"
    assert draft.suggested_action == "ATTEST"
    assert draft.in_reply_to == FIXTURE_EVAL_EPISODE_DIGEST
    assert draft.app_terms["predicate_result"]["verdict"] == "PASS"
    assert "signature" not in draft.app_terms["predicate_result"]

    # Cursor advanced; polling again yields nothing and submits nothing new.
    assert loop.cursor == "1"
    assert loop.process_once() == []
    assert len(port.submitted_drafts) == 1
    assert len(port.list_uses()) == 1


@pytest.mark.unit
@pytest.mark.apps
def test_handler_loop_submits_fail_result_when_invariant_violated() -> None:
    fail_event = AgentEvent(
        seq=1,
        event_id="evt-eval-fail",
        kind="request.evaluation",
        operation_id="op-req-cold",
        episode_id=FIXTURE_EVAL_EPISODE_DIGEST,
        counterparty_authority_id="acct:alex",
        counterparty_label="Alex",
        payload={
            "telemetry": {
                "acoustic": {"peak_db_x100": 5500, "avg_db_x100": 4000},
                "hvac": {
                    "indoor_temp_c_x100": 1400,
                    "pipe_temp_c_x100": 200,
                    "ventilation_ach_x100": 50,
                    "humidity_pct_x100": 4500,
                },
                "stay_ref": "stay-cold",
            }
        },
    )
    port = InMemoryPublisherPort(published=True, events=[fail_event])
    loop = ConsultationHandlerLoop(port)

    handled = loop.process_once()
    assert len(handled) == 1
    assert handled[0].predicate_result is not None
    assert handled[0].predicate_result.verdict == "FAIL"
    assert "hvac.pipe_freeze_min" in handled[0].predicate_result.failed_invariants
    assert len(port.submitted_drafts) == 1
    assert port.submitted_drafts[0][1].app_terms["predicate_result"]["verdict"] == "FAIL"


@pytest.mark.unit
@pytest.mark.apps
def test_handler_loop_declines_missed_deadline_without_auto_accept() -> None:
    expired_event = AgentEvent(
        seq=1,
        event_id="evt-eval-expired",
        kind="request.evaluation",
        operation_id="op-req-expired",
        episode_id=FIXTURE_EVAL_EPISODE_DIGEST,
        counterparty_authority_id="acct:alex",
        counterparty_label="Alex",
        deadline="10",
        payload={
            "telemetry": {
                "acoustic": {"peak_db_x100": 5000, "avg_db_x100": 4000},
                "hvac": {
                    "indoor_temp_c_x100": 2000,
                    "pipe_temp_c_x100": 1200,
                    "ventilation_ach_x100": 50,
                    "humidity_pct_x100": 4500,
                },
            }
        },
    )
    port = InMemoryPublisherPort(published=True, events=[expired_event], ref_epoch=72)
    loop = ConsultationHandlerLoop(port)

    handled = loop.process_once()
    assert len(handled) == 1
    assert handled[0].submission is None
    assert handled[0].error is not None
    assert "deadline" in handled[0].error.lower()
    assert port.submitted_drafts == []


@pytest.mark.unit
@pytest.mark.apps
def test_handler_loop_rejects_raw_audio_and_skips_non_evaluation_events() -> None:
    events = [
        AgentEvent(
            seq=1,
            event_id="evt-receipt",
            kind="receipt.final",
            operation_id="op-other",
            payload={},
        ),
        AgentEvent(
            seq=2,
            event_id="evt-bad-audio",
            kind="request.evaluation",
            operation_id="op-bad-audio",
            episode_id=FIXTURE_EVAL_EPISODE_DIGEST,
            payload={
                "telemetry": {
                    "acoustic": {"peak_db_x100": 5000, "avg_db_x100": 4000, "raw_audio": "forbidden"},
                    "hvac": {
                        "indoor_temp_c_x100": 2000,
                        "pipe_temp_c_x100": 1000,
                        "ventilation_ach_x100": 50,
                        "humidity_pct_x100": 4500,
                    },
                }
            },
        ),
    ]
    port = InMemoryPublisherPort(published=True, events=events)
    loop = ConsultationHandlerLoop(port)

    handled = loop.process_once()
    assert len(handled) == 1
    assert handled[0].error is not None
    assert "Raw audio" in handled[0].error
    assert handled[0].submission is None
    assert port.submitted_drafts == []


@pytest.mark.unit
@pytest.mark.apps
def test_publish_module_idempotency_returns_same_receipts() -> None:
    port = InMemoryPublisherPort.for_fixture_state("unpublished")
    first = publish_module_to_node(port, operation_key="pub-idem-42")
    second = publish_module_to_node(port, operation_key="pub-idem-42")

    assert first == second
    assert len(port.submitted_bom_drafts) == 1
    assert len(port.submitted_terms_drafts) == 1
    assert len(port.submitted_drafts) == 1


@pytest.mark.unit
@pytest.mark.apps
def test_sdk_port_implements_protocol_against_in_process_stub_node() -> None:
    stub = build_act1_stub_node()
    sdk_port = SdkPublisherDataPort(
        node_url="http://sam-node:7100/agent/v1",
        app_token=stub.token,
        transport=stub.transport(),
        poll_wait_ms=0,
    )
    try:
        assert isinstance(sdk_port, PublisherDataPort)
        principal = sdk_port.get_principal()
        assert principal.connection_mode == "node_sdk"
        assert principal.account_id == "acct-sam"
        assert principal.node_id == "sam-node"
    finally:
        sdk_port.close()

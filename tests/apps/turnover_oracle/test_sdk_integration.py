"""In-process SDK adapter and stub-node integration tests (zero real network).

Exercises `SdkPublisherDataPort`, `EventPoller` background polling, and the
publisher web UI against the OpenAPI-validated `StubNode(persona=PUBLISHER_PERSONA)`
from `tests/stubnode`. Also wraps every transport to guarantee ZERO JSON floats
appear at any depth in any outbound request sent to the node.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient
from turnover_oracle.app import create_app
from turnover_oracle.config import AppSettings
from turnover_oracle.handler import ConsultationHandlerLoop, publish_module_to_node
from turnover_oracle.models import UnsignedDraftIntent
from turnover_oracle.port import PublisherDataPort
from turnover_oracle.predicate import TelemetrySummary, evaluate_turnover_predicate
from turnover_oracle.sdk_port import SdkPublisherDataPort
from wwaa_app_sdk import ActionKind

from tests.stubnode import PUBLISHER_PERSONA, StubNode, act1

EXTERNAL_URL_RE = re.compile(r"(?:https?://|(?<![:\w])//[A-Za-z0-9.-]+\.[A-Za-z]{2,})", re.IGNORECASE)

# Domain vocabulary that must NEVER cross to the node outside opaque app_terms.
DOMAIN_WORDS = frozenset(
    {
        "turnover",
        "smartturnover",
        "acoustic",
        "hvac",
        "decibel",
        "peak_db",
        "avg_db",
        "stay",
        "checkout",
        "pipe_temp",
        "humidity",
        "ventilation",
        "cleaner",
        "openstay",
        "rental",
        "damage",
        "cleaning",
        "door",
        "night",
        "booking",
    }
)


@dataclass(frozen=True)
class RecordedHttpRequest:
    """One raw HTTP request sent by `AgentClient` to the stub node."""

    method: str
    path: str
    query: str
    headers: dict[str, str]
    json_body: Any


def _forbid_json_float(token: str) -> Any:
    raise AssertionError(f"Forbidden JSON float literal sent to node: {token!r}")


def _assert_all_json_numbers_are_integers(value: Any, location: str = "$") -> None:
    if isinstance(value, float):
        raise AssertionError(f"JSON float found at {location}: {value!r}")
    if isinstance(value, dict):
        for k, v in value.items():
            _assert_all_json_numbers_are_integers(v, f"{location}.{k}")
    elif isinstance(value, list):
        for idx, item in enumerate(value):
            _assert_all_json_numbers_are_integers(item, f"{location}[{idx}]")


# Suite-wide audit log of every request body transmitted via RecordingTransport.
_SUITE_RECORDED_REQUESTS: list[RecordedHttpRequest] = []


class RecordingTransport(httpx.BaseTransport):
    """Wraps `StubNode.transport()` to record and strictly integer-check every outbound body."""

    def __init__(self, inner: httpx.BaseTransport) -> None:
        self._inner = inner
        self.requests: list[RecordedHttpRequest] = []

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        body: Any = None
        if request.content:
            raw_text = request.content.decode("utf-8")
            body = json.loads(raw_text, parse_float=_forbid_json_float)
            _assert_all_json_numbers_are_integers(body, f"{request.method} {request.url.path}")
        rec = RecordedHttpRequest(
            method=request.method.upper(),
            path=request.url.path,
            query=request.url.query.decode("utf-8"),
            headers=dict(request.headers.items()),
            json_body=body,
        )
        self.requests.append(rec)
        _SUITE_RECORDED_REQUESTS.append(rec)
        return self._inner.handle_request(request)


class UnreachableTransport(httpx.BaseTransport):
    """Simulates a down/unreachable node without touching any real network."""

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("Connection refused (simulated offline node)", request=request)


def _passing_telemetry_x100() -> dict[str, Any]:
    return {
        "acoustic": {
            "peak_db_x100": 5900,
            "avg_db_x100": 4050,
            "measurement_window_minutes": 60,
        },
        "hvac": {
            "indoor_temp_c_x100": 2050,
            "pipe_temp_c_x100": 1350,
            "ventilation_ach_x100": 55,
            "humidity_pct_x100": 4500,
        },
        "stay_ref": "booking-2-stub",
    }


def _build_publisher_stub(*, seeded_settled: bool = False, with_unknown_op: bool = False) -> StubNode:
    """Create a real `StubNode(persona=PUBLISHER_PERSONA)` configured for Maya's tests."""
    stub = StubNode(persona=PUBLISHER_PERSONA, simulate_lost_ack=True)
    stub._watermark = "72"

    if seeded_settled:
        policy = act1.act2_royalty_policy()
        allocation = act1.act2_allocation()
        stub.register_royalty_policy(policy)
        stub.register_allocation(allocation)

        bom_digest = policy["bom_revision_digest"]
        royalty_digest = policy["royalty_policy_digest"]
        alloc_digest = allocation["allocation_digest"]
        receipt_digest = allocation["use_receipt_digest"]
        term_cid = act1.fixture_digest(0x82)

        stub._balances = [
            {
                "account_ref": f"spendable:{act1.ACT1_MAYA_ACCOUNT}",
                "kind": "spendable",
                "asset_id": act1.FIXTURE_ASSET_ID,
                "exponent": act1.FIXTURE_ASSET_EXPONENT,
                "booked": "7000000",
                "booked_display": act1.format_stub_display("7000000"),
                "ref_epoch": "72",
                "live": "7000000",
                "live_display": act1.format_stub_display("7000000"),
            },
            {
                "account_ref": "commons:reserve",
                "kind": "commons",
                "asset_id": act1.FIXTURE_ASSET_ID,
                "exponent": act1.FIXTURE_ASSET_EXPONENT,
                "booked": "62350",
                "booked_display": act1.format_stub_display("62350"),
                "ref_epoch": "72",
                "live": "62350",
                "live_display": act1.format_stub_display("62350"),
            },
        ]
        stub._boms[bom_digest] = {
            "bom_revision_digest": bom_digest,
            "tenant": act1.ACT1_MAYA_ACCOUNT,
            "bom_id": "bom-pub-v1",
            "bom_revision": "1",
            "supersedes_manifest_digest": None,
            "artifact": {
                "kind": "PROCEDURE",
                "object_id": "proc-pub-v1",
                "revision_id": "rev-1",
                "digest": term_cid,
            },
            "observer_policy_digest": act1.ACT1_OBSERVER_POLICY_DIGEST,
            "evidence_graph_root": act1.ACT1_EVIDENCE_GRAPH_ROOT,
            "evidence_as_of_position": "1",
            "evidence_at": "72",
            "limits": {
                "max_depth": "1",
                "max_nodes": "2",
                "max_edges": "2",
                "cycle_rule": "REJECT",
            },
            "dependencies": [
                {
                    "ordinal": "0",
                    "ref": {
                        "issuer": "acct-upstream-1",
                        "revision_id": "rev-up-1",
                        "digest": act1.fixture_digest(0x91),
                    },
                    "edge_type": "DERIVED_FROM",
                    "materiality": "ESSENTIAL",
                    "rights": {"grant_digest": None, "license_digest": None, "actions": ["CONSULT_EXECUTE"]},
                    "royalty": {"royalty_policy_digest": royalty_digest, "obligation_id": "obl-up-1"},
                },
                {
                    "ordinal": "1",
                    "ref": {
                        "issuer": "acct-upstream-2",
                        "revision_id": "rev-up-2",
                        "digest": act1.fixture_digest(0x92),
                    },
                    "edge_type": "DERIVED_FROM",
                    "materiality": "ESSENTIAL",
                    "rights": {"grant_digest": None, "license_digest": None, "actions": ["CONSULT_EXECUTE"]},
                    "royalty": {"royalty_policy_digest": royalty_digest, "obligation_id": "obl-up-2"},
                },
            ],
            "unknown_dependencies": [],
            "revoked_dependencies": [],
            "completeness_label": "COMPLETE_FOR_DECLARED_CLOSURE",
            "royalty_policy_digest": royalty_digest,
            "use_receipt_digests": [receipt_digest],
        }
        stub._terms[term_cid] = {
            "term_cid": term_cid,
            "hash_suite": "shake256-512",
            "protocol_terms": act1.pinned_protocol_terms_view(
                {
                    "asset_id": act1.FIXTURE_ASSET_ID,
                    "exponent": act1.FIXTURE_ASSET_EXPONENT,
                    "price": "10000000",
                    "fees": [],
                    "holds": [],
                    "completion_predicate_digest": bom_digest,
                    "dispute_policy_digest": act1.ACT1_DISPUTE_POLICY,
                    "rights_dependencies": [],
                    "observation_slots": ["slot:eval_v1"],
                    "bond_ref": None,
                }
            ),
            "app_terms": {
                "app_schema_cid": act1.ACT1_APP_SCHEMA_CID,
                "body": {
                    "module_title": "SmartTurnover & Acoustic/HVAC Invariant Verifier v1",
                    "module_address": "wwap://maya/turnover-verifier-v1",
                    "predicate_version": "1.0.0",
                },
            },
            "all_in_total": {
                "asset_id": act1.FIXTURE_ASSET_ID,
                "exponent": act1.FIXTURE_ASSET_EXPONENT,
                "amount": "10000000",
                "amount_display": act1.format_stub_display("10000000"),
            },
            "hold_previews": [],
            "signed": True,
        }
        stub._operations["op-pub-maya-1"] = {
            "operation_id": "op-pub-maya-1",
            "original_operation_id": "op-pub-maya-1",
            "proposal_id": "prop-pub-1",
            "action_kind": "PUBLISH",
            "decision": "ALLOW",
            "sub_state": None,
            "reason_codes": [],
            "stage": "CONFIRMED",
            "action_intent_digest": act1.fixture_digest(0x88),
            "term_cid": term_cid,
            "exposure": [],
            "receipts": [],
            "approval": None,
            "signer_invoked": True,
            "reconciled": False,
            "bom_revision_digest": bom_digest,
            "next_poll_ms": None,
        }
        stub._operations["op-attest-maya-1"] = {
            "operation_id": "op-attest-maya-1",
            "original_operation_id": "op-attest-maya-1",
            "proposal_id": "prop-attest-1",
            "action_kind": "ATTEST",
            "decision": "ALLOW",
            "sub_state": None,
            "reason_codes": [],
            "stage": "SETTLED",
            "action_intent_digest": act1.fixture_digest(0x89),
            "term_cid": term_cid,
            "exposure": [],
            "receipts": [
                {
                    "receipt_digest": receipt_digest,
                    "accepted_contract_digest": term_cid,
                    "allocation_digest": alloc_digest,
                    "status": "ACCEPTED",
                    "finality_basis": act1.ACT1_FINALITY_BASIS,
                    "checkpoint_seq": "4",
                }
            ],
            "approval": None,
            "signer_invoked": True,
            "reconciled": False,
            "bom_revision_digest": bom_digest,
            "next_poll_ms": None,
        }
        stub._revisions = {
            act1.fixture_digest(0x8A): {
                "revision_digest": act1.fixture_digest(0x8A),
                "object_id": "proc-pub-v1",
                "spine_class": "PROCEDURES",
                "compartment": "PUBLIC_ADVISORY",
                "purpose": "rights:publish",
                "author_principal": act1.ACT1_MAYA_ACCOUNT,
                "status": "PROMOTED",
                "source_label": "node:adjudicator_promoted",
                "license_digest": None,
                "supersedes": None,
                "valid_from": "0",
                "valid_to": None,
                "observed_at": "72",
                "recorded_at": "72",
                "payload_digest": act1.fixture_digest(0x8B),
                "payload": {
                    "module_address": "wwap://maya/turnover-verifier-v1",
                    "term_cid": term_cid,
                    "bom_revision_digest": bom_digest,
                },
            }
        }

    if with_unknown_op:
        stub._operations["op-attest-unknown-1"] = {
            "operation_id": "op-attest-unknown-1",
            "original_operation_id": "op-attest-unknown-1",
            "proposal_id": "prop-unknown-1",
            "action_kind": "ATTEST",
            "decision": "INDETERMINATE",
            "sub_state": "PENDING",
            "reason_codes": ["EFFECT_UNKNOWN"],
            "stage": "UNKNOWN",
            "action_intent_digest": act1.fixture_digest(0x8C),
            "term_cid": act1.ACT1_TERM_CID,
            "exposure": [],
            "receipts": [],
            "approval": None,
            "signer_invoked": True,
            "reconciled": False,
            "bom_revision_digest": None,
            "next_poll_ms": 250,
        }

    return stub


def _extract_csrf(page_html: str) -> str:
    match = re.search(r'name="_csrf"\s+value="([^"]+)"', page_html)
    assert match is not None, "CSRF hidden input missing from rendered page"
    return match.group(1)


def _strip_opaque_app_fields(path: str, obj: Any) -> Any:
    """Remove opaque `app_terms` bodies (and Episode payload) before domain-word inspection."""
    if not isinstance(obj, dict):
        return obj
    cleaned: dict[str, Any] = {}
    for k, v in obj.items():
        if k == "app_terms":
            if isinstance(v, dict) and "app_schema_cid" in v:
                cleaned[k] = {"app_schema_cid": v["app_schema_cid"]}
            continue
        if path == "/agent/v1/spine/episodes" and k == "payload":
            continue
        if isinstance(v, dict):
            cleaned[k] = _strip_opaque_app_fields(path, v)
        elif isinstance(v, list):
            cleaned[k] = [_strip_opaque_app_fields(path, item) for item in v]
        else:
            cleaned[k] = v
    return cleaned


def _collect_strings(obj: Any) -> list[str]:
    found: list[str] = []
    if isinstance(obj, str):
        found.append(obj)
    elif isinstance(obj, dict):
        for k, v in obj.items():
            found.append(str(k))
            found.extend(_collect_strings(v))
    elif isinstance(obj, list):
        for item in obj:
            found.extend(_collect_strings(item))
    return found


@pytest.mark.apps
def test_evaluation_request_on_event_feed_answered_with_unsigned_attest_and_in_reply_to() -> None:
    stub = _build_publisher_stub()
    rec_transport = RecordingTransport(stub.transport())
    eval_episode = act1.fixture_digest(0xAA)
    eval_term = act1.fixture_digest(0xBB)
    stub.push_event(
        "request.evaluation",
        operation_id="op-eval-req-1",
        episode_id=eval_episode,
        term_cid=eval_term,
        sender_authority_id=act1.ACT1_ALEX_ACCOUNT,
        deadline="168",
        payload={
            "utilization_event_id": "util-node-001",
            "counterparty_label": "Alex (OpenStay Host)",
            "telemetry": _passing_telemetry_x100(),
        },
    )

    port = SdkPublisherDataPort(
        node_url="http://maya-node:7100",
        app_token=stub.token,
        transport=rec_transport,
        poll_wait_ms=0,
    )
    try:
        assert isinstance(port, PublisherDataPort)
        loop = ConsultationHandlerLoop(port)
        handled = loop.process_once()

        assert len(handled) == 1
        assert handled[0].error is None
        assert handled[0].predicate_result is not None
        assert handled[0].predicate_result.verdict == "PASS"
        assert handled[0].submission is not None
        assert handled[0].submission.decision == "ALLOW"

        # Verify app schema was registered and referenced in the ATTEST draft carrying in_reply_to.
        schema_reqs = [r for r in rec_transport.requests if r.path == "/agent/v1/app-schemas"]
        assert len(schema_reqs) == 1
        draft_reqs = [r for r in rec_transport.requests if r.path == "/agent/v1/drafts"]
        assert len(draft_reqs) == 1

        body = draft_reqs[0].json_body
        assert body["action_kind"] == "ATTEST"
        assert body["proposed_params"]["in_reply_to"] == eval_episode
        assert body["proposed_params"]["term_cid"] == eval_term
        assert body["proposed_params"]["app_terms"]["app_schema_cid"] == port.app_schema_cid
        assert body["proposed_params"]["app_terms"]["body"]["predicate_result"]["verdict"] == "PASS"
        assert "signature" not in body
        assert "signature" not in body["proposed_params"]["app_terms"]["body"]["predicate_result"]
    finally:
        port.close()


@pytest.mark.apps
def test_background_event_poller_starts_answers_and_stops_with_app_lifespan() -> None:
    stub = _build_publisher_stub()
    rec_transport = RecordingTransport(stub.transport())
    eval_episode = act1.fixture_digest(0xAB)
    stub.push_event(
        "request.evaluation",
        operation_id="op-eval-bg-1",
        episode_id=eval_episode,
        term_cid=act1.fixture_digest(0xAC),
        sender_authority_id=act1.ACT1_ALEX_ACCOUNT,
        deadline="168",
        payload={
            "utilization_event_id": "util-bg-001",
            "counterparty_label": "Alex (OpenStay Host)",
            "telemetry": _passing_telemetry_x100(),
        },
    )

    port = SdkPublisherDataPort(
        node_url="http://maya-node:7100",
        app_token=stub.token,
        transport=rec_transport,
        poll_wait_ms=0,
    )
    settings = AppSettings(
        public_origin="http://publisher.localhost:8085",
        poll_interval_seconds=0.05,
        poll_wait_ms=0,
    )
    app = create_app(port, settings=settings, start_handler_loop=True)

    with TestClient(app) as client:
        resp = client.get("/")
        assert resp.status_code == 200
        # Wait for the background EventPoller task to process the queued request (bounded iterations, no wall-clock assert).
        for _ in range(40):
            if app.state.handler_loop.handled_history:
                break
            client.get("/healthz")
        assert app.state.poller_task is not None
        assert len(app.state.handler_loop.handled_history) == 1
        assert app.state.handler_loop.handled_history[0].predicate_result is not None
        assert app.state.handler_loop.handled_history[0].predicate_result.verdict == "PASS"

    # Background poller task stopped cleanly when app exited.
    assert app.state.poller_task.done()


@pytest.mark.apps
def test_missed_deadline_on_stub_event_never_auto_accepts() -> None:
    stub = _build_publisher_stub()
    rec_transport = RecordingTransport(stub.transport())
    # Node watermark is 72; deadline 10 is already missed.
    stub.push_event(
        "request.evaluation",
        operation_id="op-eval-expired-1",
        episode_id=act1.fixture_digest(0xAD),
        term_cid=act1.fixture_digest(0xAE),
        sender_authority_id=act1.ACT1_ALEX_ACCOUNT,
        deadline="10",
        payload={
            "utilization_event_id": "util-expired-001",
            "counterparty_label": "Alex (OpenStay Host)",
            "telemetry": _passing_telemetry_x100(),
        },
    )

    port = SdkPublisherDataPort(
        node_url="http://maya-node:7100",
        app_token=stub.token,
        transport=rec_transport,
        poll_wait_ms=0,
    )
    try:
        loop = ConsultationHandlerLoop(port)
        handled = loop.process_once()
        assert len(handled) == 1
        assert handled[0].submission is None
        assert handled[0].error is not None
        assert "deadline" in handled[0].error.lower()
        assert [r for r in rec_transport.requests if r.path == "/agent/v1/drafts"] == []
    finally:
        port.close()


@pytest.mark.apps
def test_node_mode_page_shows_node_amounts_uses_and_no_standalone_banner() -> None:
    stub = _build_publisher_stub(seeded_settled=True)
    rec_transport = RecordingTransport(stub.transport())
    port = SdkPublisherDataPort(
        node_url="http://maya-node:7100",
        app_token=stub.token,
        transport=rec_transport,
        poll_wait_ms=0,
    )
    app = create_app(port, start_handler_loop=False)
    try:
        client = TestClient(app)
        resp = client.get("/")
        assert resp.status_code == 200
        body = resp.text

        # Banner rule: standalone banner MUST NOT appear in node mode; header names attached node.
        assert "Standalone mode:" not in body
        assert 'class="standalone-banner"' not in body
        assert "maya-node" in body
        assert "maya-node:7100" in body
        assert resp.headers["referrer-policy"] == "same-origin"

        # No external URLs on the rendered page in node mode.
        assert EXTERNAL_URL_RE.findall(body) == []

        # Compare EVERY amount on screen against the node's verbatim _display strings.
        node_balances = port.get_balances()
        spendable = next(b for b in node_balances if b.kind == "spendable")
        commons = next(b for b in node_balances if b.kind == "commons")
        snapshot = port.get_module_snapshot()
        assert snapshot.consultation_fee is not None

        assert spendable.live.amount == "7000000"
        assert commons.live.amount == "62350"
        assert snapshot.consultation_fee.amount == "10000000"

        assert spendable.live.display == "7.000000 KNC"
        assert commons.live.display == "0.062350 KNC"
        assert snapshot.consultation_fee.display == "10.000000 KNC"

        assert spendable.live.display in body
        assert commons.live.display in body
        assert snapshot.consultation_fee.display in body

        # Uses, receipts, BOM, royalty policy weights, allocation legs, and SPINE status appear verbatim.
        assert "op-attest-maya-1" in body
        assert "SETTLED" in body
        assert "Checkpoint #4" in body
        assert "PROMOTED" in body
        assert "acct-upstream-1" in body
        assert "acct-upstream-2" in body
        assert "70%" in body
        assert "28%" in body
        assert "2%" in body
        assert "60%" in body
        assert "40%" in body
        assert "1.680000 KNC" in body
        assert "1.120000 KNC" in body
    finally:
        port.close()


@pytest.mark.apps
def test_lost_ack_unknown_shows_stage_and_reconciles_without_second_draft() -> None:
    stub = _build_publisher_stub(with_unknown_op=True)
    rec_transport = RecordingTransport(stub.transport())
    port = SdkPublisherDataPort(
        node_url="http://maya-node:7100",
        app_token=stub.token,
        transport=rec_transport,
        poll_wait_ms=0,
    )
    settings = AppSettings(public_origin="http://publisher.localhost:8085")
    app = create_app(port, settings=settings, start_handler_loop=False)
    try:
        client = TestClient(app)
        page = client.get("/")
        assert page.status_code == 200
        assert "UNKNOWN" in page.text
        assert "INDETERMINATE" in page.text
        assert "PENDING" in page.text
        assert "EFFECT_UNKNOWN" in page.text
        assert "op-attest-unknown-1" in page.text

        csrf = _extract_csrf(page.text)
        rec_transport.requests.clear()

        resp = client.post(
            "/actions/reconcile",
            data={
                "_csrf": csrf,
                "operation_id": "op-attest-unknown-1",
                "operation_key": "rec-node-1",
            },
            headers={
                "HX-Request": "true",
                "Origin": "http://publisher.localhost:8085",
            },
        )
        assert resp.status_code == 200
        assert "CONFIRMED" in resp.text
        assert "Reconciled" in resp.text

        # Reconcile called POST /operations/{id}/reconcile ONCE and NEVER submitted a second draft.
        reconcile_reqs = [
            r for r in rec_transport.requests if r.path == "/agent/v1/operations/op-attest-unknown-1/reconcile"
        ]
        draft_reqs = [r for r in rec_transport.requests if r.path == "/agent/v1/drafts"]
        assert len(reconcile_reqs) == 1
        assert draft_reqs == []
    finally:
        port.close()


@pytest.mark.apps
def test_node_unreachable_and_401_and_403_never_fall_back_to_sample_data() -> None:
    # 1. Node unreachable -> HTTP 503 with plain message, Retry link, zero sample data, no standalone banner.
    down_port = SdkPublisherDataPort(
        node_url="http://maya-node:7100",
        app_token="stub-token-full",
        transport=UnreachableTransport(),
        poll_wait_ms=0,
    )
    try:
        client = TestClient(create_app(down_port, start_handler_loop=False))
        resp = client.get("/")
        assert resp.status_code == 503
        assert "unreachable" in resp.text.lower()
        assert "maya-node:7100" in resp.text
        assert "Retry" in resp.text
        assert "Standalone mode:" not in resp.text
        assert "Upstream_Acoustic_Rubric_Lab" not in resp.text
        assert resp.headers["referrer-policy"] == "same-origin"
        assert EXTERNAL_URL_RE.findall(resp.text) == []
    finally:
        down_port.close()

    # 2. Node HTTP 401 TOKEN_INVALID -> HTTP 502 with plain 401/TOKEN_INVALID message and Retry.
    stub = _build_publisher_stub()
    bad_token_port = SdkPublisherDataPort(
        node_url="http://maya-node:7100",
        app_token="wrong-bearer-token",
        transport=stub.transport(),
        poll_wait_ms=0,
    )
    try:
        client = TestClient(create_app(bad_token_port, start_handler_loop=False))
        resp = client.get("/")
        assert resp.status_code == 502
        assert "401" in resp.text
        assert "TOKEN_INVALID" in resp.text
        assert "Retry" in resp.text
        assert "Standalone mode:" not in resp.text
        assert "Upstream_Acoustic_Rubric_Lab" not in resp.text
    finally:
        bad_token_port.close()

    # 3. Node HTTP 403 CAPABILITY_MISSING on publish with read-only token -> HTTP 502 with 403/CAPABILITY_MISSING.
    ro_port = SdkPublisherDataPort(
        node_url="http://maya-node:7100",
        app_token="stub-token-readonly",
        transport=stub.transport(),
        poll_wait_ms=0,
    )
    try:
        settings = AppSettings(public_origin="http://publisher.localhost:8085")
        client = TestClient(create_app(ro_port, settings=settings, start_handler_loop=False))
        initial = client.get("/")
        assert initial.status_code == 200
        csrf = _extract_csrf(initial.text)
        post_resp = client.post(
            "/actions/publish",
            data={"_csrf": csrf, "operation_key": "pub-ro-1"},
            headers={"Origin": "http://publisher.localhost:8085"},
        )
        assert post_resp.status_code == 502
        assert "403" in post_resp.text
        assert "CAPABILITY_MISSING" in post_resp.text
        assert "Retry" in post_resp.text
        assert "Standalone mode:" not in post_resp.text
    finally:
        ro_port.close()


@pytest.mark.boundary
@pytest.mark.apps
def test_no_domain_word_sent_to_node_outside_app_terms() -> None:
    stub = _build_publisher_stub()
    rec_transport = RecordingTransport(stub.transport())
    stub.push_event(
        "request.evaluation",
        operation_id="op-eval-domain-1",
        episode_id=act1.fixture_digest(0xB1),
        term_cid=act1.fixture_digest(0xB2),
        sender_authority_id=act1.ACT1_ALEX_ACCOUNT,
        deadline="168",
        payload={
            "utilization_event_id": "util-domain-001",
            "counterparty_label": "Alex (OpenStay Host)",
            "telemetry": _passing_telemetry_x100(),
        },
    )
    port = SdkPublisherDataPort(
        node_url="http://maya-node:7100",
        app_token=stub.token,
        transport=rec_transport,
        poll_wait_ms=0,
    )
    try:
        publish_module_to_node(port, operation_key="pub-domain-check")
        loop = ConsultationHandlerLoop(port)
        handled = loop.process_once()
        assert len(handled) == 1
        assert handled[0].submission is not None
        assert len(rec_transport.requests) >= 5

        for req in rec_transport.requests:
            stripped = _strip_opaque_app_fields(req.path, req.json_body)
            tokens_to_check = [req.path, req.query] + _collect_strings(stripped)
            for text in tokens_to_check:
                lower = text.lower()
                for word in DOMAIN_WORDS:
                    assert word not in lower, (
                        f"Domain word {word!r} leaked outside app_terms in "
                        f"{req.method} {req.path}: {text!r}"
                    )
    finally:
        port.close()


@pytest.mark.apps
def test_ruling6_origin_and_csrf_enforced_in_node_mode() -> None:
    stub = _build_publisher_stub()
    rec_transport = RecordingTransport(stub.transport())
    port = SdkPublisherDataPort(
        node_url="http://maya-node:7100",
        app_token=stub.token,
        transport=rec_transport,
        poll_wait_ms=0,
    )
    settings = AppSettings(public_origin="http://publisher.localhost:8085")
    app = create_app(port, settings=settings, start_handler_loop=False)
    try:
        client = TestClient(app)
        page = client.get("/")
        assert page.status_code == 200
        assert page.headers["referrer-policy"] == "same-origin"
        csrf = _extract_csrf(page.text)
        rec_transport.requests.clear()

        # Origin: null refused with 403 and zero node calls.
        r_null = client.post(
            "/actions/publish",
            data={"_csrf": csrf, "operation_key": "node-null"},
            headers={"Origin": "null"},
        )
        assert r_null.status_code == 403

        # Foreign origin refused with 403 and zero node calls.
        r_foreign = client.post(
            "/actions/publish",
            data={"_csrf": csrf, "operation_key": "node-foreign"},
            headers={"Origin": "http://guest.localhost:8081"},
        )
        assert r_foreign.status_code == 403
        assert rec_transport.requests == []

        # Matching public_origin + valid CSRF accepted and calls node.
        r_ok = client.post(
            "/actions/publish",
            data={"_csrf": csrf, "operation_key": "node-ok-1"},
            headers={"Origin": "http://publisher.localhost:8085", "HX-Request": "true"},
        )
        assert r_ok.status_code == 200
        assert any(r.path == "/agent/v1/drafts" for r in rec_transport.requests)
    finally:
        port.close()


@pytest.mark.apps
def test_env_mode_selection_switches_between_standalone_and_sdk_adapter(tmp_path: Path) -> None:
    # Standalone mode when WWAA_NODE_URL is unset.
    standalone_app = create_app(settings=AppSettings.from_env({}))
    assert not isinstance(standalone_app.state.port, SdkPublisherDataPort)
    assert "Standalone mode:" in TestClient(standalone_app).get("/").text

    # Node mode via WWAA_NODE_URL + WWAA_APP_TOKEN.
    node_app_direct = create_app(
        settings=AppSettings.from_env(
            {
                "WWAA_NODE_URL": "http://maya-node:7100/agent/v1",
                "WWAA_APP_TOKEN": "tok-direct",
            }
        ),
        start_handler_loop=False,
    )
    assert isinstance(node_app_direct.state.port, SdkPublisherDataPort)
    assert node_app_direct.state.port.node_url == "http://maya-node:7100"
    node_app_direct.state.port.close()

    # Node mode via WWAA_NODE_URL + WWAA_APP_TOKEN_FILE.
    token_file = tmp_path / "app.token"
    token_file.write_text("tok-from-secret-file\n", encoding="utf-8")
    node_app_file = create_app(
        settings=AppSettings.from_env(
            {
                "WWAA_NODE_URL": "http://maya-node:7100",
                "WWAA_APP_TOKEN_FILE": str(token_file),
            }
        ),
        start_handler_loop=False,
    )
    assert isinstance(node_app_file.state.port, SdkPublisherDataPort)
    node_app_file.state.port.close()


@pytest.mark.apps
def test_node_mode_reads_royalty_weights_and_allocation_legs_from_api() -> None:
    """Switched on after CR-A4-01 landed: reads get_royalty_policy and get_allocation."""
    stub = _build_publisher_stub(seeded_settled=True)
    rec_transport = RecordingTransport(stub.transport())
    port = SdkPublisherDataPort(
        node_url="http://maya-node:7100",
        app_token=stub.token,
        transport=rec_transport,
        poll_wait_ms=0,
    )
    try:
        snapshot = port.get_module_snapshot()
        assert snapshot.bom is not None
        assert snapshot.bom.publisher_share_bp == "7000"
        assert snapshot.bom.upstream_pool_share_bp == "2800"
        assert snapshot.bom.commons_share_bp == "200"
        assert snapshot.bom.cascade == "NONE"
        assert {c.contributor_id: c.pool_share_bp for c in snapshot.bom.contributors} == {
            "acct-upstream-1": "6000",
            "acct-upstream-2": "4000",
        }
        assert snapshot.earnings.publisher_total_earned is not None
        assert snapshot.earnings.publisher_total_earned.amount == "7000000"
        assert snapshot.earnings.upstream_acoustic_paid is not None
        assert snapshot.earnings.upstream_acoustic_paid.amount == "1680000"
        assert snapshot.earnings.upstream_hvac_paid is not None
        assert snapshot.earnings.upstream_hvac_paid.amount == "1120000"
        assert snapshot.earnings.commons_reserve_paid is not None
        assert snapshot.earnings.commons_reserve_paid.amount == "62350"

        # Verify the real SDK royalty-policy and allocation endpoints were called.
        paths = {r.path for r in rec_transport.requests}
        assert f"/agent/v1/royalty-policies/{act1.ACT2_ROYALTY_POLICY_DIGEST}" in paths
        assert f"/agent/v1/allocations/{act1.ACT2_ALLOCATION_DIGEST}" in paths
    finally:
        port.close()


@pytest.mark.apps
def test_unmodified_stub_node_publisher_persona_allows_maya_publish_and_attest() -> None:
    """Switched on after CR-A4-02 landed: uses unmodified StubNode(persona=PUBLISHER_PERSONA)."""
    stub = StubNode(persona=PUBLISHER_PERSONA, simulate_lost_ack=False)
    rec_transport = RecordingTransport(stub.transport())
    port = SdkPublisherDataPort(
        node_url="http://maya-node:7100",
        app_token=stub.token,
        transport=rec_transport,
        poll_wait_ms=0,
    )
    try:
        outcome = publish_module_to_node(port, operation_key="pub-unmodified-publisher-stub")
        assert outcome.draft_result.decision == "ALLOW"
        assert outcome.draft_result.stage == "CONFIRMED"
        roles = {
            req.json_body["schema_document"].get("kind")
            for req in rec_transport.requests if req.path == "/agent/v1/app-schemas"
        }
        assert {"completion_predicate", "dispute_policy"} <= roles

        stub.push_event(
            "request.evaluation",
            operation_id="op-eval-unmodified",
            episode_id=act1.fixture_digest(0xC1),
            term_cid=outcome.terms_receipt.term_cid,
            sender_authority_id=act1.ACT1_ALEX_ACCOUNT,
            deadline="168",
            payload={
                "utilization_event_id": "util-unmodified-1",
                "counterparty_label": "Alex",
                "telemetry": _passing_telemetry_x100(),
            },
        )
        loop = ConsultationHandlerLoop(port)
        handled = loop.process_once()
        assert len(handled) == 1
        assert handled[0].submission is not None
        assert handled[0].submission.decision == "ALLOW"
    finally:
        port.close()


@pytest.mark.boundary
@pytest.mark.apps
def test_every_outbound_request_body_in_suite_has_zero_json_floats() -> None:
    """Walk every recorded request body across the suite (and a fresh full flow) and reject any float."""
    stub = _build_publisher_stub(with_unknown_op=True)
    rec_transport = RecordingTransport(stub.transport())
    port = SdkPublisherDataPort(
        node_url="http://maya-node:7100",
        app_token=stub.token,
        transport=rec_transport,
        poll_wait_ms=0,
    )
    try:
        outcome = publish_module_to_node(port, operation_key="pub-float-audit")
        stub.push_event(
            "request.evaluation",
            operation_id="op-eval-float-audit",
            episode_id=act1.fixture_digest(0xD1),
            term_cid=outcome.terms_receipt.term_cid,
            sender_authority_id=act1.ACT1_ALEX_ACCOUNT,
            deadline="168",
            payload={
                "utilization_event_id": "util-float-audit-1",
                "counterparty_label": "Alex",
                "telemetry": _passing_telemetry_x100(),
            },
        )
        loop = ConsultationHandlerLoop(port)
        handled = loop.process_once()
        assert len(handled) == 1
        assert handled[0].submission is not None
        port.reconcile_operation("op-attest-unknown-1", idempotency_key="rec-float-audit")
    finally:
        port.close()

    assert len(_SUITE_RECORDED_REQUESTS) >= 10
    post_requests = [r for r in _SUITE_RECORDED_REQUESTS if r.method == "POST"]
    assert len(post_requests) >= 6

    for req in _SUITE_RECORDED_REQUESTS:
        if req.json_body is not None:
            _assert_all_json_numbers_are_integers(req.json_body, f"{req.method} {req.path}")


@pytest.mark.parametrize(
    ("kind", "peak", "verdict", "records"),
    [
        (ActionKind.PUBLISH, None, None, ["rights.grant", "rights.license", "royalty_policy", None]),
        (ActionKind.ATTEST, 5900, "SATISFIED", [
            "completion.attestation", "rights.utilization_event", "rights.use_receipt",
        ]),
        (ActionKind.ATTEST, 9000, "NOT_SATISFIED", ["completion.attestation"]),
    ],
)
def test_seeded_registration_order_and_predicate_gate(kind, peak, verdict, records) -> None:
    stub = _build_publisher_stub()
    transport = RecordingTransport(stub.transport())
    port = SdkPublisherDataPort(
        node_url="http://maya-node:7100", app_token=stub.token, transport=transport, poll_wait_ms=0
    )
    app_terms = {}
    if peak is not None:
        telemetry = _passing_telemetry_x100()
        telemetry["acoustic"]["peak_db_x100"] = peak
        result = evaluate_turnover_predicate(TelemetrySummary.model_validate(telemetry))
        app_terms["predicate_result"] = result.model_dump(mode="json")
    purpose = "rights:publish" if kind == ActionKind.PUBLISH else "rights:attest"
    draft = UnsignedDraftIntent(
        suggested_action=kind.value, purpose=purpose, data_scope=("app:opaque_terms",), app_terms=app_terms,
    )
    for i in range(len(records)):
        stub.queue_draft_decision({
            "proposal_id": f"reg-{i}", "operation_id": f"op-{i}", "original_operation_id": f"op-{i}",
            "stage": "CONFIRMED", "decision": "ALLOW", "reason_codes": [], "signer_invoked": True,
            "term_cid": act1.ACT1_TERM_CID,
        })
    try:
        port._submit_records(kind, act1.ACT1_TERM_CID, "168", draft)
    finally:
        port.close()
    calls = [r.json_body for r in transport.requests if r.path == "/agent/v1/drafts"]
    assert [r["proposed_params"].get("registration") for r in calls] == records
    for row in calls:
        assert row["purpose"] == purpose and row["action_kind"] == kind.value
        assert row["recipient_authority_id"] == "alex"
        assert row["data_scope"] == ["app:opaque_terms"]
        params = row["proposed_params"]
        assert params["term_cid"] == act1.ACT1_TERM_CID
        assert params.get("verdict") == verdict and not params.get("in_reply_to")

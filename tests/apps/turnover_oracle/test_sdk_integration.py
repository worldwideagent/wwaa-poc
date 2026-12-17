"""In-process SDK adapter and stub-node integration tests (zero real network).

Exercises `SdkPublisherDataPort`, `EventPoller` background polling, and the
publisher web UI against the OpenAPI-validated `StubNode` from `tests/stubnode`.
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
from turnover_oracle.formatting import format_micro_knc
from turnover_oracle.handler import ConsultationHandlerLoop, publish_module_to_node
from turnover_oracle.port import PublisherDataPort
from turnover_oracle.sdk_port import SdkPublisherDataPort

from tests.stubnode import StubNode, StubToken, act1, build_act1_stub_node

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


class RecordingTransport(httpx.BaseTransport):
    """Wraps `StubNode.transport()` to record every outbound request body and header."""

    def __init__(self, inner: httpx.BaseTransport) -> None:
        self._inner = inner
        self.requests: list[RecordedHttpRequest] = []

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        body: Any = None
        if request.content:
            body = json.loads(request.content.decode("utf-8"))
        self.requests.append(
            RecordedHttpRequest(
                method=request.method.upper(),
                path=request.url.path,
                query=request.url.query.decode("utf-8"),
                headers=dict(request.headers.items()),
                json_body=body,
            )
        )
        return self._inner.handle_request(request)


class UnreachableTransport(httpx.BaseTransport):
    """Simulates a down/unreachable node without touching any real network."""

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("Connection refused (simulated offline node)", request=request)


class MayaTestStubNode(StubNode):
    """Test-only helper configuring `StubNode` for Maya's publisher role.

    All requests and responses still pass through `StubNode.handle_httpx_request`
    and its strict `OpenApiValidator` against the committed OpenAPI snapshot.
    """

    def __init__(self, *, seeded_settled: bool = False, with_unknown_op: bool = False) -> None:
        tokens = [
            StubToken(
                token="maya-token-full",
                app_id="turnover-oracle-app",
                capabilities=("read", "draft", "ingest"),
                account_id="acct-maya",
                node_id="maya-node",
            ),
            StubToken(
                token="maya-token-readonly",
                app_id="turnover-oracle-ro",
                capabilities=("read",),
                account_id="acct-maya",
                node_id="maya-node",
            ),
        ]
        super().__init__(tokens=tokens, simulate_lost_ack=True)
        self._account_id = "acct-maya"
        self._node_id = "maya-node"
        self._policy_epoch = "1"
        self._watermark = "72"
        self._mandates = [
            {
                **act1.act1_mandate_summary(),
                "mandate_id": "mandate-act2-maya",
                "principal_id": "acct-maya",
                "delegate_id": "delegate-maya",
                "allowed_actions": ["PUBLISH", "ATTEST", "CONSULT_EXECUTE", "OBSERVE"],
                "recipient_rules": ["acct-maya", "acct-alex"],
                "purpose_rules": ["rights:publish", "rights:attest"],
                "data_scope": ["rights:catalogue", "rights:result"],
                "expires_at": "168",
            }
        ]
        self._balances = [
            {
                "account_ref": "spendable:acct-maya",
                "kind": "spendable",
                "asset_id": act1.FIXTURE_ASSET_ID,
                "exponent": act1.FIXTURE_ASSET_EXPONENT,
                "booked": "7000000" if seeded_settled else "0",
                "ref_epoch": "72",
                "live": "7000000" if seeded_settled else "0",
            },
            {
                "account_ref": "commons:reserve",
                "kind": "commons",
                "asset_id": act1.FIXTURE_ASSET_ID,
                "exponent": act1.FIXTURE_ASSET_EXPONENT,
                "booked": "62350" if seeded_settled else "0",
                "ref_epoch": "72",
                "live": "62350" if seeded_settled else "0",
            },
        ]
        self._revisions = {}
        self._operations = {}
        self._events = []
        self._seq = 0

        if seeded_settled:
            bom_digest = act1.fixture_digest(0x81)
            term_cid = act1.fixture_digest(0x82)
            receipt_digest = act1.fixture_digest(0x83)
            alloc_digest = act1.fixture_digest(0x84)
            royalty_digest = act1.fixture_digest(0x85)
            self._boms[bom_digest] = {
                "bom_revision_digest": bom_digest,
                "tenant": "acct-maya",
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
            self._terms[term_cid] = {
                "term_cid": term_cid,
                "hash_suite": "shake256-512",
                "protocol_terms": {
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
                },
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
                },
                "hold_previews": [],
                "signed": True,
            }
            self._operations["op-pub-maya-1"] = {
                "operation_id": "op-pub-maya-1",
                "original_operation_id": "op-pub-maya-1",
                "proposal_id": "prop-pub-1",
                "action_kind": "PUBLISH",
                "decision": "ALLOW",
                "sub_state": None,
                "reason_codes": [],
                "stage": "CONFIRMED",
                "action_intent_digest": act1.fixture_digest(0x86),
                "term_cid": term_cid,
                "exposure": [],
                "receipts": [],
                "approval": None,
                "signer_invoked": True,
                "reconciled": False,
                "bom_revision_digest": bom_digest,
                "next_poll_ms": None,
            }
            self._operations["op-attest-maya-1"] = {
                "operation_id": "op-attest-maya-1",
                "original_operation_id": "op-attest-maya-1",
                "proposal_id": "prop-attest-1",
                "action_kind": "ATTEST",
                "decision": "ALLOW",
                "sub_state": None,
                "reason_codes": [],
                "stage": "SETTLED",
                "action_intent_digest": act1.fixture_digest(0x87),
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
            self._revisions[act1.fixture_digest(0x88)] = {
                "revision_digest": act1.fixture_digest(0x88),
                "object_id": "proc-pub-v1",
                "spine_class": "PROCEDURES",
                "compartment": "PUBLIC_ADVISORY",
                "purpose": "rights:publish",
                "author_principal": "acct-maya",
                "status": "PROMOTED",
                "source_label": "node:adjudicator_promoted",
                "license_digest": None,
                "supersedes": None,
                "valid_from": "0",
                "valid_to": None,
                "observed_at": "72",
                "recorded_at": "72",
                "payload_digest": act1.fixture_digest(0x89),
                "payload": {
                    "module_address": "wwap://maya/turnover-verifier-v1",
                    "term_cid": term_cid,
                    "bom_revision_digest": bom_digest,
                },
            }

        if with_unknown_op:
            self._operations["op-attest-unknown-1"] = {
                "operation_id": "op-attest-unknown-1",
                "original_operation_id": "op-attest-unknown-1",
                "proposal_id": "prop-unknown-1",
                "action_kind": "ATTEST",
                "decision": "INDETERMINATE",
                "sub_state": "PENDING",
                "reason_codes": ["EFFECT_UNKNOWN"],
                "stage": "UNKNOWN",
                "action_intent_digest": act1.fixture_digest(0x8A),
                "term_cid": act1.ACT1_TERM_CID,
                "exposure": [],
                "receipts": [],
                "approval": None,
                "signer_invoked": True,
                "reconciled": False,
                "bom_revision_digest": None,
                "next_poll_ms": 250,
            }

    def push_evaluation_request(
        self,
        *,
        episode_digest: str,
        term_cid: str,
        deadline: str | None = "168",
        telemetry: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        ev = self._append_event(
            "request.evaluation",
            operation_id="op-eval-req-1",
            episode_id=episode_digest,
            term_cid=term_cid,
            sender_authority_id="acct-alex",
            payload={
                "utilization_event_id": "util-node-001",
                "counterparty_label": "Alex (OpenStay Host)",
                "telemetry": telemetry
                or {
                    "acoustic": {"peak_db": 59.0, "avg_db": 40.5, "measurement_window_minutes": 60},
                    "hvac": {
                        "indoor_temp_c": 20.5,
                        "pipe_temp_c": 13.5,
                        "ventilation_ach": 0.55,
                        "humidity_pct": 45.0,
                    },
                    "stay_ref": "booking-2-stub",
                },
            },
        )
        ev["deadline"] = deadline
        return ev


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
    stub = MayaTestStubNode()
    rec_transport = RecordingTransport(stub.transport())
    eval_episode = act1.fixture_digest(0xAA)
    eval_term = act1.fixture_digest(0xBB)
    stub.push_evaluation_request(episode_digest=eval_episode, term_cid=eval_term)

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
    stub = MayaTestStubNode()
    rec_transport = RecordingTransport(stub.transport())
    eval_episode = act1.fixture_digest(0xAB)
    stub.push_evaluation_request(episode_digest=eval_episode, term_cid=act1.fixture_digest(0xAC))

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
    stub = MayaTestStubNode()
    rec_transport = RecordingTransport(stub.transport())
    # Node watermark is 72; deadline 10 is already missed.
    stub.push_evaluation_request(
        episode_digest=act1.fixture_digest(0xAD),
        term_cid=act1.fixture_digest(0xAE),
        deadline="10",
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
    stub = MayaTestStubNode(seeded_settled=True)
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

        # Compare EVERY amount on screen against the node's raw integer micro-unit strings.
        node_balances = port.get_balances()
        spendable = next(b for b in node_balances if b.kind == "spendable")
        commons = next(b for b in node_balances if b.kind == "commons")
        snapshot = port.get_module_snapshot()
        assert snapshot.consultation_fee is not None

        assert spendable.live.amount == "7000000"
        assert commons.live.amount == "62350"
        assert snapshot.consultation_fee.amount == "10000000"

        assert f"{format_micro_knc(spendable.live.amount)} KNC" in body
        assert f"{format_micro_knc(commons.live.amount)} KNC" in body
        assert f"{format_micro_knc(snapshot.consultation_fee.amount)} KNC" in body

        # Uses, receipts, BOM and SPINE memory status from the node appear verbatim.
        assert "op-attest-maya-1" in body
        assert "SETTLED" in body
        assert "Checkpoint #4" in body
        assert "PROMOTED" in body
        assert "acct-upstream-1" in body
        assert "acct-upstream-2" in body
    finally:
        port.close()


@pytest.mark.apps
def test_lost_ack_unknown_shows_stage_and_reconciles_without_second_draft() -> None:
    stub = MayaTestStubNode(with_unknown_op=True)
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
        app_token="maya-token-full",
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
    stub = MayaTestStubNode()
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
        app_token="maya-token-readonly",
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
    stub = MayaTestStubNode()
    rec_transport = RecordingTransport(stub.transport())
    stub.push_evaluation_request(
        episode_digest=act1.fixture_digest(0xB1),
        term_cid=act1.fixture_digest(0xB2),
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
    stub = MayaTestStubNode()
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
@pytest.mark.xfail(
    strict=False,
    reason=(
        "CR-A4-01: Local Agent API v1 lacks GET /agent/v1/royalty-policies/{digest} "
        "and GET /agent/v1/allocations/{digest} to read per-leg payout splits (70/28/2, 60/40) "
        "without client-side calculation or hardcoding."
    ),
)
def test_node_mode_reads_royalty_weights_and_allocation_legs_from_api() -> None:
    stub = MayaTestStubNode(seeded_settled=True)
    port = SdkPublisherDataPort(
        node_url="http://maya-node:7100",
        app_token=stub.token,
        transport=stub.transport(),
        poll_wait_ms=0,
    )
    try:
        snapshot = port.get_module_snapshot()
        assert snapshot.bom is not None
        assert snapshot.bom.publisher_share_bp == "7000"
        assert snapshot.earnings.upstream_acoustic_paid is not None
        assert snapshot.earnings.upstream_acoustic_paid.amount == "1680000"
    finally:
        port.close()


@pytest.mark.apps
@pytest.mark.xfail(
    strict=False,
    reason=(
        "CR-A4-02: tests/stubnode has no Act 2 Maya publisher builder and "
        "build_act1_stub_node() hardcodes acct-sam and denies PUBLISH/ATTEST."
    ),
)
def test_unmodified_stub_node_allows_maya_publish_and_attest() -> None:
    stub = build_act1_stub_node()
    port = SdkPublisherDataPort(
        node_url="http://maya-node:7100",
        app_token=stub.token,
        transport=stub.transport(),
        poll_wait_ms=0,
    )
    try:
        outcome = publish_module_to_node(port, operation_key="pub-unmodified-stub")
        assert outcome.draft_result.decision == "ALLOW"
    finally:
        port.close()

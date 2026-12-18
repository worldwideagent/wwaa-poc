"""501 unimplemented, strict validation, and client round-trip tests for border, mesh and hooks."""

from __future__ import annotations

import base64
from typing import Any

import httpx
import pytest
from wwaa_core.actions import ActionKind
from wwaa_core.dst import FIXTURE_ASSET_EXPONENT, FIXTURE_ASSET_ID
from wwaa_core.errors import Decision, ReasonCode, Stage
from wwaa_core.types import example_for
from wwaa_services.agent_node.border_contract import (
    PROBLEM_MEDIA_TYPE,
    BorderClient,
    BorderEnvelopeResponse,
    BorderHealthResponse,
    BorderManifestResponse,
    BorderNotification,
    BorderNotificationsResponse,
    BorderOperationStatusResponse,
    ServiceClientError,
    SyncASGITransport,
    UnimplementedBorderBackend,
    create_border_app,
)
from wwaa_services.agent_node.hooks_contract import (
    ClockAdvanceRequest,
    ClockAdvanceResponse,
    HooksLogResponse,
    NodeFaultRequest,
    NodeFaultResponse,
    NodeHooksClient,
    RecordedHookEntry,
    SequencerHooksClient,
    UnimplementedNodeHooksBackend,
    UnimplementedSequencerHooksBackend,
    create_node_hooks_app,
    create_sequencer_hooks_app,
)
from wwaa_services.agent_node.mesh_contract import (
    ApprovalRequestCardResponse,
    ApprovalRequestsListResponse,
    ApprovalRequestSummary,
    AssetLimitSummary,
    DemoHookLogEntry,
    InspectClient,
    InspectEffectsResponse,
    InspectFlowEntry,
    InspectFlowResponse,
    InspectHooksResponse,
    InspectImportResponse,
    InspectSpineEntry,
    InspectSpineResponse,
    MandateApprovalCard,
    OwnerApprovalAck,
    OwnerApprovalSubmission,
    OwnerClient,
    UnimplementedInspectBackend,
    UnimplementedOwnerBackend,
    create_inspect_app,
    create_owner_app,
)

D1 = "s512:" + "11" * 64
D2 = "s512:" + "22" * 64
D3 = "s512:" + "33" * 64
HOOKS_TOKEN = "hooks-runner-secret-1"


@pytest.mark.unit
def test_border_unimplemented_501_and_strictness() -> None:
    app = create_border_app(UnimplementedBorderBackend())
    transport = SyncASGITransport(app)
    env = example_for("wwap.envelope")

    with BorderClient("http://node-a:7000", transport=transport) as client:
        for call in (
            lambda: client.get_healthz(),
            lambda: client.get_manifest(),
            lambda: client.post_route_interest(env),
            lambda: client.post_quotes(env),
            lambda: client.post_consultations(env),
            lambda: client.post_spine_episode(env),
            lambda: client.get_border_operation("op-1"),
            lambda: client.get_notifications(),
        ):
            with pytest.raises(ServiceClientError) as exc_info:
                call()
            assert exc_info.value.status_code == 501
            assert exc_info.value.code == "NOT_IMPLEMENTED"

    # Unknown envelope type must be refused with a reason code (400), never 500.
    with httpx.Client(base_url="http://node-a:7000", transport=transport) as raw:
        bad_type = raw.post(
            "/wwap/v1/quotes",
            json={"schema": "wwaa-poc/wwap.envelope/1", "v": 1, "type": "unknown.type", "payload": {}, "att": []},
        )
        assert bad_type.status_code == 400
        assert bad_type.headers["content-type"].startswith(PROBLEM_MEDIA_TYPE)
        body = bad_type.json()
        assert body["code"] == "UNTYPED_PROPOSAL"
        assert ReasonCode.UNTYPED_PROPOSAL.value in body["reason_codes"]

        # Float inside payload rejected strictly.
        bad_float = raw.post(
            "/wwap/v1/quotes",
            content=b'{"schema":"wwaa-poc/wwap.envelope/1","v":1,"type":"route.interest","payload":{"x":1.5},"att":[]}',
            headers={"Content-Type": "application/json"},
        )
        assert bad_float.status_code == 400
        assert bad_float.json()["code"] == "SCHEMA_INVALID"

        # Unknown extra field on envelope rejected.
        bad_extra = {**env, "extra_field": "nope"}
        r_extra = raw.post("/wwap/v1/quotes", json=bad_extra)
        assert r_extra.status_code == 400
        assert r_extra.json()["code"] == "SCHEMA_INVALID"


class _MockBorderBackend:
    def __init__(self, peer_client: BorderClient | None = None) -> None:
        self._peer = peer_client

    def get_healthz(self) -> BorderHealthResponse:
        return BorderHealthResponse(
            status="ok",
            node_id="node-a",
            account_id="acct-a",
            policy_epoch="1",
            watermark="2",
        )

    def get_manifest(self) -> BorderManifestResponse:
        return BorderManifestResponse(
            node_id="node-a",
            account_id="acct-a",
            policy_epoch="1",
            profiles=["route", "commerce"],
            delegate_key_id=D1,
            adjudicator_key_id=D2,
            kem_key_id=D3,
            keyset_commitment=D1,
        )

    def _ok(self, envelope: dict[str, Any]) -> BorderEnvelopeResponse:
        # Demonstrate in-process service-to-service forwarding when peer_client is wired.
        if self._peer is not None:
            peer_manifest = self._peer.get_manifest()
            assert peer_manifest.node_id == "node-a"
        return BorderEnvelopeResponse(
            accepted=True,
            operation_id="op-1",
            stage=Stage.CONFIRMED,
            decision=Decision.ALLOW,
            episode_digest=D2,
            reply_envelope=envelope,
        )

    def post_route_interest(self, envelope: dict[str, Any]) -> BorderEnvelopeResponse:
        return self._ok(envelope)

    def post_quotes(self, envelope: dict[str, Any]) -> BorderEnvelopeResponse:
        return self._ok(envelope)

    def post_consultations(self, envelope: dict[str, Any]) -> BorderEnvelopeResponse:
        return self._ok(envelope)

    def post_spine_episode(self, envelope: dict[str, Any]) -> BorderEnvelopeResponse:
        return self._ok(envelope)

    def get_border_operation(self, operation_id: str) -> BorderOperationStatusResponse:
        return BorderOperationStatusResponse(
            operation_id=operation_id,
            original_operation_id=operation_id,
            stage=Stage.CONFIRMED,
            decision=Decision.ALLOW,
            receipts=[example_for("vouch.receipt")],
        )

    def get_notifications(
        self,
        *,
        cursor: str | None = None,
        wait_ms: int = 0,
        limit: int = 50,
    ) -> BorderNotificationsResponse:
        return BorderNotificationsResponse(
            notifications=[
                BorderNotification(
                    seq="1",
                    notification_id="notif-1",
                    operation_id="op-1",
                    envelope_type="route.interest",
                    envelope=example_for("wwap.envelope"),
                )
            ],
            next_cursor="1",
            has_more=False,
        )


@pytest.mark.unit
def test_border_client_roundtrip_and_two_services_in_one_process() -> None:
    app_b = create_border_app(_MockBorderBackend())
    peer_client = BorderClient("http://node-b:7000", transport=SyncASGITransport(app_b))
    app_a = create_border_app(_MockBorderBackend(peer_client=peer_client))
    env = example_for("wwap.envelope")

    with (
        peer_client,
        BorderClient("http://node-a:7000", transport=SyncASGITransport(app_a)) as client,
    ):
        assert client.get_healthz().status == "ok"
        manifest = client.get_manifest()
        assert manifest.schema_id == "wwaa-poc/route.manifest/1"
        assert manifest.delegate_key_id == D1
        assert client.post_route_interest(env).accepted is True
        assert client.post_quotes(env).reply_envelope == env
        assert client.post_consultations(env).episode_digest == D2
        assert client.post_spine_episode(env).stage is Stage.CONFIRMED
        op = client.get_border_operation("op-1")
        assert len(op.receipts) == 1
        notifs = client.get_notifications(cursor="0", wait_ms=0, limit=10)
        assert notifs.next_cursor == "1"


class _MockOwnerBackend:
    def list_approval_requests(
        self,
        *,
        status: Any = None,
    ) -> ApprovalRequestsListResponse:
        items = [
            ApprovalRequestSummary(
                approval_request_digest=D1,
                kind="MANDATE_ISSUE",
                account_id="acct-a",
                status="PENDING",
            ),
            ApprovalRequestSummary(
                approval_request_digest=D2,
                kind="PROMOTION_APPROVAL",
                account_id="acct-a",
                status="APPROVED",
            ),
        ]
        if status is not None:
            items = [item for item in items if item.status == status]
        return ApprovalRequestsListResponse(requests=items)

    def get_approval_request(self, approval_request_digest: str) -> ApprovalRequestCardResponse:
        return ApprovalRequestCardResponse(
            approval_request_digest=approval_request_digest,
            kind="MANDATE_ISSUE",
            subject_digest=D2,
            account_id="acct-a",
            node_id="node-a",
            expires_at="168",
            status="PENDING",
            canonical_payload_b64=base64.b64encode(b'{"mandate_id":"m-1"}').decode("ascii"),
            canonical_payload_digest=D2,
            mandate_card=MandateApprovalCard(
                mandate_id="mandate-1",
                delegate_id="delegate-a",
                policy_digest=D3,
                allowed_actions=[ActionKind.DISCOVER, ActionKind.PAY_HOLD],
                denied_rights_actions=[ActionKind.AI_TRAINING, ActionKind.REDISTRIBUTE],
                recipient_rules=["acct-b"],
                purpose_rules=["poc:spend"],
                data_scope=["poc:summary"],
                per_asset_limits=[
                    AssetLimitSummary(
                        asset_id=FIXTURE_ASSET_ID,
                        exponent=FIXTURE_ASSET_EXPONENT,
                        max_amount="600000000",
                    )
                ],
                budget_authority_id="budget-1",
                window_epochs="168",
                expires_at="168",
            ),
        )

    def submit_owner_approval(
        self,
        body: OwnerApprovalSubmission,
        *,
        idempotency_key: str,
    ) -> OwnerApprovalAck:
        return OwnerApprovalAck(
            approval_request_digest=body.approval_request_digest,
            accepted=True,
            status="APPROVED",
            verified_cold_root_key_id=D3,
        )


class _MockInspectBackend:
    def get_inspect_flow(self, *, limit: int = 50) -> InspectFlowResponse:
        return InspectFlowResponse(
            node_id="node-a",
            account_id="acct-a",
            watermark="2",
            signer_accept_count="1",
            signer_refuse_count="0",
            entries=[
                InspectFlowEntry(
                    operation_id="op-1",
                    proposal_id="prop-1",
                    action_kind=ActionKind.PAY_HOLD,
                    decision=Decision.ALLOW,
                    stage=Stage.CONFIRMED,
                    signer_invoked=True,
                    recorded_epoch="2",
                )
            ],
        )

    def get_inspect_spine(
        self,
        *,
        spine_class: Any = None,
        limit: int = 100,
    ) -> InspectSpineResponse:
        return InspectSpineResponse(
            node_id="node-a",
            account_id="acct-a",
            watermark="2",
            revisions=[
                InspectSpineEntry(
                    revision_digest=D1,
                    object_id="obj-1",
                    spine_class="EPISODES",
                    compartment="MESH",
                    purpose="poc:note",
                    author_principal="acct-a",
                    status="CAPTURED",
                    source_label="mesh:unverified",
                    valid_from="0",
                    observed_at="1",
                    recorded_at="1",
                    payload_digest=D2,
                )
            ],
            boms=[example_for("spine.bom")],
        )

    def get_inspect_effects(self) -> InspectEffectsResponse:
        return InspectEffectsResponse(
            node_id="node-a",
            account_id="acct-a",
            policy_epoch="1",
            watermark="2",
            summary=example_for("active_state.summary"),
            active_mandate_digests=[D1],
        )

    def get_inspect_hooks(self) -> InspectHooksResponse:
        return InspectHooksResponse(
            node_id="node-a",
            hooks_enabled=False,
            events=[
                DemoHookLogEntry(
                    seq="1",
                    hook_kind="drop_ack_once",
                    active=True,
                    recorded_epoch="1",
                )
            ],
        )

    def get_inspect_import(self, bundle_id: str) -> InspectImportResponse:
        return InspectImportResponse(
            bundle_id=bundle_id,
            status="IMPORTED",
            reports_equal=True,
            node_report={"ok": True},
            verify2_report={"ok": True},
        )


@pytest.mark.unit
def test_owner_and_inspect_501_strictness_and_roundtrips() -> None:
    owner_unimpl = create_owner_app(UnimplementedOwnerBackend())
    sub = OwnerApprovalSubmission(
        approval_request_digest=D1,
        kind="MANDATE_ISSUE",
        outcome="APPROVED",
        signed_record_type="auth.mandate",
        signed_record=example_for("auth.mandate"),
        signature=example_for("signature.block"),
    )
    with OwnerClient("http://node-a:7000", transport=SyncASGITransport(owner_unimpl)) as client:
        for call in (
            lambda: client.list_approval_requests(),
            lambda: client.get_approval_request(D1),
            lambda: client.submit_owner_approval(sub, idempotency_key="k-1"),
        ):
            with pytest.raises(ServiceClientError) as exc_info:
                call()
            assert exc_info.value.status_code == 501

    # Strictness on POST /owner/v1/approvals: missing Idempotency-Key and unknown field -> 400.
    with httpx.Client(base_url="http://node-a:7000", transport=SyncASGITransport(owner_unimpl)) as raw:
        r_missing = raw.post("/owner/v1/approvals", json=sub.model_dump(mode="json"))
        assert r_missing.status_code == 400
        assert r_missing.json()["code"] == "SCHEMA_INVALID"

        r_extra = raw.post(
            "/owner/v1/approvals",
            headers={"Idempotency-Key": "k-extra"},
            json={**sub.model_dump(mode="json"), "bogus": 1},
        )
        assert r_extra.status_code == 400

    # Round-trip owner client.
    owner_app = create_owner_app(_MockOwnerBackend())
    with OwnerClient("http://node-a:7000", transport=SyncASGITransport(owner_app)) as client:
        inbox_all = client.list_approval_requests()
        assert len(inbox_all.requests) == 2
        assert inbox_all.requests[0].approval_request_digest == D1
        assert inbox_all.requests[0].account_id == "acct-a"
        inbox_pending = client.list_approval_requests(status="PENDING")
        assert len(inbox_pending.requests) == 1
        assert inbox_pending.requests[0].status == "PENDING"
        card = client.get_approval_request(D1)
        assert card.mandate_card is not None
        assert card.mandate_card.per_asset_limits[0].max_amount == "600000000"
        ack = client.submit_owner_approval(sub, idempotency_key="k-ok")
        assert ack.accepted is True
        assert ack.verified_cold_root_key_id == D3

    # Inspect 501 + round-trip.
    inspect_unimpl = create_inspect_app(UnimplementedInspectBackend())
    with InspectClient("http://node-a:7000", transport=SyncASGITransport(inspect_unimpl)) as client:
        for call in (
            lambda: client.get_inspect_flow(),
            lambda: client.get_inspect_spine(),
            lambda: client.get_inspect_effects(),
            lambda: client.get_inspect_hooks(),
            lambda: client.get_inspect_import("bundle-1"),
        ):
            with pytest.raises(ServiceClientError) as exc_info:
                call()
            assert exc_info.value.status_code == 501

    inspect_app = create_inspect_app(_MockInspectBackend())
    with InspectClient("http://node-a:7000", transport=SyncASGITransport(inspect_app)) as client:
        assert client.get_inspect_flow().signer_accept_count == "1"
        assert len(client.get_inspect_spine(spine_class="EPISODES").boms) == 1
        assert client.get_inspect_effects().policy_epoch == "1"
        assert client.get_inspect_hooks().events[0].hook_kind == "drop_ack_once"
        assert client.get_inspect_import("bundle-1").reports_equal is True


class _MockNodeHooksBackend:
    def authenticate(self, token: str) -> bool:
        return token == HOOKS_TOKEN

    def trigger_node_fault(
        self,
        body: NodeFaultRequest,
        *,
        idempotency_key: str,
    ) -> NodeFaultResponse:
        return NodeFaultResponse(
            recorded_seq="1",
            node_id="node-a",
            fault=body.fault,
            active=body.active,
            recorded_epoch="2",
        )

    def get_hooks_log(self) -> HooksLogResponse:
        return HooksLogResponse(
            service_id="node-a",
            entries=[
                RecordedHookEntry(
                    seq="1",
                    hook_kind="drop_ack_once",
                    active=True,
                    recorded_epoch="2",
                )
            ],
        )


class _MockSequencerHooksBackend:
    def authenticate(self, token: str) -> bool:
        return token == HOOKS_TOKEN

    def advance_clock(
        self,
        body: ClockAdvanceRequest,
        *,
        idempotency_key: str,
    ) -> ClockAdvanceResponse:
        return ClockAdvanceResponse(
            recorded_seq="1",
            previous_epoch="0",
            new_epoch=str(body.hours),
            hours_advanced=body.hours,
            tx_id="tx-clock-1",
            checkpoint_seq="1",
        )

    def get_hooks_log(self) -> HooksLogResponse:
        return HooksLogResponse(
            service_id="ledger-sequencer",
            entries=[
                RecordedHookEntry(
                    seq="1",
                    hook_kind="clock_advance",
                    hours=72,
                    recorded_epoch="72",
                )
            ],
        )


@pytest.mark.unit
def test_hooks_auth_501_strictness_and_roundtrips() -> None:
    node_unimpl = create_node_hooks_app(UnimplementedNodeHooksBackend({HOOKS_TOKEN}), enabled=True)
    seq_unimpl = create_sequencer_hooks_app(UnimplementedSequencerHooksBackend({HOOKS_TOKEN}), enabled=True)

    # Wrong bearer token -> 401.
    with NodeHooksClient("http://node-a:7900", "bad-tok", transport=SyncASGITransport(node_unimpl)) as bad:
        assert "bad-tok" not in repr(bad)
        with pytest.raises(ServiceClientError) as exc_info:
            bad.get_hooks_log()
        assert exc_info.value.status_code == 401
        assert exc_info.value.code == "TOKEN_INVALID"

    # Valid token on unimplemented backends -> 501.
    with NodeHooksClient("http://node-a:7900", HOOKS_TOKEN, transport=SyncASGITransport(node_unimpl)) as nc:
        for call in (
            lambda: nc.trigger_node_fault(NodeFaultRequest(fault="drop_ack_once"), idempotency_key="h-1"),
            lambda: nc.get_hooks_log(),
        ):
            with pytest.raises(ServiceClientError) as exc_info:
                call()
            assert exc_info.value.status_code == 501

    with SequencerHooksClient("http://seq:7900", HOOKS_TOKEN, transport=SyncASGITransport(seq_unimpl)) as sc:
        for call in (
            lambda: sc.advance_clock(ClockAdvanceRequest(hours=72), idempotency_key="c-1"),
            lambda: sc.get_hooks_log(),
        ):
            with pytest.raises(ServiceClientError) as exc_info:
                call()
            assert exc_info.value.status_code == 501

    # Ruling 17: unknown fault identifier -> 404 NOT_FOUND; malformed identifier & missing Idempotency-Key -> 400.
    hdrs = {"Authorization": f"Bearer {HOOKS_TOKEN}", "Idempotency-Key": "k-bad"}
    with httpx.Client(base_url="http://node-a:7900", transport=SyncASGITransport(node_unimpl)) as raw:
        r_unknown = raw.post("/demo/v1/faults", headers=hdrs, json={"fault": "arbitrary_fault"})
        assert r_unknown.status_code == 404
        assert r_unknown.json()["code"] == "NOT_FOUND"
        assert raw.post("/demo/v1/faults", headers=hdrs, json={"fault": "bad fault!"}).status_code == 400
        assert raw.post("/demo/v1/faults", headers={"Authorization": f"Bearer {HOOKS_TOKEN}"}, json={"fault": "drop_ack_once"}).status_code == 400

    with httpx.Client(base_url="http://seq:7900", transport=SyncASGITransport(seq_unimpl)) as raw:
        for bad_payload in ({"hours": 0}, {"hours": -5}, {"hours": 1.5}, {"hours": True}, {"hours": 1, "extra": 1}):
            resp = raw.post("/demo/v1/clock/advance", headers=hdrs, json=bad_payload)
            assert resp.status_code == 400, f"expected 400 for {bad_payload}"

    # Round-trips against mock backends.
    node_app = create_node_hooks_app(_MockNodeHooksBackend(), enabled=True)
    with NodeHooksClient("http://node-a:7900", HOOKS_TOKEN, transport=SyncASGITransport(node_app)) as nc:
        res = nc.trigger_node_fault(NodeFaultRequest(fault="pause_status_follower", active=True), idempotency_key="f-1")
        assert res.fault == "pause_status_follower"
        assert nc.get_hooks_log().entries[0].hook_kind == "drop_ack_once"

    seq_app = create_sequencer_hooks_app(_MockSequencerHooksBackend(), enabled=True)
    with SequencerHooksClient("http://seq:7900", HOOKS_TOKEN, transport=SyncASGITransport(seq_app)) as sc:
        adv = sc.advance_clock(ClockAdvanceRequest(hours=72), idempotency_key="c-72")
        assert adv.new_epoch == "72"
        assert adv.tx_id == "tx-clock-1"
        assert sc.get_hooks_log().entries[0].hours == 72


@pytest.mark.unit
def test_unknown_demo_hook_name_answers_404_not_found() -> None:
    """Ruling 17: unknown fault identifier is accepted by the request schema and answered 404 NOT_FOUND."""
    from wwaa_services.agent_node.hooks_contract import export_node_hooks_openapi

    # Request model accepts a plain identifier (not rejected as 400 by a closed Literal).
    req = NodeFaultRequest(fault="arbitrary_unknown_hook", active=True)
    assert req.fault == "arbitrary_unknown_hook"

    node_unimpl = create_node_hooks_app(UnimplementedNodeHooksBackend({HOOKS_TOKEN}), enabled=True)
    hdrs = {"Authorization": f"Bearer {HOOKS_TOKEN}", "Idempotency-Key": "k-unknown-hook"}
    with httpx.Client(base_url="http://node-a:7900", transport=SyncASGITransport(node_unimpl)) as raw:
        resp = raw.post("/demo/v1/faults", headers=hdrs, json={"fault": "arbitrary_unknown_hook"})
        assert resp.status_code == 404
        assert resp.headers["content-type"].startswith(PROBLEM_MEDIA_TYPE)
        body = resp.json()
        assert body["code"] == "NOT_FOUND"
        assert body["status"] == 404

        # Malformed non-identifier fault name still returns 400 SCHEMA_INVALID.
        bad = raw.post("/demo/v1/faults", headers=hdrs, json={"fault": "not a valid id!"})
        assert bad.status_code == 400
        assert bad.json()["code"] == "SCHEMA_INVALID"

    # OpenAPI snapshot documents 404 on POST /demo/v1/faults.
    doc = export_node_hooks_openapi()
    post_responses = doc["paths"]["/demo/v1/faults"]["post"]["responses"]
    assert "404" in post_responses

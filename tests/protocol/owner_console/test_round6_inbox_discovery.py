"""Round 6 regression tests: node-side inbox discovery via GET /owner/v1/approval-requests.

Covers Ruling 22 ("The owner console asks the nodes what is pending"):
- ``list_inbox`` discovers PENDING approval requests from configured nodes without
  ``register_pending_digest`` and without opening ``/approve/{digest}`` first.
- ``owner_filter`` restricts polling to ``_candidate_nodes_for_owner`` and keeps only
  matching owner items.
- One node raising ``ServiceClientError`` or ``httpx.HTTPError`` still allows the
  inbox to render HTTP 200 with reachable nodes' verified items.
- Every listed digest still goes through ``fetch_verified_card``; a digest whose card
  fails canonical verification or node-account authorization is not shown (Ruling 14).
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import httpx
import pytest
from wwaa_services.agent_node.api_contract import ApprovalStatusName
from wwaa_services.agent_node.border_contract import ServiceProblemError, SyncASGITransport
from wwaa_services.agent_node.mesh_contract import (
    ApprovalRequestCardResponse,
    ApprovalRequestsListResponse,
    ApprovalRequestSummary,
    OwnerClient,
    create_owner_app,
)
from wwaa_services.ledger_node.contract import SequencerClient, create_sequencer_app
from wwaa_services.owner_console import (
    OutcomeAuditLog,
    OwnerConsoleConfig,
    OwnerConsoleService,
    SessionSecurityStore,
    create_app,
    verify_outcome_log,
)

from .conftest import (
    NODE_PRIMARY,
    NODE_SECONDARY,
    OWNER_PRIMARY,
    OWNER_SECONDARY,
    PUBLIC_ORIGIN,
    ConsoleHarness,
    FakeOwnerBackend,
    FakeSequencerBackend,
    make_mandate_card_response,
)

pytestmark = pytest.mark.unit


class _TrackingOwnerBackend(FakeOwnerBackend):
    """Owner backend double that tracks list and get calls and optional extra summaries."""

    def __init__(self, *, node_id: str, account_id: str | None) -> None:
        super().__init__(node_id=node_id, account_id=account_id)
        self.list_calls: list[ApprovalStatusName | None] = []
        self.fetch_calls: int = 0
        self.extra_summaries: list[ApprovalRequestSummary] = []

    def list_approval_requests(
        self,
        *,
        status: ApprovalStatusName | None = None,
    ) -> ApprovalRequestsListResponse:
        self.list_calls.append(status)
        base = super().list_approval_requests(status=status)
        return ApprovalRequestsListResponse(requests=[*base.requests, *self.extra_summaries])

    def get_approval_request(self, approval_request_digest: str) -> ApprovalRequestCardResponse:
        self.fetch_calls += 1
        return super().get_approval_request(approval_request_digest)


class _ServiceErrorListBackend(FakeOwnerBackend):
    """Owner backend double whose list endpoint fails with HTTP 503 ServiceProblemError."""

    def list_approval_requests(
        self,
        *,
        status: ApprovalStatusName | None = None,
    ) -> ApprovalRequestsListResponse:
        _ = status
        raise ServiceProblemError(
            code="INDETERMINATE",
            status=503,
            title="Service Unavailable",
            detail="node temporarily unavailable",
            retryable=True,
        )


def _build_console_with_clients(
    console_harness: ConsoleHarness,
    *,
    tmp_path: Path,
    owner_clients: dict[str, OwnerClient],
    pending_digests_provider: Any = None,
) -> tuple[Any, OwnerConsoleService, OutcomeAuditLog, SequencerClient]:
    cfg = OwnerConsoleConfig(
        ui_bind="127.0.0.1:8088",
        public_origin=PUBLIC_ORIGIN,
        cold_socket=console_harness.cold_device.socket_path,
        genesis_file=console_harness.config.genesis_file,
        data_dir=tmp_path / "console_data",
        ledger_url=console_harness.cold_device.genesis.peers.sequencer.url,
    )
    audit_log = OutcomeAuditLog(cfg.audit_log_path)
    seq_bk = FakeSequencerBackend(
        current_epoch=10,
        observed_epoch=10,
        max_status_age=24,
        genesis=console_harness.cold_device.genesis,
    )
    seq_client = SequencerClient(
        console_harness.cold_device.genesis.peers.sequencer.url,
        transport=SyncASGITransport(create_sequencer_app(seq_bk)),
    )
    svc = OwnerConsoleService(
        config=cfg,
        directory=console_harness.directory,
        audit_log=audit_log,
        cold_client=console_harness.cold_device.client,
        owner_clients=owner_clients,
        sequencer_client=seq_client,
        pending_digests_provider=pending_digests_provider,
    )
    app = create_app(svc, security_store=SessionSecurityStore())
    return app, svc, audit_log, seq_client


def test_round6_inbox_discovers_pending_request_without_register_or_url_open(
    console_harness: ConsoleHarness,
) -> None:
    """Inbox shows a PENDING request never registered and never opened by URL."""
    pending_resp, _ = make_mandate_card_response(
        account_id=OWNER_PRIMARY,
        node_id=NODE_PRIMARY,
        cold_key_id=console_harness.cold_device.owner1_key_id,
        policy_digest=console_harness.primary_policy_root,
        mandate_id="mandate-r6-pending",
        status="PENDING",
    )
    approved_resp, _ = make_mandate_card_response(
        account_id=OWNER_PRIMARY,
        node_id=NODE_PRIMARY,
        cold_key_id=console_harness.cold_device.owner1_key_id,
        policy_digest=console_harness.primary_policy_root,
        mandate_id="mandate-r6-already-approved",
        status="APPROVED",
    )
    console_harness.node1_backend.add_card(pending_resp)
    console_harness.node1_backend.add_card(approved_resp)
    # Explicitly confirm nothing has been registered or cached yet.
    assert console_harness.service._known_digests == {}

    items, _recent = console_harness.service.list_inbox(owner_filter=None)
    assert [it.approval_request_digest for it in items] == [pending_resp.approval_request_digest]
    assert items[0].kind == "MANDATE_ISSUE"
    assert items[0].account_id == OWNER_PRIMARY
    assert items[0].node_id == NODE_PRIMARY
    assert items[0].status == "PENDING"
    assert console_harness.service._known_digests[pending_resp.approval_request_digest] == NODE_PRIMARY
    assert approved_resp.approval_request_digest not in console_harness.service._known_digests

    # Reset cache to verify GET / and GET /inbox discover from nodes on their own.
    console_harness.service._known_digests.clear()
    with httpx.Client(
        base_url=PUBLIC_ORIGIN,
        transport=SyncASGITransport(console_harness.app),
    ) as client:
        root_page = client.get("/")
        assert root_page.status_code == 200
        expected_href = f"/approve/{pending_resp.approval_request_digest}?owner={OWNER_PRIMARY}"
        assert expected_href in root_page.text
        assert "Review Verified Card" in root_page.text
        assert "Issue Root Mandate" in root_page.text
        assert approved_resp.approval_request_digest not in root_page.text


def test_round6_inbox_owner_filter_polls_only_owner_candidate_nodes_and_filters_summaries(
    tmp_path: Path,
    console_harness: ConsoleHarness,
) -> None:
    """With owner_filter set, only that owner's authorized nodes are polled and only matching accounts are kept."""
    sec_policy_root = console_harness.cold_device.genesis.account(OWNER_SECONDARY).active_policy_root
    assert sec_policy_root is not None
    primary_resp, _ = make_mandate_card_response(
        account_id=OWNER_PRIMARY,
        node_id=NODE_PRIMARY,
        cold_key_id=console_harness.cold_device.owner1_key_id,
        policy_digest=console_harness.primary_policy_root,
        mandate_id="mandate-r6-owner1",
    )
    secondary_resp, _ = make_mandate_card_response(
        account_id=OWNER_SECONDARY,
        node_id=NODE_SECONDARY,
        cold_key_id=console_harness.cold_device.owner2_key_id,
        policy_digest=sec_policy_root,
        mandate_id="mandate-r6-owner2",
    )

    node1_bk = _TrackingOwnerBackend(node_id=NODE_PRIMARY, account_id=OWNER_PRIMARY)
    node2_bk = _TrackingOwnerBackend(node_id=NODE_SECONDARY, account_id=OWNER_SECONDARY)
    node1_bk.add_card(primary_resp)
    node2_bk.add_card(secondary_resp)
    # Include a mismatched-account summary on node2 to verify account_id filtering.
    node2_bk.extra_summaries.append(
        ApprovalRequestSummary(
            approval_request_digest=primary_resp.approval_request_digest,
            kind="MANDATE_ISSUE",
            account_id=OWNER_PRIMARY,
            status="PENDING",
        )
    )

    c1 = OwnerClient(
        console_harness.cold_device.genesis.peer_for_node(NODE_PRIMARY).url,
        transport=SyncASGITransport(create_owner_app(node1_bk)),
    )
    c2 = OwnerClient(
        console_harness.cold_device.genesis.peer_for_node(NODE_SECONDARY).url,
        transport=SyncASGITransport(create_owner_app(node2_bk)),
    )
    app, svc, _audit, seq_client = _build_console_with_clients(
        console_harness,
        tmp_path=tmp_path,
        owner_clients={NODE_PRIMARY: c1, NODE_SECONDARY: c2},
    )
    try:
        items, _recent = svc.list_inbox(owner_filter=OWNER_SECONDARY)
        assert [it.approval_request_digest for it in items] == [secondary_resp.approval_request_digest]
        assert node1_bk.list_calls == []
        assert node1_bk.fetch_calls == 0
        assert node2_bk.list_calls == ["PENDING"]
        assert primary_resp.approval_request_digest not in svc._known_digests
        assert svc._known_digests[secondary_resp.approval_request_digest] == NODE_SECONDARY

        with httpx.Client(base_url=PUBLIC_ORIGIN, transport=SyncASGITransport(app)) as client:
            filtered = client.get("/inbox", params={"owner": OWNER_SECONDARY})
            assert filtered.status_code == 200
            assert secondary_resp.approval_request_digest in filtered.text
            assert primary_resp.approval_request_digest not in filtered.text
            assert node1_bk.list_calls == []
            assert node1_bk.fetch_calls == 0

            unfiltered = client.get("/inbox")
            assert unfiltered.status_code == 200
            assert primary_resp.approval_request_digest in unfiltered.text
            assert secondary_resp.approval_request_digest in unfiltered.text
            assert node1_bk.list_calls == ["PENDING"]
    finally:
        c1.close()
        c2.close()
        seq_client.close()


def test_round6_inbox_failing_node_still_renders_200_with_healthy_node_items(
    tmp_path: Path,
    console_harness: ConsoleHarness,
) -> None:
    """Both ServiceClientError and httpx.HTTPError from failing nodes are skipped cleanly."""
    sec_policy_root = console_harness.cold_device.genesis.account(OWNER_SECONDARY).active_policy_root
    assert sec_policy_root is not None
    healthy_resp, _ = make_mandate_card_response(
        account_id=OWNER_SECONDARY,
        node_id=NODE_SECONDARY,
        cold_key_id=console_harness.cold_device.owner2_key_id,
        policy_digest=sec_policy_root,
        mandate_id="mandate-r6-healthy",
    )

    failing_503_bk = _ServiceErrorListBackend(node_id=NODE_PRIMARY, account_id=OWNER_PRIMARY)
    healthy_bk = FakeOwnerBackend(node_id=NODE_SECONDARY, account_id=OWNER_SECONDARY)
    healthy_bk.add_card(healthy_resp)

    def _raise_connect_error(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("simulated unreachable standby node", request=request)

    c_503 = OwnerClient(
        console_harness.cold_device.genesis.peer_for_node(NODE_PRIMARY).url,
        transport=SyncASGITransport(create_owner_app(failing_503_bk)),
    )
    c_healthy = OwnerClient(
        console_harness.cold_device.genesis.peer_for_node(NODE_SECONDARY).url,
        transport=SyncASGITransport(create_owner_app(healthy_bk)),
    )
    c_http_err = OwnerClient(
        console_harness.cold_device.genesis.peer_for_node("node-standby").url,
        transport=httpx.MockTransport(_raise_connect_error),
    )

    app, svc, _audit, seq_client = _build_console_with_clients(
        console_harness,
        tmp_path=tmp_path,
        owner_clients={
            NODE_PRIMARY: c_503,
            NODE_SECONDARY: c_healthy,
            "node-standby": c_http_err,
        },
    )
    try:
        items, _recent = svc.list_inbox(owner_filter=None)
        assert [it.approval_request_digest for it in items] == [healthy_resp.approval_request_digest]

        with httpx.Client(base_url=PUBLIC_ORIGIN, transport=SyncASGITransport(app)) as client:
            resp = client.get("/inbox")
            assert resp.status_code == 200
            assert healthy_resp.approval_request_digest in resp.text
            assert f"/approve/{healthy_resp.approval_request_digest}?owner={OWNER_SECONDARY}" in resp.text
    finally:
        c_503.close()
        c_healthy.close()
        c_http_err.close()
        seq_client.close()


def test_round6_inbox_listed_digest_failing_card_verification_is_not_shown(
    console_harness: ConsoleHarness,
) -> None:
    """A listed PENDING digest whose card fails canonical verification or authorization is excluded."""
    genuine_resp, _ = make_mandate_card_response(
        account_id=OWNER_PRIMARY,
        node_id=NODE_PRIMARY,
        cold_key_id=console_harness.cold_device.owner1_key_id,
        policy_digest=console_harness.primary_policy_root,
        mandate_id="mandate-r6-genuine",
    )
    bad_digest_base, _ = make_mandate_card_response(
        account_id=OWNER_PRIMARY,
        node_id=NODE_PRIMARY,
        cold_key_id=console_harness.cold_device.owner1_key_id,
        policy_digest=console_harness.primary_policy_root,
        mandate_id="mandate-r6-tampered",
    )
    tampered_resp = bad_digest_base.model_copy(
        update={"canonical_payload_digest": "s512:" + ("ee" * 64)}
    )
    spoofed_owner_resp, _ = make_mandate_card_response(
        account_id=OWNER_SECONDARY,
        node_id=NODE_PRIMARY,
        cold_key_id=console_harness.cold_device.owner2_key_id,
        policy_digest=console_harness.cold_device.genesis.account(OWNER_SECONDARY).active_policy_root,
        mandate_id="mandate-r6-spoofed-owner",
    )

    console_harness.node1_backend.add_card(genuine_resp)
    console_harness.node1_backend.add_card(tampered_resp)
    console_harness.node1_backend.add_card(spoofed_owner_resp)

    items, _recent = console_harness.service.list_inbox(owner_filter=None)
    assert [it.approval_request_digest for it in items] == [genuine_resp.approval_request_digest]

    with httpx.Client(
        base_url=PUBLIC_ORIGIN,
        transport=SyncASGITransport(console_harness.app),
    ) as client:
        inbox = client.get("/inbox")
        assert inbox.status_code == 200
        assert f"/approve/{genuine_resp.approval_request_digest}?owner={OWNER_PRIMARY}" in inbox.text
        assert f"/approve/{tampered_resp.approval_request_digest}" not in inbox.text
        assert f"/approve/{spoofed_owner_resp.approval_request_digest}" not in inbox.text

    # Audit log must record REFUSED entries for the tampered and unauthorized cards.
    entries = verify_outcome_log(console_harness.config.audit_log_path)
    refused_digests = {e.approval_request_digest for e in entries if e.outcome == "REFUSED"}
    assert tampered_resp.approval_request_digest in refused_digests
    assert spoofed_owner_resp.approval_request_digest in refused_digests


def test_round6_explicit_pending_digests_provider_still_overrides_node_polling(
    tmp_path: Path,
    console_harness: ConsoleHarness,
) -> None:
    """When pending_digests_provider is supplied, list_inbox uses it instead of polling nodes."""
    card_resp, _ = make_mandate_card_response(
        account_id=OWNER_PRIMARY,
        node_id=NODE_PRIMARY,
        cold_key_id=console_harness.cold_device.owner1_key_id,
        policy_digest=console_harness.primary_policy_root,
        mandate_id="mandate-r6-provider",
    )
    node1_bk = _TrackingOwnerBackend(node_id=NODE_PRIMARY, account_id=OWNER_PRIMARY)
    node1_bk.add_card(card_resp)

    c1 = OwnerClient(
        console_harness.cold_device.genesis.peer_for_node(NODE_PRIMARY).url,
        transport=SyncASGITransport(create_owner_app(node1_bk)),
    )
    app, svc, _audit, seq_client = _build_console_with_clients(
        console_harness,
        tmp_path=tmp_path,
        owner_clients={NODE_PRIMARY: c1},
        pending_digests_provider=lambda _owner: [(card_resp.approval_request_digest, NODE_PRIMARY)],
    )
    _ = app
    try:
        items, _recent = svc.list_inbox(owner_filter=OWNER_PRIMARY)
        assert [it.approval_request_digest for it in items] == [card_resp.approval_request_digest]
        assert node1_bk.list_calls == []
    finally:
        c1.close()
        seq_client.close()

"""Round 8: inbox discovery must not freeze the console on one node.

CONSOLE-1. ``GET /`` and ``GET /inbox`` are async routes that call the
synchronous node poll. One node that accepts a TCP connection and then
sends nothing, or that trickles a 200 body slower than the read timeout,
blocks uvicorn's event loop: every other owner's inbox, ``POST /approve``,
and ``GET /healthz`` wait behind it. httpx applies ``http_timeout`` (15 s)
to each socket read, not to the whole response, so a trickle never ends.

These tests build that scenario. They do not start the container stack.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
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
from wwaa_services.owner_console import service as console_service

from .conftest import (
    NODE_PRIMARY,
    NODE_SECONDARY,
    NODE_STANDBY,
    OWNER_PRIMARY,
    OWNER_SECONDARY,
    PUBLIC_ORIGIN,
    ConsoleHarness,
    FakeOwnerBackend,
    FakeSequencerBackend,
    extract_csrf_and_code,
    make_approval_request_digest,
    make_mandate_card_response,
)

_HARNESS_SEQUENCER = object()
_EMPTY_INBOX = "No pending approval requests tracked in this inbox yet."

pytestmark = pytest.mark.unit

# Longer than a fixed discovery budget of a few seconds, shorter than the
# 15 s read timeout the stalled call used to sit in.
_HARNESS_BOUND_SECONDS = 6.0


class _OverlapGate:
    """Counts how many node list calls are inside the handler at once."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.current = 0
        self.maximum = 0

    def enter(self) -> None:
        with self._lock:
            self.current += 1
            self.maximum = max(self.maximum, self.current)
        time.sleep(0.4)

    def leave(self) -> None:
        with self._lock:
            self.current -= 1


class _OverlapListBackend(FakeOwnerBackend):
    """List handler that records overlap with other nodes' list handlers."""

    def __init__(self, *, node_id: str, account_id: str | None, gate: _OverlapGate) -> None:
        super().__init__(node_id=node_id, account_id=account_id)
        self.gate = gate
        self.list_calls = 0

    def list_approval_requests(
        self,
        *,
        status: ApprovalStatusName | None = None,
    ) -> ApprovalRequestsListResponse:
        self.list_calls += 1
        self.gate.enter()
        try:
            return super().list_approval_requests(status=status)
        finally:
            self.gate.leave()


class _HoldListBackend(FakeOwnerBackend):
    """List handler that does not answer until ``release`` is set.

    An in-process transport does not apply httpx's read timeout, so only an
    explicit sweep deadline can abandon this call.
    """

    def __init__(self, *, node_id: str, account_id: str | None) -> None:
        super().__init__(node_id=node_id, account_id=account_id)
        self.started = threading.Event()
        self.release = threading.Event()
        self.list_calls = 0

    def list_approval_requests(
        self,
        *,
        status: ApprovalStatusName | None = None,
    ) -> ApprovalRequestsListResponse:
        self.list_calls += 1
        self.started.set()
        self.release.wait(30.0)
        return super().list_approval_requests(status=status)


class _SilentHandler(BaseHTTPRequestHandler):
    """Accept the TCP connection and send no bytes until ``release``."""

    def do_GET(self) -> None:  # noqa: N802
        server: _HoldingServer = self.server  # type: ignore[assignment]
        server.entered.set()
        server.release.wait()
        body = b'{"requests":[]}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
            return

    def log_message(self, fmt: str, *args: Any) -> None:
        return


class _TrickleHandler(BaseHTTPRequestHandler):
    """Send a 200 head, then one chunk forever, faster than a 15 s read timeout."""

    protocol_version = "HTTP/1.1"

    def do_GET(self) -> None:  # noqa: N802
        server: _TrickleServer = self.server  # type: ignore[assignment]
        server.started.set()
        try:
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            while not server.stop.is_set():
                chunk = b" "
                self.wfile.write(f"{len(chunk):x}\r\n".encode("ascii") + chunk + b"\r\n")
                self.wfile.flush()
                server.chunks_sent += 1
                if server.stop.wait(0.3):
                    break
            self.wfile.write(b"0\r\n\r\n")
            self.wfile.flush()
            server.completed_body.set()
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, TimeoutError):
            return

    def log_message(self, fmt: str, *args: Any) -> None:
        return


class _HoldingServer(ThreadingHTTPServer):
    """Loopback server whose handler accepts and then waits."""

    allow_reuse_address = True
    daemon_threads = True

    def __init__(self) -> None:
        super().__init__(("127.0.0.1", 0), _SilentHandler)
        self.entered = threading.Event()
        self.release = threading.Event()

    @property
    def url(self) -> str:
        host, port = self.server_address[:2]
        return f"http://{host}:{port}"


class _TrickleServer(ThreadingHTTPServer):
    """Loopback server that trickles a chunked 200 body."""

    allow_reuse_address = True
    daemon_threads = True

    def __init__(self) -> None:
        super().__init__(("127.0.0.1", 0), _TrickleHandler)
        self.started = threading.Event()
        self.stop = threading.Event()
        self.completed_body = threading.Event()
        self.chunks_sent = 0

    @property
    def url(self) -> str:
        host, port = self.server_address[:2]
        return f"http://{host}:{port}"


def _serve_in_background(server: ThreadingHTTPServer) -> threading.Thread:
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return thread


def _build_service(
    console_harness: ConsoleHarness,
    tmp_path: Path,
    owner_clients: dict[str, OwnerClient],
    *,
    sequencer: Any = _HARNESS_SEQUENCER,
    pending_digests_provider: Any = None,
) -> tuple[Any, OwnerConsoleService, list[OwnerClient]]:
    """Service over ``owner_clients`` plus an in-process client for every other directory node.

    ``sequencer`` defaults to the harness ledger. Pass ``None`` for genesis
    authorization with no ledger client.
    """
    owned: list[OwnerClient] = []
    clients = dict(owner_clients)
    for node_id, entry in console_harness.directory.nodes.items():
        if node_id in clients:
            continue
        backend = FakeOwnerBackend(node_id=node_id, account_id=entry.account_id)
        client = OwnerClient(entry.mesh_url, transport=SyncASGITransport(create_owner_app(backend)))
        clients[node_id] = client
        owned.append(client)
    if sequencer is _HARNESS_SEQUENCER:
        seq = console_harness.service.sequencer_client
        ledger_url = console_harness.cold_device.genesis.peers.sequencer.url
    elif sequencer is None:
        seq = None
        ledger_url = ""
    else:
        seq = sequencer
        ledger_url = console_harness.cold_device.genesis.peers.sequencer.url
    cfg = OwnerConsoleConfig(
        ui_bind="127.0.0.1:8088",
        public_origin=PUBLIC_ORIGIN,
        cold_socket=console_harness.cold_device.socket_path,
        genesis_file=console_harness.config.genesis_file,
        data_dir=tmp_path / "console_data",
        ledger_url=ledger_url,
    )
    audit_log = OutcomeAuditLog(cfg.audit_log_path)
    service = OwnerConsoleService(
        config=cfg,
        directory=console_harness.directory,
        audit_log=audit_log,
        cold_client=console_harness.cold_device.client,
        owner_clients=clients,
        sequencer_client=seq,
        pending_digests_provider=pending_digests_provider,
    )
    app = create_app(service, security_store=SessionSecurityStore())
    return app, service, owned


def test_round8_discovery_polls_nodes_concurrently(
    tmp_path: Path,
    console_harness: ConsoleHarness,
) -> None:
    """Two nodes that are slow to list must be inside the handler at the same time."""
    gate = _OverlapGate()
    backends = {
        node_id: _OverlapListBackend(node_id=node_id, account_id=entry.account_id, gate=gate)
        for node_id, entry in console_harness.directory.nodes.items()
        if node_id in {NODE_PRIMARY, NODE_SECONDARY}
    }
    clients = {
        node_id: OwnerClient(
            console_harness.directory.nodes[node_id].mesh_url,
            transport=SyncASGITransport(create_owner_app(backend)),
        )
        for node_id, backend in backends.items()
    }
    _app, service, owned = _build_service(console_harness, tmp_path, clients)
    try:
        service.list_inbox(owner_filter=None)
        assert backends[NODE_PRIMARY].list_calls == 1
        assert backends[NODE_SECONDARY].list_calls == 1
        assert gate.maximum >= 2
    finally:
        for client in (*clients.values(), *owned):
            client.close()


def test_round8_held_list_does_not_block_the_rest_of_the_inbox(
    tmp_path: Path,
    console_harness: ConsoleHarness,
) -> None:
    """A node that never answers the list call is abandoned; a sibling's card is still shown."""
    pending, _ = make_mandate_card_response(
        account_id=OWNER_PRIMARY,
        node_id=NODE_PRIMARY,
        cold_key_id=console_harness.cold_device.owner1_key_id,
        policy_digest=console_harness.primary_policy_root,
        mandate_id="mandate-r8-held-sibling",
    )
    held = _HoldListBackend(node_id=NODE_SECONDARY, account_id=console_harness.directory.nodes[NODE_SECONDARY].account_id)
    healthy = FakeOwnerBackend(node_id=NODE_PRIMARY, account_id=OWNER_PRIMARY)
    healthy.add_card(pending)
    clients = {
        NODE_SECONDARY: OwnerClient(
            console_harness.directory.nodes[NODE_SECONDARY].mesh_url,
            transport=SyncASGITransport(create_owner_app(held)),
        ),
        NODE_PRIMARY: OwnerClient(
            console_harness.directory.nodes[NODE_PRIMARY].mesh_url,
            transport=SyncASGITransport(create_owner_app(healthy)),
        ),
    }
    _app, service, owned = _build_service(console_harness, tmp_path, clients)
    holder: dict[str, Any] = {}

    def _run() -> None:
        try:
            holder["items"] = service.list_inbox(owner_filter=None)
        except Exception as exc:  # pragma: no cover - failure path
            holder["error"] = exc

    worker = threading.Thread(target=_run, daemon=True)
    try:
        worker.start()
        assert held.started.wait(5), "held node was never polled"
        finished = worker.join(_HARNESS_BOUND_SECONDS) is None and not worker.is_alive()
        assert finished, "list_inbox stayed on a node that did not answer the list call"
        assert "error" not in holder
        items, _recent = holder["items"]
        assert [item.approval_request_digest for item in items] == [pending.approval_request_digest]
    finally:
        held.release.set()
        worker.join(5)
        for client in (*clients.values(), *owned):
            client.close()


def test_round8_trickling_node_is_abandoned_without_reading_the_whole_body(
    tmp_path: Path,
    console_harness: ConsoleHarness,
) -> None:
    """A 200 body that keeps arriving inside the 15 s read timeout must not hold the inbox."""
    pending, _ = make_mandate_card_response(
        account_id=OWNER_PRIMARY,
        node_id=NODE_PRIMARY,
        cold_key_id=console_harness.cold_device.owner1_key_id,
        policy_digest=console_harness.primary_policy_root,
        mandate_id="mandate-r8-trickle-sibling",
    )
    healthy = FakeOwnerBackend(node_id=NODE_PRIMARY, account_id=OWNER_PRIMARY)
    healthy.add_card(pending)
    server = _TrickleServer()
    server_thread = _serve_in_background(server)
    trickle = OwnerClient(server.url, timeout=15.0)
    clients = {
        "aaa-trickle": trickle,
        NODE_PRIMARY: OwnerClient(
            console_harness.directory.nodes[NODE_PRIMARY].mesh_url,
            transport=SyncASGITransport(create_owner_app(healthy)),
        ),
    }
    app, _service, owned = _build_service(console_harness, tmp_path, clients)
    holder: dict[str, Any] = {}

    def _run() -> None:
        try:
            with httpx.Client(base_url=PUBLIC_ORIGIN, transport=SyncASGITransport(app)) as http:
                holder["resp"] = http.get("/")
        except Exception as exc:  # pragma: no cover - failure path
            holder["error"] = exc

    worker = threading.Thread(target=_run, daemon=True)
    try:
        worker.start()
        assert server.started.wait(5), "trickling node was never contacted"
        finished = worker.join(_HARNESS_BOUND_SECONDS) is None and not worker.is_alive()
        assert finished, "GET / stayed open while a node trickled its 200 body"
        assert "error" not in holder
        response = holder["resp"]
        assert response.status_code == 200
        assert pending.approval_request_digest in response.text
        assert not server.completed_body.is_set()
        sent = server.chunks_sent
        time.sleep(1.0)
        assert server.chunks_sent <= sent + 1
    finally:
        server.stop.set()
        server.shutdown()
        server.server_close()
        server_thread.join(2)
        for client in (*clients.values(), *owned):
            client.close()


def test_round8_stalled_node_does_not_block_healthz_on_the_event_loop(
    tmp_path: Path,
    console_harness: ConsoleHarness,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """While ``GET /`` waits on a node that accepted and sent nothing, ``GET /healthz`` still answers.

    A long discovery budget keeps the inbox request in flight so the test can
    see that healthz is not queued behind it. The default budget is covered
    by the held-list and trickle tests.
    """
    if hasattr(console_service, "DISCOVERY_SWEEP_DEADLINE_SECONDS"):
        monkeypatch.setattr(console_service, "DISCOVERY_SWEEP_DEADLINE_SECONDS", 30.0)
    if hasattr(console_service, "DISCOVERY_CALL_TIMEOUT_SECONDS"):
        monkeypatch.setattr(console_service, "DISCOVERY_CALL_TIMEOUT_SECONDS", 30.0)

    server = _HoldingServer()
    server_thread = _serve_in_background(server)
    stall = OwnerClient(server.url, timeout=15.0)
    clients = {"aaa-stall": stall}
    app, _service, owned = _build_service(console_harness, tmp_path, clients)

    async def _scenario() -> None:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url=PUBLIC_ORIGIN) as http:
            inbox_task = asyncio.create_task(http.get("/"))
            try:
                entered = await asyncio.to_thread(server.entered.wait, 5)
                assert entered, "stalled node was never contacted"
                try:
                    health = await asyncio.wait_for(http.get("/healthz"), timeout=5)
                except TimeoutError:
                    server.release.set()
                    await asyncio.wait_for(inbox_task, timeout=10)
                    raise AssertionError(
                        "GET /healthz did not complete while GET / waited on a stalled node"
                    ) from None
                assert health.status_code == 200
                assert not inbox_task.done()
                server.release.set()
                inbox = await asyncio.wait_for(inbox_task, timeout=10)
                assert inbox.status_code == 200
            finally:
                server.release.set()
                if not inbox_task.done():
                    inbox_task.cancel()
                    with contextlib.suppress(asyncio.CancelledError):
                        await inbox_task

    try:
        asyncio.run(_scenario())
    finally:
        server.release.set()
        server.shutdown()
        server.server_close()
        server_thread.join(2)
        for client in (*clients.values(), *owned):
            client.close()


def _secondary_pending(console_harness: ConsoleHarness, mandate_id: str) -> Any:
    policy = console_harness.cold_device.genesis.account(OWNER_SECONDARY).active_policy_root
    assert policy is not None
    card, _record = make_mandate_card_response(
        account_id=OWNER_SECONDARY,
        node_id=NODE_SECONDARY,
        cold_key_id=console_harness.cold_device.owner2_key_id,
        policy_digest=policy,
        mandate_id=mandate_id,
    )
    return card


def _summary_json(digest: str, *, kind: str = "MANDATE_ISSUE", account_id: str = OWNER_PRIMARY) -> bytes:
    if kind == "MANDATE_ISSUE":
        body: Any = ApprovalRequestsListResponse(
            requests=[
                ApprovalRequestSummary(
                    approval_request_digest=digest,
                    kind="MANDATE_ISSUE",
                    account_id=account_id,
                    status="PENDING",
                )
            ]
        ).model_dump(mode="json")
    else:
        body = {
            "requests": [
                {
                    "approval_request_digest": digest,
                    "kind": kind,
                    "account_id": account_id,
                    "status": "PENDING",
                }
            ]
        }
    return json.dumps(body).encode()


def _inbox_with_mock_primary(
    console_harness: ConsoleHarness,
    tmp_path: Path,
    handler: Any,
    *,
    healthy_card: Any = None,
    primary_client: OwnerClient | None = None,
) -> tuple[Any, OwnerConsoleService, dict[str, OwnerClient], list[OwnerClient]]:
    healthy = FakeOwnerBackend(node_id=NODE_SECONDARY, account_id=OWNER_SECONDARY)
    if healthy_card is not None:
        healthy.add_card(healthy_card)
    clients: dict[str, OwnerClient] = {
        NODE_PRIMARY: primary_client
        or OwnerClient(
            console_harness.directory.nodes[NODE_PRIMARY].mesh_url,
            transport=httpx.MockTransport(handler),
        ),
        NODE_SECONDARY: OwnerClient(
            console_harness.directory.nodes[NODE_SECONDARY].mesh_url,
            transport=SyncASGITransport(create_owner_app(healthy)),
        ),
    }
    app, service, owned = _build_service(console_harness, tmp_path, clients)
    return app, service, clients, owned


@pytest.mark.parametrize("kind", ["NEW_KIND", "NOT_JSON"])
def test_round8_malformed_list_does_not_fail_the_inbox(
    tmp_path: Path,
    console_harness: ConsoleHarness,
    kind: str,
) -> None:
    """A 200 list body that is not a pending-request list must not 500 the page."""
    pending = _secondary_pending(console_harness, "mandate-r8-malformed-list-sibling")
    digest = make_approval_request_digest("r8-new-kind")

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/owner/v1/approval-requests":
            if kind == "NOT_JSON":
                return httpx.Response(200, content=b"<html>not json</html>")
            return httpx.Response(
                200,
                content=_summary_json(digest, kind="NEW_KIND", account_id="sam"),
                headers={"content-type": "application/json"},
            )
        return httpx.Response(200, content=b"<html>not json</html>")

    app, _service, clients, owned = _inbox_with_mock_primary(
        console_harness,
        tmp_path,
        handler,
        healthy_card=pending,
    )
    try:
        with httpx.Client(base_url=PUBLIC_ORIGIN, transport=SyncASGITransport(app)) as http:
            page = http.get("/inbox")
        assert page.status_code == 200
        assert "Internal Console Error" not in page.text
        assert pending.approval_request_digest in page.text
    finally:
        for client in (*clients.values(), *owned):
            client.close()


def test_round8_malformed_card_does_not_keep_failing_the_inbox(
    tmp_path: Path,
    console_harness: ConsoleHarness,
) -> None:
    """A listed digest whose card body is not JSON must not 500 the page or be remembered.

    A card that cannot be verified is not kept. After the node stops advertising
    it, a later render stays HTTP 200 and does not keep asking for that digest.
    """
    poison = make_approval_request_digest("r8-poison-card")
    state = {"listing": True}

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/owner/v1/approval-requests":
            if state["listing"]:
                return httpx.Response(
                    200,
                    content=_summary_json(poison),
                    headers={"content-type": "application/json"},
                )
            return httpx.Response(
                200,
                content=b'{"requests":[]}',
                headers={"content-type": "application/json"},
            )
        return httpx.Response(200, content=b"<html>not json</html>", headers={"content-type": "text/html"})

    app, service, clients, owned = _inbox_with_mock_primary(console_harness, tmp_path, handler)
    try:
        with httpx.Client(base_url=PUBLIC_ORIGIN, transport=SyncASGITransport(app)) as http:
            first = http.get("/")
            assert first.status_code == 200
            assert "Internal Console Error" not in first.text
            assert poison not in first.text
            assert poison not in service._known_digests
            state["listing"] = False
            second = http.get("/")
        assert second.status_code == 200
        assert "Internal Console Error" not in second.text
        assert poison not in second.text
    finally:
        for client in (*clients.values(), *owned):
            client.close()


def test_round8_unexpected_card_exception_is_logged_and_dropped(
    tmp_path: Path,
    console_harness: ConsoleHarness,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """One card fetch that raises outside the client errors must not fail the page."""
    digest = make_approval_request_digest("r8-runtime-card")
    pending = _secondary_pending(console_harness, "mandate-r8-runtime-sibling")

    class _BoomGet(OwnerClient):
        def get_approval_request(self, approval_request_digest: str) -> ApprovalRequestCardResponse:
            raise RuntimeError("schema drift on approval card")

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/owner/v1/approval-requests":
            return httpx.Response(
                200,
                content=_summary_json(digest),
                headers={"content-type": "application/json"},
            )
        return httpx.Response(404)

    primary = _BoomGet(
        console_harness.directory.nodes[NODE_PRIMARY].mesh_url,
        transport=httpx.MockTransport(handler),
    )
    app, _service, clients, owned = _inbox_with_mock_primary(
        console_harness,
        tmp_path,
        handler,
        healthy_card=pending,
        primary_client=primary,
    )
    try:
        with caplog.at_level(logging.WARNING, logger="wwaa_services.owner_console.service"):
            with httpx.Client(base_url=PUBLIC_ORIGIN, transport=SyncASGITransport(app)) as http:
                page = http.get("/inbox")
        assert page.status_code == 200
        assert "Internal Console Error" not in page.text
        assert pending.approval_request_digest in page.text
        assert digest not in page.text
        assert any("schema drift on approval card" in record.getMessage() for record in caplog.records)
    finally:
        for client in (*clients.values(), *owned):
            client.close()


# One node listing tens of thousands of digests must not become that many fetches.
_DISCOVERY_CAP = 32
_FLOOD_LISTED = 40


class _CountingBackend(FakeOwnerBackend):
    """Owner backend that counts card fetches."""

    def __init__(self, *, node_id: str, account_id: str | None) -> None:
        super().__init__(node_id=node_id, account_id=account_id)
        self.fetch_calls = 0

    def get_approval_request(self, approval_request_digest: str) -> ApprovalRequestCardResponse:
        self.fetch_calls += 1
        return super().get_approval_request(approval_request_digest)


class _SummaryListBackend(_CountingBackend):
    """Lists caller-supplied summaries and 404s every card fetch."""

    def __init__(
        self,
        *,
        node_id: str,
        account_id: str | None,
        summaries: list[ApprovalRequestSummary],
    ) -> None:
        super().__init__(node_id=node_id, account_id=account_id)
        self.summaries = summaries
        self.list_enabled = True

    def list_approval_requests(
        self,
        *,
        status: ApprovalStatusName | None = None,
    ) -> ApprovalRequestsListResponse:
        if not self.list_enabled:
            return ApprovalRequestsListResponse(requests=[])
        requests = self.summaries
        if status is not None:
            requests = [item for item in requests if item.status == status]
        return ApprovalRequestsListResponse(requests=requests)


def _service_over_backends(
    console_harness: ConsoleHarness,
    tmp_path: Path,
    backends: dict[str, FakeOwnerBackend],
) -> tuple[OwnerConsoleService, dict[str, OwnerClient], list[OwnerClient]]:
    clients: dict[str, OwnerClient] = {}
    for node_id, backend in backends.items():
        entry = console_harness.directory.nodes.get(node_id)
        url = entry.mesh_url if entry is not None else "http://127.0.0.1:9"
        clients[node_id] = OwnerClient(url, transport=SyncASGITransport(create_owner_app(backend)))
    _app, service, owned = _build_service(console_harness, tmp_path, clients)
    return service, clients, owned


def test_round8_discovery_caps_a_node_list_and_forgets_missing_digests(
    tmp_path: Path,
    console_harness: ConsoleHarness,
) -> None:
    """A node that lists far more digests than it can serve must not fan out forever.

    The console accepts a small number of summaries from each node, asks only
    the node that listed them, and drops a digest that comes back 404. After
    the node stops listing those digests, later renders do not ask again.
    """
    assert set(console_harness.directory.nodes) == {NODE_PRIMARY, NODE_SECONDARY, NODE_STANDBY}
    summaries = [
        ApprovalRequestSummary(
            approval_request_digest=make_approval_request_digest(f"r8-flood-{index}"),
            kind="MANDATE_ISSUE",
            account_id=OWNER_PRIMARY,
            status="PENDING",
        )
        for index in range(_FLOOD_LISTED)
    ]
    primary = _SummaryListBackend(node_id=NODE_PRIMARY, account_id=OWNER_PRIMARY, summaries=summaries)
    secondary = _CountingBackend(node_id=NODE_SECONDARY, account_id=OWNER_SECONDARY)
    standby = _CountingBackend(node_id=NODE_STANDBY, account_id=None)
    service, clients, owned = _service_over_backends(
        console_harness,
        tmp_path,
        {NODE_PRIMARY: primary, NODE_SECONDARY: secondary, NODE_STANDBY: standby},
    )
    try:
        items, _recent = service.list_inbox(owner_filter=None)
        assert items == []
        assert primary.fetch_calls <= _DISCOVERY_CAP
        assert primary.fetch_calls == _DISCOVERY_CAP
        assert secondary.fetch_calls == 0
        assert standby.fetch_calls == 0
        assert service._known_digests == {}
        seen = primary.fetch_calls
        primary.list_enabled = False
        service.list_inbox(owner_filter=None)
        assert primary.fetch_calls == seen
        assert secondary.fetch_calls == 0
        assert standby.fetch_calls == 0
    finally:
        for client in (*clients.values(), *owned):
            client.close()


def test_round8_resolved_digest_is_dropped_and_not_refetched(
    tmp_path: Path,
    console_harness: ConsoleHarness,
) -> None:
    """A digest that was pending and then resolved is fetched once more, then forgotten."""
    pending, _mandate = make_mandate_card_response(
        account_id=OWNER_PRIMARY,
        node_id=NODE_PRIMARY,
        cold_key_id=console_harness.cold_device.owner1_key_id,
        policy_digest=console_harness.primary_policy_root,
        mandate_id="mandate-r8-then-approved",
        status="PENDING",
    )
    primary = _CountingBackend(node_id=NODE_PRIMARY, account_id=OWNER_PRIMARY)
    primary.add_card(pending)
    secondary = _CountingBackend(node_id=NODE_SECONDARY, account_id=OWNER_SECONDARY)
    standby = _CountingBackend(node_id=NODE_STANDBY, account_id=None)
    service, clients, owned = _service_over_backends(
        console_harness,
        tmp_path,
        {NODE_PRIMARY: primary, NODE_SECONDARY: secondary, NODE_STANDBY: standby},
    )
    digest = pending.approval_request_digest
    try:
        items, _recent = service.list_inbox(owner_filter=None)
        assert [item.approval_request_digest for item in items] == [digest]
        assert service._known_digests[digest] == NODE_PRIMARY
        assert primary.fetch_calls == 1

        primary.cards[digest] = pending.model_copy(update={"status": "APPROVED"})
        again, _recent = service.list_inbox(owner_filter=None)
        assert again == []
        assert digest not in service._known_digests
        assert primary.fetch_calls == 2
        assert secondary.fetch_calls == 0

        service.list_inbox(owner_filter=None)
        assert primary.fetch_calls == 2
        assert secondary.fetch_calls == 0
        assert standby.fetch_calls == 0
    finally:
        for client in (*clients.values(), *owned):
            client.close()


def test_round8_listed_digest_is_fetched_from_the_bound_node_only(
    tmp_path: Path,
    console_harness: ConsoleHarness,
) -> None:
    """A node that sorts first cannot hide the card by listing the same digest.

    The digest is fetched from the listing node whose directory account matches
    the summary. The other nodes, including the first lister, are not asked.
    """
    card, _mandate = make_mandate_card_response(
        account_id=OWNER_PRIMARY,
        node_id=NODE_PRIMARY,
        cold_key_id=console_harness.cold_device.owner1_key_id,
        policy_digest=console_harness.primary_policy_root,
        mandate_id="mandate-r8-bound-lister",
    )
    summary = ApprovalRequestSummary(
        approval_request_digest=card.approval_request_digest,
        kind="MANDATE_ISSUE",
        account_id=OWNER_PRIMARY,
        status="PENDING",
    )
    hostile = _SummaryListBackend(node_id="aaa-hostile", account_id=None, summaries=[summary])
    primary = _CountingBackend(node_id=NODE_PRIMARY, account_id=OWNER_PRIMARY)
    primary.add_card(card)
    secondary = _CountingBackend(node_id=NODE_SECONDARY, account_id=OWNER_SECONDARY)
    standby = _CountingBackend(node_id=NODE_STANDBY, account_id=None)
    service, clients, owned = _service_over_backends(
        console_harness,
        tmp_path,
        {
            "aaa-hostile": hostile,
            NODE_PRIMARY: primary,
            NODE_SECONDARY: secondary,
            NODE_STANDBY: standby,
        },
    )
    try:
        items, _recent = service.list_inbox(owner_filter=None)
        assert [item.approval_request_digest for item in items] == [card.approval_request_digest]
        assert hostile.fetch_calls == 0
        assert primary.fetch_calls == 1
        assert secondary.fetch_calls == 0
        assert standby.fetch_calls == 0
    finally:
        for client in (*clients.values(), *owned):
            client.close()


def test_round8_unauthorized_listing_does_not_fill_the_owners_outcome_log(
    tmp_path: Path,
    console_harness: ConsoleHarness,
) -> None:
    """A node that does not serve an owner cannot write that owner's outcome history.

    Listing the same fabricated cards again must not append another REFUSED row.
    The owner's own APPROVED row stays in the filtered recent list.
    """
    real = make_approval_request_digest("r8-real-approved")
    hostile_id = "nomad-node"
    cards = []
    for index in range(3):
        card, _mandate = make_mandate_card_response(
            account_id=OWNER_PRIMARY,
            node_id=hostile_id,
            cold_key_id=console_harness.cold_device.owner1_key_id,
            policy_digest=console_harness.primary_policy_root,
            mandate_id=f"mandate-r8-nomad-{index}",
        )
        cards.append(card)
    hostile = _CountingBackend(node_id=hostile_id, account_id=None)
    for card in cards:
        hostile.add_card(card)
    primary = _CountingBackend(node_id=NODE_PRIMARY, account_id=OWNER_PRIMARY)
    secondary = _CountingBackend(node_id=NODE_SECONDARY, account_id=OWNER_SECONDARY)
    standby = _CountingBackend(node_id=NODE_STANDBY, account_id=None)
    service, clients, owned = _service_over_backends(
        console_harness,
        tmp_path,
        {
            hostile_id: hostile,
            NODE_PRIMARY: primary,
            NODE_SECONDARY: secondary,
            NODE_STANDBY: standby,
        },
    )
    service.audit_log.append(
        approval_request_digest=real,
        kind="MANDATE_ISSUE",
        account_id=OWNER_PRIMARY,
        node_id=NODE_PRIMARY,
        outcome="APPROVED",
        canonical_payload_digest=real,
    )
    try:
        service.list_inbox(owner_filter=None)
        service.list_inbox(owner_filter=None)
        entries = verify_outcome_log(service.audit_log.path)
        hostile_rows = [
            entry
            for entry in entries
            if entry.node_id == hostile_id and entry.outcome == "REFUSED"
        ]
        assert len(hostile_rows) == len(cards)
        assert {entry.account_id for entry in hostile_rows} == {hostile_id}
        owner_recent = service.audit_log.recent_entries(account_id=OWNER_PRIMARY, limit=20)
        assert any(entry.approval_request_digest == real and entry.outcome == "APPROVED" for entry in owner_recent)
        assert all(entry.node_id != hostile_id for entry in owner_recent)
    finally:
        for client in (*clients.values(), *owned):
            client.close()


def test_round8_repeated_discovery_logs_a_bad_card_once(
    console_harness: ConsoleHarness,
) -> None:
    """A listed card that fails verification is refused once, under its owner."""
    bad, _mandate = make_mandate_card_response(
        account_id=OWNER_PRIMARY,
        node_id=NODE_PRIMARY,
        cold_key_id=console_harness.cold_device.owner1_key_id,
        policy_digest=console_harness.primary_policy_root,
        mandate_id="mandate-r8-tampered-repeat",
    )
    tampered = bad.model_copy(update={"canonical_payload_digest": "s512:" + ("ee" * 64)})
    console_harness.node1_backend.add_card(tampered)
    console_harness.service.list_inbox(owner_filter=None)
    console_harness.service.list_inbox(owner_filter=None)
    entries = verify_outcome_log(console_harness.config.audit_log_path)
    rows = [
        entry
        for entry in entries
        if entry.approval_request_digest == tampered.approval_request_digest and entry.outcome == "REFUSED"
    ]
    assert len(rows) == 1
    assert rows[0].account_id == OWNER_PRIMARY
    assert rows[0].node_id == NODE_PRIMARY


def test_round8_wrong_confirmation_code_is_logged_on_every_attempt(
    console_harness: ConsoleHarness,
) -> None:
    """An owner typing a bad confirmation code is recorded once per attempt."""
    card, _mandate = make_mandate_card_response(
        account_id=OWNER_PRIMARY,
        node_id=NODE_PRIMARY,
        cold_key_id=console_harness.cold_device.owner1_key_id,
        policy_digest=console_harness.primary_policy_root,
        mandate_id="mandate-r8-bad-code",
    )
    console_harness.node1_backend.add_card(card)
    digest = card.approval_request_digest
    with httpx.Client(base_url=PUBLIC_ORIGIN, transport=SyncASGITransport(console_harness.app)) as client:
        page = client.get(f"/approve/{digest}")
        assert page.status_code == 200
        csrf_token, _code = extract_csrf_and_code(page.text)
        for _attempt in range(2):
            refused = client.post(
                f"/approve/{digest}",
                headers={"Origin": PUBLIC_ORIGIN},
                data={"csrf_token": csrf_token, "decision": "approve", "approval_code": "WRONG-9999"},
            )
            assert refused.status_code == 403
    entries = verify_outcome_log(console_harness.config.audit_log_path)
    rows = [
        entry
        for entry in entries
        if entry.approval_request_digest == digest and entry.outcome == "REFUSED"
    ]
    assert len(rows) == 2
    assert all(entry.account_id == OWNER_PRIMARY for entry in rows)


class _DownListBackend(FakeOwnerBackend):
    """List endpoint answers 503. Card fetches are not part of this double."""

    def __init__(self, *, node_id: str, account_id: str | None) -> None:
        super().__init__(node_id=node_id, account_id=account_id)
        self.list_calls = 0

    def list_approval_requests(
        self,
        *,
        status: ApprovalStatusName | None = None,
    ) -> ApprovalRequestsListResponse:
        self.list_calls += 1
        _ = status
        raise ServiceProblemError(
            code="INDETERMINATE",
            status=503,
            title="Service Unavailable",
            detail="node temporarily unavailable",
            retryable=True,
        )


class _CardUnavailableBackend(FakeOwnerBackend):
    """Lists one pending summary, then answers 503 for the card."""

    def __init__(
        self,
        *,
        node_id: str,
        account_id: str | None,
        summaries: list[ApprovalRequestSummary],
    ) -> None:
        super().__init__(node_id=node_id, account_id=account_id)
        self.summaries = summaries

    def list_approval_requests(
        self,
        *,
        status: ApprovalStatusName | None = None,
    ) -> ApprovalRequestsListResponse:
        requests = self.summaries
        if status is not None:
            requests = [item for item in requests if item.status == status]
        return ApprovalRequestsListResponse(requests=requests)

    def get_approval_request(self, approval_request_digest: str) -> ApprovalRequestCardResponse:
        _ = approval_request_digest
        raise ServiceProblemError(
            code="INDETERMINATE",
            status=503,
            title="Service Unavailable",
            detail="approval card unreadable",
            retryable=True,
        )


class _NoDelegatesSequencer(FakeSequencerBackend):
    """Account status with an empty delegate set, so no node is authorized."""

    def get_account_status(self, account_id: str) -> Any:
        status = super().get_account_status(account_id)
        keyset = dict(status.keyset)
        keyset["delegate_key_ids"] = []
        return status.model_copy(update={"keyset": keyset, "delegate_bindings": {}})


def _clients_for(
    console_harness: ConsoleHarness,
    backends: dict[str, FakeOwnerBackend],
) -> dict[str, OwnerClient]:
    clients: dict[str, OwnerClient] = {}
    for node_id, backend in backends.items():
        entry = console_harness.directory.nodes.get(node_id)
        url = entry.mesh_url if entry is not None else "http://127.0.0.1:9"
        clients[node_id] = OwnerClient(url, transport=SyncASGITransport(create_owner_app(backend)))
    return clients


def _close_all(*groups: dict[str, OwnerClient] | list[OwnerClient] | OwnerClient) -> None:
    for group in groups:
        if isinstance(group, OwnerClient):
            group.close()
        elif isinstance(group, dict):
            for client in group.values():
                client.close()
        else:
            for client in group:
                client.close()


def test_round8_filtered_inbox_is_503_when_the_owner_node_is_unreached(
    tmp_path: Path,
    console_harness: ConsoleHarness,
) -> None:
    """A filtered inbox whose node cannot be reached is not an empty success."""
    primary = _DownListBackend(node_id=NODE_PRIMARY, account_id=OWNER_PRIMARY)
    clients = _clients_for(console_harness, {NODE_PRIMARY: primary})
    app, _service, owned = _build_service(console_harness, tmp_path, clients)
    try:
        with httpx.Client(base_url=PUBLIC_ORIGIN, transport=SyncASGITransport(app)) as http:
            page = http.get("/inbox", params={"owner": OWNER_PRIMARY})
        assert page.status_code == 503
        assert page.headers["content-type"].startswith("text/html")
        assert "Pending Approvals" in page.text
        assert "Could not reach" in page.text
        assert NODE_PRIMARY in page.text
        assert _EMPTY_INBOX not in page.text
    finally:
        _close_all(clients, owned)


def test_round8_filtered_inbox_is_503_when_account_status_is_unavailable(
    tmp_path: Path,
    console_harness: ConsoleHarness,
) -> None:
    """No candidate nodes because the ledger is down is not an empty inbox.

    The owner's node is asked once all the same: it alone knows which amounts are open.
    """
    primary = _DownListBackend(node_id=NODE_PRIMARY, account_id=OWNER_PRIMARY)

    def _ledger_down(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("ledger down", request=request)

    sequencer = SequencerClient(
        console_harness.cold_device.genesis.peers.sequencer.url,
        transport=httpx.MockTransport(_ledger_down),
    )
    clients = _clients_for(console_harness, {NODE_PRIMARY: primary})
    app, _service, owned = _build_service(console_harness, tmp_path, clients, sequencer=sequencer)
    try:
        with httpx.Client(base_url=PUBLIC_ORIGIN, transport=SyncASGITransport(app)) as http:
            page = http.get("/inbox", params={"owner": OWNER_PRIMARY})
        assert page.status_code == 503
        assert page.headers["content-type"].startswith("text/html")
        assert f"Could not reach the ledger for account status of {OWNER_PRIMARY}." in page.text
        assert _EMPTY_INBOX not in page.text
        assert primary.list_calls == 1
    finally:
        sequencer.close()
        _close_all(clients, owned)


def test_round8_partial_outage_names_the_unreached_node_and_keeps_the_rest(
    tmp_path: Path,
    console_harness: ConsoleHarness,
) -> None:
    """One down node is a notice. A sibling that answered still supplies its card."""
    pending = _secondary_pending(console_harness, "mandate-r8-partial-outage")
    primary = _DownListBackend(node_id=NODE_PRIMARY, account_id=OWNER_PRIMARY)
    secondary = FakeOwnerBackend(node_id=NODE_SECONDARY, account_id=OWNER_SECONDARY)
    secondary.add_card(pending)
    clients = _clients_for(
        console_harness,
        {NODE_PRIMARY: primary, NODE_SECONDARY: secondary},
    )
    app, _service, owned = _build_service(console_harness, tmp_path, clients)
    try:
        with httpx.Client(base_url=PUBLIC_ORIGIN, transport=SyncASGITransport(app)) as http:
            page = http.get("/inbox")
        assert page.status_code == 200
        assert "Could not reach" in page.text
        assert NODE_PRIMARY in page.text
        assert pending.approval_request_digest in page.text
    finally:
        _close_all(clients, owned)


def test_round8_all_nodes_unreached_is_not_an_empty_inbox(
    tmp_path: Path,
    console_harness: ConsoleHarness,
) -> None:
    """When every configured node misses the sweep, the page is not a successful empty list."""
    assert set(console_harness.directory.nodes) == {NODE_PRIMARY, NODE_SECONDARY, NODE_STANDBY}
    backends = {
        NODE_PRIMARY: _DownListBackend(node_id=NODE_PRIMARY, account_id=OWNER_PRIMARY),
        NODE_SECONDARY: _DownListBackend(node_id=NODE_SECONDARY, account_id=OWNER_SECONDARY),
        NODE_STANDBY: _DownListBackend(node_id=NODE_STANDBY, account_id=None),
    }
    clients = _clients_for(console_harness, backends)
    app, _service, owned = _build_service(console_harness, tmp_path, clients)
    try:
        with httpx.Client(base_url=PUBLIC_ORIGIN, transport=SyncASGITransport(app)) as http:
            page = http.get("/")
        assert page.status_code == 503
        assert page.headers["content-type"].startswith("text/html")
        assert _EMPTY_INBOX not in page.text
        for node_id in backends:
            assert "Could not reach" in page.text
            assert node_id in page.text
    finally:
        _close_all(clients, owned)


def test_round8_reached_empty_list_stays_the_empty_state(
    tmp_path: Path,
    console_harness: ConsoleHarness,
) -> None:
    """A node that answers 200 with an empty pending list is the empty state, HTTP 200."""
    primary = FakeOwnerBackend(node_id=NODE_PRIMARY, account_id=OWNER_PRIMARY)
    clients = _clients_for(console_harness, {NODE_PRIMARY: primary})
    app, _service, owned = _build_service(console_harness, tmp_path, clients)
    try:
        with httpx.Client(base_url=PUBLIC_ORIGIN, transport=SyncASGITransport(app)) as http:
            page = http.get("/inbox", params={"owner": OWNER_PRIMARY})
        assert page.status_code == 200
        assert _EMPTY_INBOX in page.text
        assert "Could not reach" not in page.text
    finally:
        _close_all(clients, owned)


def test_round8_card_fetch_503_is_not_an_empty_inbox(
    tmp_path: Path,
    console_harness: ConsoleHarness,
) -> None:
    """A node that lists a digest and then fails the card read did not answer with an empty list."""
    digest = make_approval_request_digest("r8-card-503")
    summary = ApprovalRequestSummary(
        approval_request_digest=digest,
        kind="MANDATE_ISSUE",
        account_id=OWNER_PRIMARY,
        status="PENDING",
    )
    primary = _CardUnavailableBackend(
        node_id=NODE_PRIMARY,
        account_id=OWNER_PRIMARY,
        summaries=[summary],
    )
    clients = _clients_for(console_harness, {NODE_PRIMARY: primary})
    app, _service, owned = _build_service(console_harness, tmp_path, clients)
    try:
        with httpx.Client(base_url=PUBLIC_ORIGIN, transport=SyncASGITransport(app)) as http:
            page = http.get("/inbox", params={"owner": OWNER_PRIMARY})
        assert page.status_code == 503
        assert "Could not reach" in page.text
        assert NODE_PRIMARY in page.text
        assert _EMPTY_INBOX not in page.text
        assert digest not in page.text
    finally:
        _close_all(clients, owned)


def test_round8_pending_provider_does_not_503_when_nodes_are_down(
    tmp_path: Path,
    console_harness: ConsoleHarness,
) -> None:
    """An explicit digest provider replaces node polling and is not reported as unreached."""
    primary = _DownListBackend(node_id=NODE_PRIMARY, account_id=OWNER_PRIMARY)
    clients = _clients_for(console_harness, {NODE_PRIMARY: primary})
    app, _service, owned = _build_service(
        console_harness,
        tmp_path,
        clients,
        pending_digests_provider=lambda _owner: [],
    )
    try:
        with httpx.Client(base_url=PUBLIC_ORIGIN, transport=SyncASGITransport(app)) as http:
            page = http.get("/inbox")
        assert page.status_code == 200
        assert _EMPTY_INBOX in page.text
        assert primary.list_calls == 0
    finally:
        _close_all(clients, owned)


def test_round8_no_authorized_node_is_an_empty_inbox(
    tmp_path: Path,
    console_harness: ConsoleHarness,
) -> None:
    """Account status that authorizes no node is a real empty inbox, not a 503."""
    primary = _DownListBackend(node_id=NODE_PRIMARY, account_id=OWNER_PRIMARY)
    sequencer_backend = _NoDelegatesSequencer(
        current_epoch=10,
        observed_epoch=10,
        max_status_age=24,
        genesis=console_harness.cold_device.genesis,
    )
    sequencer = SequencerClient(
        console_harness.cold_device.genesis.peers.sequencer.url,
        transport=SyncASGITransport(create_sequencer_app(sequencer_backend)),
    )
    clients = _clients_for(console_harness, {NODE_PRIMARY: primary})
    app, _service, owned = _build_service(console_harness, tmp_path, clients, sequencer=sequencer)
    try:
        with httpx.Client(base_url=PUBLIC_ORIGIN, transport=SyncASGITransport(app)) as http:
            page = http.get("/inbox", params={"owner": OWNER_PRIMARY})
        assert page.status_code == 200
        assert _EMPTY_INBOX in page.text
        assert "Could not reach" not in page.text
        assert primary.list_calls == 0
    finally:
        sequencer.close()
        _close_all(clients, owned)


def test_round8_genesis_authorization_without_a_ledger_stays_200(
    tmp_path: Path,
    console_harness: ConsoleHarness,
) -> None:
    """With no ledger client, an empty answer from the genesis-bound node stays HTTP 200."""
    primary = FakeOwnerBackend(node_id=NODE_PRIMARY, account_id=OWNER_PRIMARY)
    clients = _clients_for(console_harness, {NODE_PRIMARY: primary})
    app, _service, owned = _build_service(console_harness, tmp_path, clients, sequencer=None)
    try:
        with httpx.Client(base_url=PUBLIC_ORIGIN, transport=SyncASGITransport(app)) as http:
            page = http.get("/inbox", params={"owner": OWNER_PRIMARY})
        assert page.status_code == 200
        assert _EMPTY_INBOX in page.text
        assert "Could not reach" not in page.text
    finally:
        _close_all(clients, owned)

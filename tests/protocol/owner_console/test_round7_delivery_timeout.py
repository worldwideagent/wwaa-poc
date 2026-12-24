"""Round 7: signed-decision delivery waits longer than a read.

Approving a mandate on the real stack blocks inside the node until the ledger
finalizes the registration. That wait is longer than the 15 s read timeout, so
POST /owner/v1/approvals and the policy-update delivery need their own timeout
(default 45 s, ``WWAA_SIGNED_DELIVERY_TIMEOUT_S``). Reads stay on 15 s.

A fake node answers only after a delay longer than 15 s and shorter than 45 s.
These tests do not assert on the clock; they assert on the HTTP result and the
outcome log.
"""

from __future__ import annotations

import threading
from collections.abc import Iterator
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import httpx
import pytest
from wwaa_core.crypto_pq import SIG_SUITES, SUITE_SLH_DSA_128S
from wwaa_services.agent_node.border_contract import SyncASGITransport
from wwaa_services.agent_node.mesh_contract import OwnerClient, create_owner_app
from wwaa_services.ledger_node.contract import SequencerClient, create_sequencer_app
from wwaa_services.owner_console import (
    OutcomeAuditLog,
    OwnerConsoleConfig,
    OwnerConsoleService,
    SessionSecurityStore,
    config_from_cli,
    create_app,
    verify_outcome_log,
)

from .conftest import (
    NODE_PRIMARY,
    OWNER_PRIMARY,
    PUBLIC_ORIGIN,
    ConsoleHarness,
    FakeOwnerBackend,
    FakeSequencerBackend,
    extract_csrf_and_code,
    make_epoch_bump_card_response,
    make_mandate_card_response,
)

# Longer than the 15 s read timeout and shorter than the 45 s delivery default.
_SLOW_ANSWER_SECONDS = 16.0
_READ_TIMEOUT_SECONDS = 15.0
_UNCONFIRMED_TEXT = "Signed by the cold device; the node has not confirmed yet"


class _AsgiProxy(ThreadingHTTPServer):
    """Loopback HTTP server in front of an in-process ASGI app.

    httpx's ASGI transport does not apply client timeouts. A real socket does,
    which is what the console uses to reach a node on the mesh.
    """

    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, app: Any) -> None:
        self._transport = SyncASGITransport(app)
        super().__init__(("127.0.0.1", 0), _AsgiProxyHandler)

    @property
    def base_url(self) -> str:
        host, port = self.server_address[:2]
        return f"http://{host}:{port}"

    def forward(self, method: str, target: str, body: bytes, headers: list[tuple[str, str]]) -> httpx.Response:
        request = httpx.Request(method, "http://proxy.local" + target, content=body, headers=headers)
        return self._transport.handle_request(request)


class _AsgiProxyHandler(BaseHTTPRequestHandler):
    """Forward one HTTP request to the proxy's ASGI app."""

    protocol_version = "HTTP/1.1"
    server: _AsgiProxy

    def do_GET(self) -> None:  # noqa: N802
        self._forward()

    def do_POST(self) -> None:  # noqa: N802
        self._forward()

    def _forward(self) -> None:
        length = int(self.headers.get("Content-Length", "0") or "0")
        body = self.rfile.read(length) if length else b""
        skip = {"host", "content-length", "connection", "transfer-encoding"}
        headers = [(key, value) for key, value in self.headers.items() if key.lower() not in skip]
        try:
            upstream = self.server.forward(self.command, self.path, body, headers)
        except Exception as exc:
            payload = f"proxy forward failed: {exc}".encode("utf-8", "replace")
            self._send(502, "text/plain", payload)
            return
        content_type = upstream.headers.get("content-type", "application/json")
        self._send(upstream.status_code, content_type, upstream.content)

    def _send(self, status: int, content_type: str, payload: bytes) -> None:
        try:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(payload)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(payload)
        except (BrokenPipeError, ConnectionResetError):
            return

    def log_message(self, fmt: str, *args: object) -> None:
        return


@contextmanager
def _loopback_app(app: Any) -> Iterator[_AsgiProxy]:
    """Serve ``app`` on 127.0.0.1 until the block exits."""
    server = _AsgiProxy(app)
    thread = threading.Thread(target=server.serve_forever, name="console-fake-node", daemon=True)
    thread.start()
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


class _SlowOwnerBackend(FakeOwnerBackend):
    """Owner node whose signed-decision POST answers only after ``delay`` seconds."""

    def __init__(self, *, delay: float, node_id: str, account_id: str | None) -> None:
        super().__init__(node_id=node_id, account_id=account_id)
        self._delay = delay

    def submit_owner_approval(self, body: Any, *, idempotency_key: str) -> Any:
        threading.Event().wait(self._delay)
        return super().submit_owner_approval(body, idempotency_key=idempotency_key)


class _HoldingOwnerBackend(FakeOwnerBackend):
    """Owner node whose signed-decision POST does not answer until ``release`` is set."""

    def __init__(self, *, release: threading.Event, node_id: str, account_id: str | None) -> None:
        super().__init__(node_id=node_id, account_id=account_id)
        self._release = release

    def submit_owner_approval(self, body: Any, *, idempotency_key: str) -> Any:
        if not self._release.wait(timeout=120):
            raise TimeoutError("fake node was not released")
        return super().submit_owner_approval(body, idempotency_key=idempotency_key)


class _SlowSequencerBackend(FakeSequencerBackend):
    """Ledger sequencer whose policy-update POST answers only after ``delay`` seconds."""

    def __init__(self, *, delay: float, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self._delay = delay

    def submit_policy_update(self, body: Any, *, idempotency_key: str) -> Any:
        threading.Event().wait(self._delay)
        return super().submit_policy_update(body, idempotency_key=idempotency_key)


def _cold_owner_count(harness: ConsoleHarness, owner: str) -> int:
    stats = harness.cold_device.client.get_stats(account_id=owner)
    assert stats.ok and stats.stats is not None
    return int(stats.stats["signatures_by_owner"].get(owner, 0))


def _base_config(harness: ConsoleHarness, data_dir: Path) -> OwnerConsoleConfig:
    """Console config whose read timeout is the 15 s default."""
    return OwnerConsoleConfig(
        ui_bind="127.0.0.1:8088",
        public_origin=PUBLIC_ORIGIN,
        cold_socket=harness.cold_device.socket_path,
        genesis_file=harness.config.genesis_file,
        data_dir=data_dir,
        ledger_url=harness.cold_device.genesis.peers.sequencer.url,
        http_timeout=_READ_TIMEOUT_SECONDS,
    )


def _inprocess_owner(harness: ConsoleHarness, node_id: str, account_id: str | None) -> tuple[FakeOwnerBackend, OwnerClient]:
    backend = FakeOwnerBackend(node_id=node_id, account_id=account_id)
    client = OwnerClient(
        harness.cold_device.genesis.peer_for_node(node_id).url,
        timeout=_READ_TIMEOUT_SECONDS,
        transport=SyncASGITransport(create_owner_app(backend)),
    )
    return backend, client


def _open_service(
    harness: ConsoleHarness,
    config: OwnerConsoleConfig,
    owner_clients: dict[str, OwnerClient],
    sequencer: SequencerClient,
) -> tuple[Any, OwnerConsoleService, OutcomeAuditLog]:
    audit = OutcomeAuditLog(config.audit_log_path)
    service = OwnerConsoleService(
        config=config,
        directory=harness.directory,
        audit_log=audit,
        cold_client=harness.cold_device.client,
        owner_clients=owner_clients,
        sequencer_client=sequencer,
    )
    app = create_app(service, security_store=SessionSecurityStore())
    return app, service, audit


def _post_approval(app: Any, digest: str) -> httpx.Response:
    """Open the verified card and submit the cold-root approval."""
    with httpx.Client(transport=SyncASGITransport(app), base_url=PUBLIC_ORIGIN, timeout=None) as client:
        page = client.get(f"/approve/{digest}")
        assert page.status_code == 200, page.text[:500]
        assert "Approve &amp; Sign with Cold Root" in page.text
        assert "Issue Root Mandate" in page.text or "Replace the Working Key" in page.text
        csrf_token, approval_code = extract_csrf_and_code(page.text)
        return client.post(
            f"/approve/{digest}",
            headers={"Origin": PUBLIC_ORIGIN},
            data={
                "csrf_token": csrf_token,
                "decision": "approve",
                "approval_code": approval_code,
            },
        )


def _close_clients(clients: list[Any]) -> None:
    for client in clients:
        client.close()


@pytest.mark.unit
def test_round7_signed_delivery_timeout_defaults_and_env(tmp_path: Path) -> None:
    """Reads stay at 15 s. Signed delivery defaults to 45 s and is set by its own env var."""
    cfg = OwnerConsoleConfig()
    assert cfg.http_timeout == _READ_TIMEOUT_SECONDS
    assert cfg.signed_delivery_timeout == 45.0

    env = {
        "WWAA_UI_BIND": "127.0.0.1:8088",
        "WWAA_PUBLIC_ORIGIN": PUBLIC_ORIGIN,
        "WWAA_COLD_SOCKET": str(tmp_path / "cold.sock"),
        "WWAA_GENESIS_FILE": str(tmp_path / "genesis.json"),
        "WWAA_DATA_DIR": str(tmp_path / "data"),
        "WWAA_LEDGER_URL": "",
        "WWAA_SIGNED_DELIVERY_TIMEOUT_S": "50",
    }
    from_env = OwnerConsoleConfig.from_env(env)
    from_cli, skip = config_from_cli([], env=env)
    assert skip is False
    assert from_env == from_cli
    assert from_env.signed_delivery_timeout == 50.0
    assert from_env.http_timeout == _READ_TIMEOUT_SECONDS

    flagged, _skip_flag = config_from_cli(
        ["--signed-delivery-timeout", "33", "--ledger-url", ""],
        env=env,
    )
    assert flagged.signed_delivery_timeout == 33.0
    assert flagged.http_timeout == _READ_TIMEOUT_SECONDS

    for bad in ("0", "-5", "nope", "inf"):
        with pytest.raises(ValueError):
            OwnerConsoleConfig.from_env({**env, "WWAA_SIGNED_DELIVERY_TIMEOUT_S": bad})


@pytest.mark.slow
@pytest.mark.crypto
def test_round7_slow_node_approval_succeeds_past_read_timeout(
    console_harness: ConsoleHarness,
    tmp_path: Path,
) -> None:
    """POST /owner/v1/approvals that answers after 16 s is APPROVED; the read timeout stays 15 s."""
    card, _mandate = make_mandate_card_response(
        cold_key_id=console_harness.cold_device.owner1_key_id,
        policy_digest=console_harness.primary_policy_root,
        mandate_id="mandate-r7-slow-node",
    )
    node = _SlowOwnerBackend(delay=_SLOW_ANSWER_SECONDS, node_id=NODE_PRIMARY, account_id=OWNER_PRIMARY)
    node.add_card(card)
    release_clients: list[Any] = []
    try:
        with _loopback_app(create_owner_app(node)) as proxy:
            node_client = OwnerClient(proxy.base_url, timeout=_READ_TIMEOUT_SECONDS)
            release_clients.append(node_client)
            owners = {NODE_PRIMARY: node_client}
            for node_id, entry in console_harness.directory.nodes.items():
                if node_id == NODE_PRIMARY:
                    continue
                _backend, extra = _inprocess_owner(
                    console_harness,
                    node_id,
                    entry.account_id,
                )
                owners[node_id] = extra
                release_clients.append(extra)
            seq_backend = FakeSequencerBackend(
                current_epoch=10,
                observed_epoch=10,
                max_status_age=24,
                genesis=console_harness.cold_device.genesis,
            )
            sequencer = SequencerClient(
                console_harness.cold_device.genesis.peers.sequencer.url,
                timeout=_READ_TIMEOUT_SECONDS,
                transport=SyncASGITransport(create_sequencer_app(seq_backend)),
            )
            release_clients.append(sequencer)
            cfg = _base_config(console_harness, tmp_path / "data")
            app, _service, _audit = _open_service(console_harness, cfg, owners, sequencer)
            before = _cold_owner_count(console_harness, OWNER_PRIMARY)
            result = _post_approval(app, card.approval_request_digest)
            assert result.status_code == 200, result.text[:500]
            assert "APPROVED" in result.text
            assert "Issue Root Mandate" in result.text
            assert node_client._http.timeout.read == _READ_TIMEOUT_SECONDS
            entries = verify_outcome_log(cfg.audit_log_path)
            assert len(entries) == 1
            assert entries[0].outcome == "APPROVED"
            assert entries[0].signature_len == SIG_SUITES[SUITE_SLH_DSA_128S].signature_len
            assert _cold_owner_count(console_harness, OWNER_PRIMARY) == before + 1
            assert len(node.submissions) == 1
            assert node.submissions[0][1].outcome == "APPROVED"
    finally:
        _close_clients(release_clients)


@pytest.mark.slow
@pytest.mark.crypto
def test_round7_slow_policy_update_succeeds_past_read_timeout(
    console_harness: ConsoleHarness,
    tmp_path: Path,
) -> None:
    """A policy-update delivery that answers after 16 s is APPROVED; reads stay at 15 s."""
    card, _body = make_epoch_bump_card_response(
        console_harness.cold_device.genesis, request_seed="r7-slow-policy"
    )
    node_backend, node_client = _inprocess_owner(console_harness, NODE_PRIMARY, OWNER_PRIMARY)
    node_backend.add_card(card)
    release_clients: list[Any] = [node_client]
    seq_backend = _SlowSequencerBackend(
        delay=_SLOW_ANSWER_SECONDS,
        current_epoch=10,
        observed_epoch=10,
        max_status_age=24,
        genesis=console_harness.cold_device.genesis,
    )
    try:
        with _loopback_app(create_sequencer_app(seq_backend)) as proxy:
            sequencer = SequencerClient(proxy.base_url, timeout=_READ_TIMEOUT_SECONDS)
            release_clients.append(sequencer)
            owners = {NODE_PRIMARY: node_client}
            for node_id, entry in console_harness.directory.nodes.items():
                if node_id == NODE_PRIMARY:
                    continue
                _backend, extra = _inprocess_owner(console_harness, node_id, entry.account_id)
                owners[node_id] = extra
                release_clients.append(extra)
            cfg = _base_config(console_harness, tmp_path / "data")
            app, _service, _audit = _open_service(console_harness, cfg, owners, sequencer)
            result = _post_approval(app, card.approval_request_digest)
            assert result.status_code == 200, result.text[:500]
            assert "APPROVED" in result.text
            assert "Replace the Working Key" in result.text
            assert sequencer._http.timeout.read == _READ_TIMEOUT_SECONDS
            assert node_client._http.timeout.read == _READ_TIMEOUT_SECONDS
            entries = verify_outcome_log(cfg.audit_log_path)
            assert len(entries) == 1
            assert entries[0].outcome == "APPROVED"
            assert len(seq_backend.policy_updates) == 1
    finally:
        _close_clients(release_clients)


@pytest.mark.slow
@pytest.mark.crypto
def test_round7_node_that_never_answers_does_not_claim_approved(
    console_harness: ConsoleHarness,
    tmp_path: Path,
) -> None:
    """A delivery timeout renders the not-confirmed page and records no APPROVED outcome."""
    card, _mandate = make_mandate_card_response(
        cold_key_id=console_harness.cold_device.owner1_key_id,
        policy_digest=console_harness.primary_policy_root,
        mandate_id="mandate-r7-unconfirmed",
    )
    release = threading.Event()
    node = _HoldingOwnerBackend(release=release, node_id=NODE_PRIMARY, account_id=OWNER_PRIMARY)
    node.add_card(card)
    data_dir = tmp_path / "data"
    env = {
        "WWAA_UI_BIND": "127.0.0.1:8088",
        "WWAA_PUBLIC_ORIGIN": PUBLIC_ORIGIN,
        "WWAA_COLD_SOCKET": str(console_harness.cold_device.socket_path),
        "WWAA_GENESIS_FILE": str(console_harness.config.genesis_file),
        "WWAA_DATA_DIR": str(data_dir),
        "WWAA_LEDGER_URL": console_harness.cold_device.genesis.peers.sequencer.url,
        "WWAA_SIGNED_DELIVERY_TIMEOUT_S": "1",
    }
    cfg = OwnerConsoleConfig.from_env(env)
    release_clients: list[Any] = []
    try:
        with _loopback_app(create_owner_app(node)) as proxy:
            node_client = OwnerClient(proxy.base_url, timeout=_READ_TIMEOUT_SECONDS)
            release_clients.append(node_client)
            owners = {NODE_PRIMARY: node_client}
            for node_id, entry in console_harness.directory.nodes.items():
                if node_id == NODE_PRIMARY:
                    continue
                _backend, extra = _inprocess_owner(console_harness, node_id, entry.account_id)
                owners[node_id] = extra
                release_clients.append(extra)
            seq_backend = FakeSequencerBackend(
                current_epoch=10,
                observed_epoch=10,
                max_status_age=24,
                genesis=console_harness.cold_device.genesis,
            )
            sequencer = SequencerClient(
                console_harness.cold_device.genesis.peers.sequencer.url,
                timeout=_READ_TIMEOUT_SECONDS,
                transport=SyncASGITransport(create_sequencer_app(seq_backend)),
            )
            release_clients.append(sequencer)
            app, service, _audit = _open_service(console_harness, cfg, owners, sequencer)
            before = _cold_owner_count(console_harness, OWNER_PRIMARY)
            result = _post_approval(app, card.approval_request_digest)
            assert result.status_code == 200, result.text[:500]
            assert _UNCONFIRMED_TEXT in result.text
            assert 'href="/inbox"' in result.text
            assert "APPROVED" not in result.text
            assert "Signed and delivered" not in result.text
            assert "the cold device was not invoked" not in result.text
            assert "Issue Root Mandate" in result.text
            assert "Approve &amp; Sign with Cold Root" not in result.text
            entries = verify_outcome_log(cfg.audit_log_path)
            assert entries
            assert all(entry.outcome != "APPROVED" for entry in entries)
            assert entries[-1].outcome == "UNCONFIRMED"
            assert entries[-1].signature_len == SIG_SUITES[SUITE_SLH_DSA_128S].signature_len
            assert b"APPROVED" not in cfg.audit_log_path.read_bytes()
            assert _cold_owner_count(console_harness, OWNER_PRIMARY) == before + 1
            assert service.config.signed_delivery_timeout == 1.0
            assert service.config.http_timeout == _READ_TIMEOUT_SECONDS
    finally:
        release.set()
        _close_clients(release_clients)

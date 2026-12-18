"""GET-only, side-effect-free, secure-response and configuration checks."""

from __future__ import annotations

import json
import subprocess
import sys
from html.parser import HTMLParser
from pathlib import Path

import pytest
import wwaa_services.inspector.app as inspector_app
from conftest import PAGE_PATHS, FakeLedger, FakeNode, ProtocolState
from fastapi.routing import APIRoute
from fastapi.testclient import TestClient
from starlette.responses import FileResponse
from wwaa_services.inspector import create_app
from wwaa_services.inspector.config import Settings, parse_node_urls

SECURITY_HEADERS = {
    "Cache-Control": "no-store",
    "Referrer-Policy": "same-origin",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Cross-Origin-Resource-Policy": "same-origin",
}


def test_route_table_contains_get_routes_only(client: TestClient) -> None:
    routes = [route for route in client.app.routes if isinstance(route, APIRoute)]
    assert routes
    for route in routes:
        assert route.methods == {"GET"}, (route.path, route.methods)
    assert not any(route.path in {"/docs", "/redoc", "/openapi.json"} for route in routes)


@pytest.mark.parametrize("method", ["POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"])
def test_every_unsafe_or_non_get_method_is_refused(client: TestClient, method: str) -> None:
    response = client.request(method, "/blocks/1/verify")
    assert response.status_code == 405
    assert response.headers["content-type"].startswith("application/problem+json")
    assert response.headers["allow"] == "GET"
    if method == "HEAD":
        assert response.content == b""
    else:
        assert response.json()["code"] == "METHOD_NOT_ALLOWED"


def test_reads_leave_all_upstream_state_digests_unchanged(
    client: TestClient,
    ledger: FakeLedger,
    node: FakeNode,
) -> None:
    before = (ledger.state_digest(), node.state_digest())
    for path in PAGE_PATHS:
        response = client.get(path)
        assert response.status_code == 200, path
    after = (ledger.state_digest(), node.state_digest())
    assert after == before


@pytest.mark.parametrize("path", [*PAGE_PATHS, "/not-a-page"])
def test_security_headers_on_every_response(client: TestClient, path: str) -> None:
    response = client.get(path)
    for name, expected in SECURITY_HEADERS.items():
        assert response.headers[name] == expected
    policy = response.headers["Content-Security-Policy"]
    assert "default-src 'none'" in policy
    assert "script-src 'self'" in policy
    assert "frame-ancestors 'none'" in policy
    assert "form-action 'none'" in policy


def test_problem_json_for_missing_routes_records_and_bad_request_names(client: TestClient) -> None:
    missing = client.get("/not-a-page")
    assert missing.status_code == 404
    assert missing.headers["content-type"].startswith("application/problem+json")
    block = client.get("/blocks/99")
    assert block.status_code == 404
    assert block.headers["content-type"].startswith("application/problem+json")
    bad_name = client.get("/", headers={"Host": "invalid.example"})
    assert bad_name.status_code == 400
    assert bad_name.headers["content-type"].startswith("application/problem+json")


def test_only_vendored_script_and_no_inline_script(client: TestClient) -> None:
    response = client.get("/blocks/1")
    assert '<script src="/static/vendor/htmx.min.js"' in response.text
    assert "<script>window" not in response.text
    script = client.get("/static/vendor/htmx.min.js")
    vendored = Path("third_party/htmx/htmx.min.js").read_bytes()
    assert script.content == vendored
    assert "allowEval" not in script.headers.get("Content-Security-Policy", "")


def test_htmx_asset_resolves_inside_inspector_package(client: TestClient) -> None:
    route = next(
        route
        for route in client.app.routes
        if isinstance(route, APIRoute) and route.path == "/static/vendor/htmx.min.js"
    )
    file_response = route.endpoint()
    assert isinstance(file_response, FileResponse)
    package_dir = Path(inspector_app.__file__).resolve().parent
    resolved = Path(file_response.path).resolve()
    assert resolved.is_relative_to(package_dir)
    assert resolved == package_dir / "static" / "vendor" / "htmx.min.js"

    vendored = (Path(__file__).resolve().parents[3] / "third_party" / "htmx" / "htmx.min.js").read_bytes()
    script = client.get("/static/vendor/htmx.min.js")
    assert script.status_code == 200
    assert script.headers["content-type"].startswith("text/javascript")
    assert script.content == vendored
    assert resolved.read_bytes() == vendored


class _HtmxConfigParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.contents: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag != "meta":
            return
        mapping = dict(attrs)
        if mapping.get("name") == "htmx-config" and mapping.get("content") is not None:
            self.contents.append(mapping["content"])


def test_base_htmx_config_disables_indicator_styles(client: TestClient) -> None:
    response = client.get("/")
    assert response.status_code == 200
    assert "style-src 'self'" in response.headers["Content-Security-Policy"]
    parser = _HtmxConfigParser()
    parser.feed(response.text)
    assert len(parser.contents) == 1
    config = json.loads(parser.contents[0])
    assert config["includeIndicatorStyles"] is False
    assert config["allowEval"] is False
    assert config["allowScriptTags"] is False
    assert config["historyEnabled"] is False


def test_one_json_log_line_per_request(client: TestClient, capsys: pytest.CaptureFixture[str]) -> None:
    capsys.readouterr()
    response = client.get("/healthz")
    assert response.status_code == 200
    lines = [line for line in capsys.readouterr().out.splitlines() if line]
    assert len(lines) == 1
    record = json.loads(lines[0])
    assert record["event"] == "http.request"
    assert record["method"] == "GET"
    assert record["path"] == "/healthz"
    assert record["status"] == 200
    assert set(record) == {"event", "method", "path", "status", "duration_ms"}


def test_module_entry_point_exposes_all_cli_settings() -> None:
    result = subprocess.run(
        [sys.executable, "-m", "wwaa_services.inspector", "--help"],
        check=False,
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0
    for option in ("--bind", "--ledger-url", "--node-url", "--public-origin", "--genesis-path", "--timeout"):
        assert option in result.stdout


def test_configuration_has_cli_equivalents_and_rejects_wildcards(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("WWAA_UI_BIND", "127.0.0.1:18080")
    monkeypatch.setenv("WWAA_LEDGER_URL", "http://ledger-sequencer:7200")
    monkeypatch.setenv("WWAA_PUBLIC_ORIGIN", "http://inspector.localhost:18080")
    monkeypatch.setenv("WWAA_NODE_URLS", "node-a=http://ignored.example:7000")
    settings = Settings.from_environment()
    assert settings.listener() == ("127.0.0.1", 18080)
    assert settings.node_urls is None
    assert parse_node_urls(["node-a=http://node-a:7000"]) == {"node-a": "http://node-a:7000"}
    with pytest.raises(ValueError, match="one configured address"):
        Settings(bind="0.0.0.0:8080")
    with pytest.raises(ValueError, match="credentials"):
        Settings(ledger_url="http://token@ledger-sequencer:7200")


def test_genesis_supplies_trust_anchors_and_default_peer_urls(
    protocol_state: ProtocolState,
    ledger: FakeLedger,
) -> None:
    app = create_app(ledger, anchors=protocol_state.anchors)
    assert app.state.node_urls == protocol_state.anchors.node_urls
    assert app.state.node_urls == {
        node_id: peer.url for node_id, peer in protocol_state.genesis.peers.nodes.items()
    }
    assert protocol_state.anchors.ledger_url == protocol_state.genesis.peers.sequencer.url
    assert protocol_state.anchors.key_records == protocol_state.genesis.validator_keys_by_id()
    assert protocol_state.anchors.genesis_digest == protocol_state.genesis.digest_text
    assert protocol_state.anchors.demo_hooks_enabled is True


def test_journal_pages_read_real_sqlite_views(client: TestClient, ledger: FakeLedger) -> None:
    assert ledger.book.transaction_count() == 4
    assert len(ledger.entries()) == 4
    assert len(ledger.get_ledger_journal().entries) == 4
    assert ledger.get_healthz().status == "ok"
    before = ledger.journal_view_reads
    response = client.get("/ledger/journal")
    assert response.status_code == 200, response.text
    assert ledger.journal_view_reads > before
    assert ledger.book.operation("tx-4") is not None
    assert ledger.book.postings_for("tx-4")
    assert "utilization-event-2" in response.text

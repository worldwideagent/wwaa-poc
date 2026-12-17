"""GET-only, side-effect-free, secure-response and configuration checks."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest
from conftest import PAGE_PATHS, FakeLedger, FakeNode
from fastapi.routing import APIRoute
from fastapi.testclient import TestClient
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
    monkeypatch.setenv("WWAA_NODE_URLS", "node-a=http://node-a:7000,node-b=http://node-b:7000")
    settings = Settings.from_environment()
    assert settings.listener() == ("127.0.0.1", 18080)
    assert settings.node_urls == {
        "node-a": "http://node-a:7000",
        "node-b": "http://node-b:7000",
    }
    assert parse_node_urls(["node-a=http://node-a:7000"]) == {"node-a": "http://node-a:7000"}
    with pytest.raises(ValueError, match="one configured address"):
        Settings(bind="0.0.0.0:8080")
    with pytest.raises(ValueError, match="credentials"):
        Settings(ledger_url="http://token@ledger-sequencer:7200")


@pytest.mark.xfail(
    reason="CR-INSPECT-02: wwaa_ledger.journal and ledger_node.core.py are not on this branch",
    strict=False,
)
def test_in_process_real_journal_backend_is_available() -> None:
    from wwaa_ledger import journal

    assert journal is not None

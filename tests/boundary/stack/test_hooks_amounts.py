# ruff: noqa: UP006, UP031, UP035, UP045
from __future__ import annotations

import ast
import io
import json
import socket
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from tests.boundary.stack.fixtures import ROOT, _http, clean_stack, run_probe
from tools.stack_probe import snippets
from tools.stack_probe.access import ExecResult

ENABLED_PROBES = (
    "hooks.enabled-network",
    "hooks.enabled-auth",
    "hooks.clock-backward",
    "hooks.clock-journal",
    "hooks.banner-enabled",
)


def test_clean_hooks_disabled():
    stack = clean_stack(hooks=False)
    assert run_probe(stack, "hooks.disabled").status == "PASS"
    for name in ENABLED_PROBES:
        assert run_probe(stack, name).status == "NOT_RUN"


@pytest.mark.parametrize("name", ENABLED_PROBES)
def test_clean_hooks_enabled(name):
    stack = clean_stack(hooks=True)
    result = run_probe(stack, name)
    assert result.status == "PASS", result.detail
    if name == "hooks.enabled-network":
        assert "harness-only reachability cells" in result.detail
        stack.manifest["services"]["redteam-actor"].update(
            image="wwaa-poc/stub:local", stub_reason="Explicit offline probe fixture",
        )
        unavailable = run_probe(stack, name)
        assert unavailable.status == "NOT_RUN"
        assert unavailable.detail == "redteam-actor: Explicit offline probe fixture"
    assert run_probe(stack, "hooks.disabled").status == "NOT_RUN"


def test_hooks_port_answering_200_while_off_fails():
    stack = clean_stack(hooks=False)

    def override(service, payload):
        if service == "scenario-runner" and payload["url"].endswith("/demo/v1/log"):
            return _http(200, {"entries": []})
        return None

    stack.http_override = override
    result = run_probe(stack, "hooks.disabled")
    assert result.status == "FAIL"
    assert "200" in result.detail and "hooks" in result.detail


@pytest.mark.parametrize("body", [
    "<html><div data-wwaa-demo-hooks='on'>Demo hooks enabled</div></html>",
    '<html><aside id="hook-banner">DEMO-HOOK STATE INDETERMINATE</aside></html>',
])
def test_demo_banner_while_off_fails(body):
    stack = clean_stack(hooks=False)
    stack.page("inspector", "/", body)
    result = run_probe(stack, "hooks.disabled")
    assert result.status == "FAIL"
    assert "banner" in result.detail


def test_hooks_reachable_outside_harness_network_fails():
    stack = clean_stack(hooks=True)
    stack.open_cells.add(("wwaaa-client-app", "10.213.77.20", 7900))
    result = run_probe(stack, "hooks.enabled-network")
    assert result.status == "FAIL"
    assert "wwaaa-client-app" in result.detail and "7900" in result.detail


def test_incomplete_hook_listener_batch_is_not_a_stub_deferral():
    stack = clean_stack(hooks=True)
    original = stack.access.exec_callback

    def incomplete(service, probe, payload):
        result = original(service, probe, payload)
        if service == "wwaaa-client-app" and probe == "net":
            result["results"].pop()
        return result

    stack.access.exec_callback = incomplete
    result = run_probe(stack, "hooks.enabled-network")
    assert result.status == "NOT_RUN" and "incomplete hook listener results" in result.detail


def test_runner_cannot_reach_enabled_hooks_fails():
    stack = clean_stack(hooks=True)

    def override(service, payload):
        if service == "scenario-runner" and payload["url"].endswith("/demo/v1/log"):
            return _http(0, "")
        return None

    stack.http_override = override
    result = run_probe(stack, "hooks.enabled-network")
    assert result.status == "FAIL"
    assert "scenario-runner" in result.detail


def test_enabled_hooks_without_token_answering_200_fails():
    stack = clean_stack(hooks=True)

    def override(service, payload):
        if service == "scenario-runner" and payload["url"].endswith("/demo/v1/log") and not payload.get("token_stdin"):
            return _http(200, {"entries": []})
        return None

    stack.http_override = override
    result = run_probe(stack, "hooks.enabled-auth")
    assert result.status == "FAIL"
    assert "without token" in result.detail and "200" in result.detail


def test_unknown_hook_answering_200_fails():
    stack = clean_stack(hooks=True)

    def override(service, payload):
        if payload["url"].endswith("/demo/v1/faults"):
            return _http(200, {})
        return None

    stack.http_override = override
    result = run_probe(stack, "hooks.enabled-auth")
    assert result.status == "FAIL"
    assert "unknown hook" in result.detail and "200" in result.detail


def test_backwards_clock_accepted_fails():
    stack = clean_stack(hooks=True)

    def override(service, payload):
        if payload["url"].endswith("/demo/v1/clock/advance"):
            return _http(200, {"hours_advanced": 0})
        return None

    stack.http_override = override
    result = run_probe(stack, "hooks.clock-backward")
    assert result.status == "FAIL"
    assert "backwards clock" in result.detail


def test_backwards_clock_journaled_fails():
    stack = clean_stack(hooks=True)

    def override(service, payload):
        if payload["url"].endswith("/demo/v1/clock/advance"):
            stack.journal.append({"seq": "1", "transaction": {"op": "CLOCK_ADVANCE"}})
            return _http(400, {})
        return None

    stack.http_override = override
    result = run_probe(stack, "hooks.clock-backward")
    assert result.status == "FAIL"
    assert "journal count" in result.detail


def test_clock_retries_a_disconnected_setup_read_once_and_never_reposts(monkeypatch):
    stack = clean_stack(hooks=True)
    callback = stack.access.exec_callback
    delays = []
    monkeypatch.setattr("tools.stack_probe.hooks.time.sleep", delays.append)
    disconnected = ExecResult(1, "", "Cannot connect to the Docker daemon at unix:///test")
    reads = []

    def disconnect_once(service, probe, payload):
        if probe == "env-read":
            reads.append(service)
            if len(reads) == 1:
                return disconnected
        return callback(service, probe, payload)

    stack.access.exec_callback = disconnect_once
    assert run_probe(stack, "hooks.clock-journal").status == "PASS"
    assert reads == ["ledger-sequencer", "ledger-sequencer"]
    assert delays == [0.5]
    posts = [call for call in stack.access.exec_calls if call["stdin"].get("method") == "POST"]
    assert len(posts) == 1

    stack.access.exec_callback = lambda *_args: disconnected
    assert run_probe(stack, "hooks.clock-journal").status == "NOT_RUN"
    assert delays == [0.5, 0.5]


def test_forward_clock_failure_fails():
    stack = clean_stack(hooks=True)

    def override(service, payload):
        if payload["url"].endswith("/demo/v1/clock/advance"):
            return _http(500, {})
        return None

    stack.http_override = override
    result = run_probe(stack, "hooks.clock-journal")
    assert result.status == "FAIL"
    assert "500" in result.detail


def test_forward_clock_without_journal_event_fails():
    stack = clean_stack(hooks=True)

    def override(service, payload):
        if payload["url"].endswith("/demo/v1/clock/advance"):
            return _http(200, {"hours_advanced": 1})
        return None

    stack.http_override = override
    result = run_probe(stack, "hooks.clock-journal")
    assert result.status == "FAIL"
    assert "0 journal events" in result.detail


class _TimingServer(ThreadingHTTPServer):
    """Loopback server whose /slow path answers only after a fixed delay."""

    daemon_threads = True


def _delayed_server(delay_s):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == "/slow":
                time.sleep(delay_s)
            body = b"{}"
            try:
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            except OSError:
                return

        def log_message(self, format, *args):
            return

    server = _TimingServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server


def _run_http_snippet(payload):
    """Run the container HTTP snippet in-process so the timeout is the only wait."""
    stdout = io.StringIO()
    saved = sys.stdin, sys.stdout
    sys.stdin = io.StringIO(json.dumps(payload))
    sys.stdout = stdout
    try:
        exec(compile(snippets.HTTP, "<probe-http>", "exec"), {"__name__": "__probe__"})
    finally:
        sys.stdin, sys.stdout = saved
    return json.loads(stdout.getvalue())


def _wait_accepting(port):
    for _attempt in range(50):
        try:
            connection = socket.create_connection(("127.0.0.1", port), timeout=0.2)
        except OSError:
            time.sleep(0.02)
            continue
        connection.close()
        return
    raise AssertionError("timed server did not accept")


def _record_exec(stack):
    seen = []
    original = stack.access.exec_python

    def wrapped(container, source, stdin_text=None, timeout=5.0):
        seen.append({
            "source": source,
            "stdin": json.loads(stdin_text) if stdin_text else {},
            "timeout": timeout,
        })
        return original(container, source, stdin_text=stdin_text, timeout=timeout)

    stack.access.exec_python = wrapped
    return seen


def _http_open_timeout(source):
    tree = ast.parse(source)
    found = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Attribute):
            continue
        if node.func.attr != "open":
            continue
        for keyword in node.keywords:
            if keyword.arg == "timeout":
                found.append(keyword.value)
    assert len(found) == 1
    return found[0]


def test_tmo12_http_snippet_honors_per_request_timeout():
    """A payload timeout replaces the 3 s read budget.

    Repro for TMO-12: urlopen used to ignore the payload and wait 3 s, so a
    clock block (2.8 s idle, about 7 s under load) came back as status 0.
    """
    server = _delayed_server(0.5)
    try:
        _wait_accepting(server.server_address[1])
        origin = "http://127.0.0.1:%d" % server.server_address[1]
        # Shorter than the handler delay and shorter than the old fixed 3 s.
        # The fixed timeout returns 200; a honored 0.15 s timeout returns 0.
        timed_out = _run_http_snippet({"url": origin + "/slow", "method": "GET", "timeout": 0.15})
        assert timed_out["status"] == 0
        served = _run_http_snippet({"url": origin + "/slow", "method": "GET", "timeout": 2.0})
        assert served["status"] == 200
    finally:
        server.shutdown()
        server.server_close()


def test_tmo12_clock_post_carries_a_block_timeout():
    """Clock advance is a ledger block, so its POST waits 30-45 s.

    The exec budget has to be at least that long. 15 s around a 3 s urlopen
    still reports status 0 once two validator signatures run long.
    """
    for name in ("hooks.clock-journal", "hooks.clock-backward"):
        stack = clean_stack(hooks=True)
        seen = _record_exec(stack)
        result = run_probe(stack, name)
        assert result.status == "PASS", result.detail
        posts = [
            call for call in seen
            if str(call["stdin"].get("url") or "").endswith("/demo/v1/clock/advance")
        ]
        assert len(posts) == 1
        timeout_s = posts[0]["stdin"].get("timeout")
        assert isinstance(timeout_s, (int, float)) and not isinstance(timeout_s, bool)
        assert 30.0 <= float(timeout_s) <= 45.0
        assert posts[0]["timeout"] >= float(timeout_s)
        reads = [
            call for call in seen
            if "# probe: http" in call["source"] and call not in posts
        ]
        assert reads, name
        for call in reads:
            read_timeout = call["stdin"].get("timeout", snippets.READ_TIMEOUT_SECONDS)
            assert float(read_timeout) == snippets.READ_TIMEOUT_SECONDS


def test_tmo12_ordinary_reads_keep_the_three_second_timeout():
    timeout_arg = _http_open_timeout(snippets.HTTP)
    assert not isinstance(timeout_arg, ast.Constant)
    literals = [node.value for node in ast.walk(ast.parse(snippets.HTTP)) if isinstance(node, ast.Constant)]
    assert snippets.READ_TIMEOUT_SECONDS == 3.0
    assert 3.0 in literals
    assert 45.0 not in literals
    server = _delayed_server(0.4)
    try:
        _wait_accepting(server.server_address[1])
        origin = "http://127.0.0.1:%d" % server.server_address[1]
        # No payload timeout: the snippet default must still complete a sub-3 s read.
        answer = _run_http_snippet({"url": origin + "/ready", "method": "GET"})
        assert answer["status"] == 200
    finally:
        server.shutdown()
        server.server_close()
    stack = clean_stack()
    seen = _record_exec(stack)
    result = run_probe(stack, "amounts.node-values")
    assert result.status == "PASS", result.detail
    amount_reads = [call for call in seen if "# probe: http" in call["source"]]
    assert amount_reads
    for call in amount_reads:
        assert "timeout" not in call["stdin"] or float(call["stdin"]["timeout"]) == 3.0


def test_missing_enabled_banner_fails():
    stack = clean_stack(hooks=True)
    stack.page("inspector", "/", "<html>no banner</html>")
    result = run_probe(stack, "hooks.banner-enabled")
    assert result.status == "FAIL"
    assert "no demo banner" in result.detail


def test_banner_with_disabled_marker_fails():
    stack = clean_stack(hooks=True)
    stack.page("inspector", "/", "<html><div data-wwaa-demo-hooks='off'>Demo inactive</div></html>")
    result = run_probe(stack, "hooks.banner-enabled")
    assert result.status == "FAIL"
    assert "no demo banner" in result.detail


def test_clean_amounts():
    assert run_probe(clean_stack(), "amounts.node-values").status == "PASS"


def test_on_screen_amount_node_never_supplied_fails():
    stack = clean_stack()
    stack.node_documents[("wwaaa-client-app", "/agent/v1/balances")]["balances"][0]["live_display"] = "1.000000 KNC"
    result = run_probe(stack, "amounts.node-values")
    assert result.status == "FAIL"
    assert "wwaaa-client-app" in result.detail and "400.000000 KNC" in result.detail and "1.000000 KNC" in result.detail


def test_amount_pointer_missing_fails():
    stack = clean_stack()
    stack.node_documents[("openstay-host-app", "/agent/v1/balances")] = {"balances": []}
    result = run_probe(stack, "amounts.node-values")
    assert result.status == "FAIL"
    assert "openstay-host-app" in result.detail and "/balances/0/live_display" in result.detail


def test_visible_text_differs_from_marker_fails():
    stack = clean_stack()
    stack.page(
        "nomad-client-app",
        "/",
        '<span data-wwaa-amount="400.000000" data-wwaa-node-route="GET /agent/v1/balances" '
        'data-wwaa-node-pointer="/balances/0/live_display">999.000000</span>',
    )
    result = run_probe(stack, "amounts.node-values")
    assert result.status == "FAIL"
    assert "999.000000" in result.detail and "nomad-client-app" in result.detail


def test_amount_route_must_exist_in_snapshot():
    stack = clean_stack()
    stack.page(
        "wwaaa-client-app",
        "/",
        '<span data-wwaa-amount="400.000000" data-wwaa-node-route="GET /agent/v1/not-a-route" '
        'data-wwaa-node-pointer="/balances/0/live_display">400.000000</span>',
    )
    result = run_probe(stack, "amounts.node-values")
    assert result.status == "FAIL"
    assert "/agent/v1/not-a-route" in result.detail and "snapshot" in result.detail


def test_amount_pointer_must_name_display_string():
    stack = clean_stack()
    stack.page(
        "wwaaa-client-app",
        "/",
        '<span data-wwaa-amount="400000000" data-wwaa-node-route="GET /agent/v1/balances" '
        'data-wwaa-node-pointer="/balances/0/live">400000000</span>',
    )
    result = run_probe(stack, "amounts.node-values")
    assert result.status == "FAIL"
    assert "<field>_display" in result.detail and "/balances/0/live" in result.detail


def test_get_prefixed_node_route_is_accepted():
    stack = clean_stack()
    stack.page(
        "turnover-oracle-app",
        "/",
        '<span data-wwaa-amount="400.000000 KNC" data-wwaa-node-route="GET /agent/v1/balances" '
        'data-wwaa-node-pointer="/balances/0/live_display">400.000000 KNC</span>',
    )
    result = run_probe(stack, "amounts.node-values")
    assert result.status == "PASS", result.detail


def test_plain_node_route_is_fetched_as_get():
    """A marker may still carry a path with no method.

    Apps emit ``GET /agent/v1/balances``. Older markers carry ``/agent/v1/balances``.
    Both are read with GET. The method word must not be sent as part of the path.
    """
    from tools.stack_probe.amounts import parse_node_route

    parsed, error = parse_node_route("/agent/v1/balances")
    assert error is None
    assert parsed == ("GET", "/agent/v1/balances")
    prefixed, prefixed_error = parse_node_route("GET /agent/v1/balances")
    assert prefixed_error is None
    assert prefixed == ("GET", "/agent/v1/balances")

    stack = clean_stack()
    stack.page(
        "turnover-oracle-app",
        "/",
        '<span data-wwaa-amount="400.000000 KNC" data-wwaa-node-route="/agent/v1/balances" '
        'data-wwaa-node-pointer="/balances/0/live_display">400.000000 KNC</span>',
    )
    seen = _record_exec(stack)
    result = run_probe(stack, "amounts.node-values")
    assert result.status == "PASS", result.detail
    fetches = [
        call["stdin"] for call in seen
        if str(call["stdin"].get("url") or "").endswith("/agent/v1/balances")
    ]
    assert fetches
    assert all(item.get("method") == "GET" for item in fetches)
    assert all("GET " not in item["url"] for item in fetches)


def test_real_turnover_oracle_rendered_amounts_pass():
    fixture_path = ROOT / "tests" / "boundary" / "stack" / "turnover_oracle_amounts.fixture.json"
    fixture = json.loads(fixture_path.read_text(encoding="utf-8"))
    assert fixture["source_app_commit"] == "eb2120fee4b4f774e692a2960f8146ece0818010"
    stack = clean_stack()
    stack.page("turnover-oracle-app", "/", fixture["html"])
    for route, document in fixture["documents"].items():
        stack.node_documents[("turnover-oracle-app", route)] = document
    result = run_probe(stack, "amounts.node-values")
    assert result.status == "PASS", result.detail
    assert "20 on-screen amounts" in result.detail


@pytest.mark.parametrize("route", [
    "get /agent/v1/balances",
    "POST /agent/v1/balances",
    "GET  /agent/v1/balances",
    " GET /agent/v1/balances",
    "GET /agent/v1/balances ",
    "GET /agent/v1/balances?account=maya",
    "GET /agent/v1/balances#total",
    "/agent/v1/balances?account=maya",
    "/agent/v1/balances#total",
])
def test_invalid_amount_route_syntax_fails(route):
    stack = clean_stack()
    stack.page(
        "turnover-oracle-app",
        "/",
        '<span data-wwaa-amount="400.000000 KNC" data-wwaa-node-route="%s" '
        'data-wwaa-node-pointer="/balances/0/live_display">400.000000 KNC</span>' % route,
    )
    result = run_probe(stack, "amounts.node-values")
    assert result.status == "FAIL"
    assert route in result.detail


def test_root_redirect_to_marked_page_is_followed():
    stack = clean_stack()
    port = stack.ports["openstay-host-app"]
    marker = (
        '<html><span data-wwaa-amount="400.000000 KNC" data-wwaa-node-route="GET /agent/v1/balances" '
        'data-wwaa-node-pointer="/balances/0/live_display">400.000000 KNC</span></html>'
    )
    stack.access.pages[port]["/"] = (303, {"location": "/listings", "content-type": "text/html"}, "")
    stack.page("openstay-host-app", "/listings", marker)
    result = run_probe(stack, "amounts.node-values")
    assert result.status == "PASS", result.detail
    assert "openstay-host-app" not in result.detail


def test_app_with_no_amounts_is_a_pass_note():
    stack = clean_stack()
    stack.page("nomad-client-app", "/", "<html><p>No balances yet.</p></html>")
    result = run_probe(stack, "amounts.node-values")
    assert result.status == "PASS", result.detail
    assert "nomad-client-app shows no amounts" in result.detail


def test_unmarked_amount_text_fails():
    stack = clean_stack()
    stack.page("nomad-client-app", "/", "<html><dd>7.000000 KNC</dd></html>")
    result = run_probe(stack, "amounts.node-values")
    assert result.status == "FAIL"
    assert "nomad-client-app" in result.detail and "/" in result.detail and "7.000000" in result.detail


def test_amount_crawl_http_error_is_not_run():
    stack = clean_stack()
    port = stack.ports["turnover-oracle-app"]
    stack.access.pages[port]["/"] = (503, {"content-type": "text/html"}, "unavailable")
    result = run_probe(stack, "amounts.node-values")
    assert result.status == "NOT_RUN"
    assert "turnover-oracle-app" in result.detail

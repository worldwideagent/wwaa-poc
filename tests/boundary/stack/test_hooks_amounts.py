# ruff: noqa: UP006, UP031, UP035, UP045
from __future__ import annotations

import json

import pytest

from tests.boundary.stack.fixtures import ROOT, _http, clean_stack, run_probe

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
    if name == "hooks.enabled-network":
        assert result.status == "NOT_RUN"
        assert "redteam-actor package not yet merged" in result.detail
    else:
        assert result.status == "PASS"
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


def test_real_turnover_oracle_rendered_amounts_pass():
    fixture_path = ROOT / "tests" / "boundary" / "stack" / "turnover_oracle_amounts.fixture.json"
    fixture = json.loads(fixture_path.read_text(encoding="utf-8"))
    assert fixture["source_app_commit"] == "5eaf072f0f6adf870fa410acdd6de806b2dcb14c"
    stack = clean_stack()
    stack.page("turnover-oracle-app", "/", fixture["html"])
    for route, document in fixture["documents"].items():
        stack.node_documents[("turnover-oracle-app", route)] = document
    result = run_probe(stack, "amounts.node-values")
    assert result.status == "PASS", result.detail
    assert "20 on-screen amounts" in result.detail


@pytest.mark.parametrize("route", [
    "/agent/v1/balances",
    "get /agent/v1/balances",
    "POST /agent/v1/balances",
    "GET  /agent/v1/balances",
    " GET /agent/v1/balances",
    "GET /agent/v1/balances ",
    "GET /agent/v1/balances?account=maya",
    "GET /agent/v1/balances#total",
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


def test_unmarked_current_style_page_is_not_run():
    stack = clean_stack()
    stack.page("turnover-oracle-app", "/", "<html><dd class='amount-value'>7.000000</dd></html>")
    result = run_probe(stack, "amounts.node-values")
    assert result.status == "NOT_RUN"
    assert "turnover-oracle-app" in result.detail and "data-wwaa-amount" in result.detail

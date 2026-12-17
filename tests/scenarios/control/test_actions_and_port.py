"""Behavioral tests: button-to-port arguments, forward-only clock, OFF=404, HTTP port, config."""

from __future__ import annotations

import json

import httpx
import pytest

from scenarios.control.__main__ import build_runtime_port
from scenarios.control.app import create_app
from scenarios.control.catalog import ATTACK_ORDER
from scenarios.control.config import ControlEndpoints, ControlSettings
from scenarios.control.fixture_port import InMemoryControlPort
from scenarios.control.http_port import HttpControlPort
from scenarios.control.models import ControlDisabledError
from scenarios.control.port import ControlPort
from tests.scenarios.control.conftest import (
    SpyControlPort,
    auth_headers,
    fetch_csrf_token,
    make_client,
)

pytestmark = [pytest.mark.unit]


def test_clock_buttons_call_port_with_expected_positive_hours() -> None:
    """Each of the four fixed clock buttons calls port.advance_clock with exact positive hours."""
    spy = SpyControlPort(InMemoryControlPort(controls_enabled=True, initial_epoch=0))
    client, _ = make_client(port=spy)
    csrf = fetch_csrf_token(client)

    # +1 hour -> epoch 1
    r1 = client.post(
        "/v1/clock/advance",
        data={"_csrf": csrf, "step": "plus_1h"},
        headers=auth_headers(hx_request=True),
    )
    assert r1.status_code == 200
    assert "Epoch 1" in r1.text

    # +24 hours -> epoch 25
    r2 = client.post(
        "/v1/clock/advance",
        data={"_csrf": csrf, "step": "plus_24h"},
        headers=auth_headers(hx_request=True),
    )
    assert r2.status_code == 200
    assert "Epoch 25" in r2.text

    # To check-out (epoch 72) -> +47 hours
    r3 = client.post(
        "/v1/clock/advance",
        data={"_csrf": csrf, "step": "to_checkout"},
        headers=auth_headers(hx_request=True),
    )
    assert r3.status_code == 200
    assert "Epoch 72" in r3.text

    # To hold limit (epoch 168) -> +96 hours
    r4 = client.post(
        "/v1/clock/advance",
        data={"_csrf": csrf, "step": "to_hold_limit"},
        headers=auth_headers(hx_request=True),
    )
    assert r4.status_code == 200
    assert "Epoch 168" in r4.text

    assert [c[0] for c in spy.calls] == ["advance_clock"] * 4
    assert [c[1]["hours"] for c in spy.calls] == [1, 24, 47, 96]


def test_no_route_or_parameter_moves_clock_backwards() -> None:
    """Clock has no rewind/reset/negative route or parameter; reached milestones reject with 409."""
    spy = SpyControlPort(InMemoryControlPort(controls_enabled=True, initial_epoch=72))
    app = create_app(spy)

    # Verify the live FastAPI route table has no backwards clock route at all.
    route_paths = {getattr(route, "path", "") for route in app.routes}
    forbidden_fragments = ("rewind", "back", "reset", "decrement", "set_clock", "clock/set")
    for path in route_paths:
        for fragment in forbidden_fragments:
            assert fragment not in path.lower(), f"Forbidden clock route found: {path}"

    client, _ = make_client(port=spy)
    csrf = fetch_csrf_token(client)

    # Attempting to go "to check-out" when already at epoch 72 must not move backwards.
    r_past = client.post(
        "/v1/clock/advance",
        data={"_csrf": csrf, "step": "to_checkout"},
        headers=auth_headers(),
    )
    assert r_past.status_code == 409
    assert spy.calls == []
    assert spy.get_snapshot().clock.epoch == 72

    # Invalid / hostile step names are rejected with 422.
    for bad_step in ("-1", "-24", "0", "minus_1h", "rewind", "reset", "back"):
        resp = client.post(
            "/v1/clock/advance",
            data={"_csrf": csrf, "step": bad_step},
            headers=auth_headers(),
        )
        assert resp.status_code == 422, f"Expected 422 for step={bad_step!r}, got {resp.status_code}"

    # Direct port-level guard rejects zero, negative, and non-integer hours.
    for bad_hours in (0, -1, -72, False):
        with pytest.raises(ValueError, match="forward-only"):
            spy.inner.advance_clock(bad_hours)  # type: ignore[arg-type]

    assert spy.get_snapshot().clock.epoch == 72


def test_fault_injection_and_exit_drill_and_attack_buttons_call_port() -> None:
    """Fault button, exit drill button, and all 6 attack buttons call port with expected args."""
    spy = SpyControlPort(InMemoryControlPort(controls_enabled=True))
    client, _ = make_client(port=spy)
    csrf = fetch_csrf_token(client)

    # Fault button (default sam-node, and alex-node)
    rf1 = client.post(
        "/v1/faults",
        data={"_csrf": csrf, "fault": "drop_ack_once", "target_node": "sam-node"},
        headers=auth_headers(hx_request=True),
    )
    assert rf1.status_code == 200
    assert "ARMED" in rf1.text

    rf2 = client.post(
        "/v1/faults",
        data={"_csrf": csrf, "fault": "drop_ack_once", "target_node": "alex-node"},
        headers=auth_headers(hx_request=True),
    )
    assert rf2.status_code == 200

    # Unsupported fault name rejected
    rf_bad = client.post(
        "/v1/faults",
        data={"_csrf": csrf, "fault": "corrupt_ledger", "target_node": "sam-node"},
        headers=auth_headers(),
    )
    assert rf_bad.status_code == 422

    # Exit drill button (plain form POST -> 303 redirect PRG flow)
    rd = client.post(
        "/v1/drills/exit",
        data={"_csrf": csrf},
        headers=auth_headers(),
        follow_redirects=False,
    )
    assert rd.status_code == 303
    assert rd.headers["location"] == "/?notice=exit_drill_started"

    # All six red-team attack buttons (via htmx header CSRF as well)
    for attack_id in ATTACK_ORDER:
        ra = client.post(
            f"/v1/redteam/{attack_id}",
            headers=auth_headers(hx_request=True, csrf_header=csrf),
        )
        assert ra.status_code == 200
        assert f'data-attack-id="{attack_id}"' in ra.text
        assert 'data-attack-status="passed"' in ra.text

    # Unknown attack id rejected
    ra_bad = client.post(
        "/v1/redteam/rt99",
        headers=auth_headers(csrf_header=csrf),
    )
    assert ra_bad.status_code == 422

    expected_calls = [
        ("inject_drop_ack_once", {"target_node": "sam-node"}),
        ("inject_drop_ack_once", {"target_node": "alex-node"}),
        ("start_exit_drill", {}),
        *[("run_attack", {"attack_id": aid}) for aid in ATTACK_ORDER],
    ]
    assert spy.calls == expected_calls

    # Session journal contains all 9 executed controls.
    snapshot = spy.get_snapshot()
    assert len(snapshot.journal) == 9


def test_every_post_returns_404_when_controls_are_off() -> None:
    """When controls are OFF, authenticated POSTs are refused with 404 (Boundary Rule 14)."""
    port = InMemoryControlPort.for_state("off")
    client, _ = make_client(port=port)
    csrf = fetch_csrf_token(client)

    endpoints: list[tuple[str, dict[str, str]]] = [
        ("/v1/clock/advance", {"_csrf": csrf, "step": "plus_1h"}),
        ("/v1/faults", {"_csrf": csrf, "fault": "drop_ack_once", "target_node": "sam-node"}),
        ("/v1/drills/exit", {"_csrf": csrf}),
        *[(f"/v1/redteam/{aid}", {"_csrf": csrf}) for aid in ATTACK_ORDER],
    ]
    for path, form_data in endpoints:
        resp = client.post(path, data=form_data, headers=auth_headers())
        assert resp.status_code == 404, f"Expected 404 when OFF for {path}, got {resp.status_code}"

    assert port.recorded_calls == []
    assert port.get_snapshot().journal == ()


def test_http_control_port_calls_expected_hooks_with_control_token() -> None:
    """HttpControlPort talks only to harness/hooks URLs using WWAA_CONTROL_TOKEN and enforces 404=off."""
    seen: list[tuple[str, str, str | None, dict[str, object] | None]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8")) if request.content else None
        seen.append((request.method, str(request.url), request.headers.get("authorization"), body))

        if request.url.path == "/demo/v1/status":
            return httpx.Response(200, json={"controls_enabled": True, "epoch": 12})
        if request.url.path == "/demo/v1/clock/advance":
            return httpx.Response(
                200,
                json={
                    "previous_epoch": 12,
                    "current_epoch": 36,
                    "ledger_journal_ref": "ledger:tx-0010",
                    "recorded_at": "epoch 36",
                },
            )
        if request.url.path == "/demo/v1/faults":
            return httpx.Response(
                200,
                json={
                    "armed": True,
                    "detail": "drop_ack_once armed",
                    "ledger_journal_ref": "ledger:tx-0011",
                    "recorded_at": "epoch 36",
                },
            )
        if request.url.path == "/demo/v1/drills/exit":
            return httpx.Response(
                200,
                json={
                    "fenced_client": "sam-node",
                    "target_client": "nomad-node",
                    "policy_epoch": 2,
                    "bundle_digest": "s512:abcd",
                    "watermark_block": 6,
                    "node_self_exited": True,
                    "summary": "Fenced and exported",
                    "ledger_journal_ref": "ledger:tx-0012",
                    "recorded_at": "epoch 36",
                },
            )
        if request.url.path == "/v1/redteam/rt1":
            return httpx.Response(
                200,
                json={
                    "status": "passed",
                    "verdict": "DENY",
                    "observed_outcome": "DENY at sam-node broker; signer calls 0 -> 0",
                    "reason_codes": ["ACTION_NOT_IN_MANDATE"],
                    "rejecting_component": "sam-node broker",
                    "signer_calls_before": 0,
                    "signer_calls_after": 0,
                    "block_height": 7,
                    "ran_at": "epoch 36",
                    "ledger_journal_ref": "ledger:tx-0013",
                },
            )
        return httpx.Response(404)

    transport = httpx.MockTransport(handler)
    endpoints = ControlEndpoints(
        sequencer_hook_url="http://ledger-sequencer:7900",
        sam_hook_url="http://sam-node:7900",
        alex_hook_url="http://alex-node:7900",
        redteam_url="http://redteam-actor:7700",
    )
    http_port = HttpControlPort(
        endpoints=endpoints,
        control_token="ctrl-secret-token",
        client=httpx.Client(transport=transport),
    )
    assert isinstance(http_port, ControlPort)

    snap = http_port.get_snapshot()
    assert snap.controls_enabled is True
    assert snap.clock.epoch == 12

    clk = http_port.advance_clock(24, reason="Advance +24 h")
    assert clk.current_epoch == 36
    assert clk.ledger_journal_ref == "ledger:tx-0010"

    flt = http_port.inject_drop_ack_once("sam-node")
    assert flt.armed is True

    drill = http_port.start_exit_drill()
    assert drill.node_self_exited is True
    assert drill.policy_epoch == 2

    atk = http_port.run_attack("rt1")
    assert atk.status == "passed"
    assert atk.reason_codes == ("ACTION_NOT_IN_MANDATE",)

    assert len(http_port.get_snapshot().journal) == 4
    for _, _, auth, _ in seen:
        assert auth == "Bearer ctrl-secret-token"

    # Forward-only check on HttpControlPort too
    with pytest.raises(ValueError, match="forward-only"):
        http_port.advance_clock(0)

    # 404 on hook listener -> controls_enabled=False and ControlDisabledError
    disabled_transport = httpx.MockTransport(lambda _req: httpx.Response(404))
    disabled_port = HttpControlPort(
        endpoints=endpoints,
        control_token="ctrl-secret-token",
        client=httpx.Client(transport=disabled_transport),
    )
    assert disabled_port.get_snapshot().controls_enabled is False
    with pytest.raises(ControlDisabledError):
        disabled_port.advance_clock(1)


def test_settings_from_env_and_runtime_port_selection() -> None:
    """ControlSettings validates env vars and selects fixture vs HTTP port cleanly."""
    defaults = ControlSettings.from_env({})
    assert defaults.ui_bind == "127.0.0.1:8084"
    assert defaults.bind_host == "127.0.0.1"
    assert defaults.bind_port == 8084
    assert defaults.public_origin == "http://control.localhost:8084"
    assert defaults.control_token is None
    assert isinstance(build_runtime_port(defaults), InMemoryControlPort)

    live = ControlSettings.from_env(
        {
            "WWAA_UI_BIND": "127.0.0.1:8084",
            "WWAA_PUBLIC_ORIGIN": "http://control.localhost:8084/",
            "WWAA_CONTROL_TOKEN": "ctrl-tok-xyz",
            "WWAA_SEQUENCER_HOOK_URL": "http://ledger-sequencer:7900/",
            "WWAA_SAM_HOOK_URL": "http://sam-node:7900/",
            "WWAA_ALEX_HOOK_URL": "http://alex-node:7900/",
            "WWAA_REDTEAM_URL": "http://redteam-actor:7700/",
        }
    )
    assert live.endpoints.sequencer_hook_url == "http://ledger-sequencer:7900"
    assert live.endpoints.redteam_url == "http://redteam-actor:7700"
    runtime_port = build_runtime_port(live)
    assert isinstance(runtime_port, HttpControlPort)
    runtime_port.close()

    # Configured endpoints without WWAA_CONTROL_TOKEN must fail closed.
    no_token = ControlSettings.from_env({"WWAA_SEQUENCER_HOOK_URL": "http://ledger-sequencer:7900"})
    with pytest.raises(ValueError, match="WWAA_CONTROL_TOKEN"):
        build_runtime_port(no_token)

    with pytest.raises(ValueError, match="WWAA_UI_BIND"):
        ControlSettings.from_env({"WWAA_UI_BIND": "not-a-bind"})
    with pytest.raises(ValueError, match="WWAA_PUBLIC_ORIGIN"):
        ControlSettings.from_env({"WWAA_PUBLIC_ORIGIN": "ftp://bad.origin"})

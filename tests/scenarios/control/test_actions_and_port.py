"""Behavioral tests: button-to-port arguments, forward-only clock, OFF=404, HTTP port, config."""

from __future__ import annotations

import json
import logging
import re
from dataclasses import dataclass

import httpx
import pytest

from scenarios.control.__main__ import build_runtime_port
from scenarios.control.app import create_app
from scenarios.control.catalog import ATTACK_ORDER
from scenarios.control.config import ControlEndpoints, ControlSettings
from scenarios.control.fixture_port import InMemoryControlPort
from scenarios.control.http_port import HttpControlPort
from scenarios.control.models import ControlDisabledError, ControlPortError
from scenarios.control.port import ControlPort
from tests.scenarios.control.conftest import (
    SpyControlPort,
    auth_headers,
    fetch_csrf_token,
    make_client,
)

pytestmark = [pytest.mark.unit]

# The app-test image does not mount protocol/schemas. This transport encodes the
# committed snapshots instead:
#   hooks_sequencer.v1 — POST /demo/v1/clock/advance, GET /demo/v1/log
#   hooks_node.v1 — POST /demo/v1/faults, GET /demo/v1/log
# Neither file has GET /demo/v1/status or POST /demo/v1/drills/exit.
# A POST without a valid Idempotency-Key answers 400. 401 and 404 are
# application/problem+json ServiceProblemDetail, as the snapshots declare.
_IDEMPOTENCY_KEY_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
_CLOCK_FIELDS = frozenset(
    {"recorded_seq", "previous_epoch", "new_epoch", "hours_advanced", "tx_id", "checkpoint_seq"}
)
_FAULT_FIELDS = frozenset({"recorded_seq", "node_id", "fault", "active", "recorded_epoch"})
_SEQUENCER_ROUTES = frozenset({("GET", "/demo/v1/log"), ("POST", "/demo/v1/clock/advance")})
_NODE_ROUTES = frozenset({("GET", "/demo/v1/log"), ("POST", "/demo/v1/faults")})
_HOOK_TOKEN = "ctrl-secret-token"


@dataclass(frozen=True)
class _HookCall:
    method: str
    host: str
    path: str
    idempotency_key: str | None
    authorization: str | None
    body: object


def _problem(status: int, code: str, title: str, detail: str) -> httpx.Response:
    return httpx.Response(
        status,
        json={"type": "about:blank", "title": title, "status": status, "detail": detail, "code": code},
        headers={"content-type": "application/problem+json"},
    )


def _assert_problem(response: httpx.Response, status: int, code: str) -> None:
    assert response.status_code == status
    assert "application/problem+json" in response.headers["content-type"]
    body = response.json()
    for field in ("type", "title", "status", "detail", "code"):
        assert field in body
    assert body["status"] == status
    assert body["code"] == code


def _bearer_ok(request: httpx.Request, token: str) -> bool:
    header = request.headers.get("Authorization") or ""
    scheme, _, value = header.partition(" ")
    return scheme.lower() == "bearer" and value == token


class FrozenHooksTransport:
    """Stand-in listeners whose routes and fields are the frozen hooks snapshots."""

    def __init__(
        self,
        *,
        enabled: bool = True,
        token: str = _HOOK_TOKEN,
        log_entries: list[dict[str, object]] | None = None,
        log_body: dict[str, object] | None = None,
        clock_body: dict[str, object] | None = None,
        fault_body: dict[str, object] | None = None,
    ) -> None:
        self.enabled = enabled
        self.token = token
        self.log_entries = [] if log_entries is None else list(log_entries)
        self.log_body = log_body
        self.clock_body = clock_body
        self.fault_body = fault_body
        self.seen: list[_HookCall] = []
        self.transport = httpx.MockTransport(self.handle)

    def handle(self, request: httpx.Request) -> httpx.Response:
        host = request.url.host
        path = request.url.path
        method = request.method.upper()
        payload: object = None
        if request.content:
            try:
                payload = json.loads(request.content.decode("utf-8"))
            except json.JSONDecodeError:
                payload = None
        self.seen.append(
            _HookCall(
                method=method,
                host=host,
                path=path,
                idempotency_key=request.headers.get("Idempotency-Key"),
                authorization=request.headers.get("Authorization"),
                body=payload,
            )
        )
        if host == "redteam-actor":
            return self._redteam(path)
        if not self.enabled:
            return _problem(404, "NOT_FOUND", "Not Found", "demo hooks listener has no routes")
        if host == "ledger-sequencer":
            known = _SEQUENCER_ROUTES
        elif host in {"sam-node", "alex-node"}:
            known = _NODE_ROUTES
        else:
            return _problem(404, "NOT_FOUND", "Not Found", "unknown hooks host")
        if (method, path) not in known:
            return _problem(404, "NOT_FOUND", "Not Found", f"no demo hook route {method} {path}")
        if not _bearer_ok(request, self.token):
            return _problem(401, "TOKEN_INVALID", "Token Invalid", "demo hooks bearer token is not recognised")
        if method == "POST":
            key = request.headers.get("Idempotency-Key")
            if key is None or _IDEMPOTENCY_KEY_RE.fullmatch(key) is None:
                return _problem(400, "SCHEMA_INVALID", "Schema Invalid", "Idempotency-Key header is required")
            if path == "/demo/v1/clock/advance":
                return self._clock(payload)
            if path == "/demo/v1/faults":
                return self._fault(host, payload)
        if method == "GET" and path == "/demo/v1/log":
            body = self.log_body
            if body is None:
                body = {"service_id": host, "entries": self.log_entries}
            return httpx.Response(200, json=body)
        return _problem(404, "NOT_FOUND", "Not Found", path)

    def _clock(self, payload: object) -> httpx.Response:
        if not isinstance(payload, dict):
            return _problem(400, "SCHEMA_INVALID", "Schema Invalid", "clock body must be an object")
        hours = payload.get("hours")
        if isinstance(hours, bool) or not isinstance(hours, int) or not 1 <= hours <= 8760:
            return _problem(400, "SCHEMA_INVALID", "Schema Invalid", "hours must be an integer from 1 to 8760")
        if not set(payload) <= {"hours", "reason"}:
            return _problem(400, "SCHEMA_INVALID", "Schema Invalid", "unknown clock field")
        if self.clock_body is not None:
            return httpx.Response(200, json=self.clock_body)
        previous = 0
        for entry in self.log_entries:
            if entry.get("hook_kind") == "clock_advance":
                previous = int(str(entry["recorded_epoch"]))
        new_epoch = previous + hours
        seq = str(len(self.log_entries) + 1)
        self.log_entries.append(
            {
                "seq": seq,
                "hook_kind": "clock_advance",
                "active": True,
                "hours": hours,
                "recorded_epoch": str(new_epoch),
            }
        )
        return httpx.Response(
            200,
            json={
                "recorded_seq": seq,
                "previous_epoch": str(previous),
                "new_epoch": str(new_epoch),
                "hours_advanced": hours,
                "tx_id": f"tx-clock-{seq}",
                "checkpoint_seq": seq,
            },
        )

    def _fault(self, host: str, payload: object) -> httpx.Response:
        if payload != {"fault": "drop_ack_once", "active": True}:
            return _problem(
                400,
                "SCHEMA_INVALID",
                "Schema Invalid",
                "fault body must be drop_ack_once with active true",
            )
        if self.fault_body is not None:
            return httpx.Response(200, json=self.fault_body)
        seq = str(len(self.log_entries) + 1)
        return httpx.Response(
            200,
            json={
                "recorded_seq": seq,
                "node_id": host,
                "fault": "drop_ack_once",
                "active": True,
                "recorded_epoch": "36",
            },
        )

    def _redteam(self, path: str) -> httpx.Response:
        if not path.startswith("/v1/redteam/"):
            return _problem(404, "NOT_FOUND", "Not Found", "unknown redteam route")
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


def _hook_endpoints() -> ControlEndpoints:
    return ControlEndpoints(
        sequencer_hook_url="http://ledger-sequencer:7900",
        sam_hook_url="http://sam-node:7900",
        alex_hook_url="http://alex-node:7900",
        redteam_url="http://redteam-actor:7700",
    )


def _auth_headers(token: str = _HOOK_TOKEN, *, idempotency_key: str | None = None) -> dict[str, str]:
    headers = {"Authorization": f"Bearer {token}"}
    if idempotency_key is not None:
        headers["Idempotency-Key"] = idempotency_key
    return headers


def test_clock_buttons_call_port_with_expected_positive_hours() -> None:
    """Each fixed clock button calls port.advance_clock with exact positive hours."""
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

    r5 = client.post(
        "/v1/clock/advance",
        data={"_csrf": csrf, "step": "plus_8h", "basis_epoch": "168"},
        headers=auth_headers(hx_request=True),
    )
    assert r5.status_code == 200
    assert "Epoch 176" in r5.text
    r6 = client.post(
        "/v1/clock/advance",
        data={"_csrf": csrf, "step": "plus_48h", "basis_epoch": "176"},
        headers=auth_headers(hx_request=True),
    )
    assert r6.status_code == 200
    assert "Epoch 224" in r6.text
    assert [c[0] for c in spy.calls] == ["advance_clock"] * 6
    assert [c[1]["hours"] for c in spy.calls] == [1, 24, 47, 96, 8, 48]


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


def test_frozen_hooks_transport_matches_committed_snapshots() -> None:
    """The mock answers like hooks_node.v1 and hooks_sequencer.v1, not the old stand-in."""
    hooks = FrozenHooksTransport(enabled=True)
    with httpx.Client(transport=hooks.transport) as client:
        missing_key = client.post(
            "http://ledger-sequencer:7900/demo/v1/clock/advance",
            headers=_auth_headers(),
            json={"hours": 1},
        )
        _assert_problem(missing_key, 400, "SCHEMA_INVALID")

        bad_key = client.post(
            "http://ledger-sequencer:7900/demo/v1/clock/advance",
            headers=_auth_headers(idempotency_key="a" * 129),
            json={"hours": 1},
        )
        _assert_problem(bad_key, 400, "SCHEMA_INVALID")

        status = client.get("http://ledger-sequencer:7900/demo/v1/status", headers=_auth_headers())
        _assert_problem(status, 404, "NOT_FOUND")

        drill = client.post(
            "http://sam-node:7900/demo/v1/drills/exit",
            headers=_auth_headers(idempotency_key="direct-key-1"),
            json={"action": "fence_and_export"},
        )
        _assert_problem(drill, 404, "NOT_FOUND")

        denied = client.get(
            "http://ledger-sequencer:7900/demo/v1/log",
            headers=_auth_headers("wrong-token"),
        )
        _assert_problem(denied, 401, "TOKEN_INVALID")

        clock = client.post(
            "http://ledger-sequencer:7900/demo/v1/clock/advance",
            headers=_auth_headers(idempotency_key="direct-key-1"),
            json={"hours": 24},
        )
        assert clock.status_code == 200
        clock_body = clock.json()
        assert set(clock_body) == _CLOCK_FIELDS
        assert clock_body["previous_epoch"] == "0"
        assert clock_body["new_epoch"] == "24"
        assert clock_body["tx_id"] == "tx-clock-1"
        assert clock_body["checkpoint_seq"] == "1"
        assert isinstance(clock_body["previous_epoch"], str)
        assert isinstance(clock_body["new_epoch"], str)
        assert "current_epoch" not in clock_body
        assert "ledger_journal_ref" not in clock_body

        fault = client.post(
            "http://sam-node:7900/demo/v1/faults",
            headers=_auth_headers(idempotency_key="direct-key-2"),
            json={"fault": "drop_ack_once", "active": True},
        )
        assert fault.status_code == 200
        fault_body = fault.json()
        assert set(fault_body) == _FAULT_FIELDS
        assert fault_body["node_id"] == "sam-node"
        assert fault_body["fault"] == "drop_ack_once"
        assert fault_body["active"] is True
        assert isinstance(fault_body["recorded_seq"], str)
        assert isinstance(fault_body["recorded_epoch"], str)
        assert "armed" not in fault_body
        assert "detail" not in fault_body

        log = client.get("http://ledger-sequencer:7900/demo/v1/log", headers=_auth_headers())
        assert log.status_code == 200
        assert set(log.json()) >= {"service_id", "entries"}
        assert log.json()["entries"][-1]["hook_kind"] == "clock_advance"
        assert log.json()["entries"][-1]["recorded_epoch"] == "24"

    off = FrozenHooksTransport(enabled=False)
    with httpx.Client(transport=off.transport) as client:
        gone = client.get("http://ledger-sequencer:7900/demo/v1/log", headers=_auth_headers())
        _assert_problem(gone, 404, "NOT_FOUND")


def test_http_control_port_reads_the_frozen_hook_fields() -> None:
    """HttpControlPort uses /demo/v1/log, the real response fields, and an Idempotency-Key."""
    hooks = FrozenHooksTransport(
        enabled=True,
        log_entries=[
            {"seq": "1", "hook_kind": "clock_advance", "recorded_epoch": "48", "active": True, "hours": 48},
            {"seq": "2", "hook_kind": "pause_status_follower", "recorded_epoch": "90", "active": True},
            {"seq": "3", "hook_kind": "clock_advance", "recorded_epoch": "72", "active": True, "hours": 24},
        ],
        fault_body={
            "recorded_seq": "8",
            "node_id": "sam-node",
            "fault": "drop_ack_once",
            "active": False,
            "recorded_epoch": "72",
        },
    )
    with httpx.Client(transport=hooks.transport) as client:
        port = HttpControlPort(
            endpoints=_hook_endpoints(),
            control_token=_HOOK_TOKEN,
            client=client,
        )
        assert isinstance(port, ControlPort)

        snap = port.get_snapshot()
        assert snap.controls_enabled is True
        assert snap.clock.epoch == 72

        clock_calls_before = [call for call in hooks.seen if call.path == "/demo/v1/clock/advance"]
        with pytest.raises(ValueError, match="forward-only"):
            port.advance_clock(0)
        clock_calls_after = [call for call in hooks.seen if call.path == "/demo/v1/clock/advance"]
        assert clock_calls_after == clock_calls_before

        advanced = port.advance_clock(24, reason="Advance +24 h")
        assert advanced.previous_epoch == 72
        assert advanced.current_epoch == 96
        assert advanced.advanced_hours == 24
        assert advanced.ledger_journal_ref == "Ledger block #4"
        assert advanced.recorded_at == "epoch 96"
        assert "ledger:clock_advance" not in advanced.ledger_journal_ref
        assert "checkpoint_seq=" not in advanced.ledger_journal_ref

        fresh = HttpControlPort(
            endpoints=_hook_endpoints(),
            control_token=_HOOK_TOKEN,
            client=client,
        )
        assert fresh.get_snapshot().controls_enabled is True
        assert fresh.get_snapshot().clock.epoch == 96

        fault = port.inject_drop_ack_once("sam-node")
        assert fault.armed is False
        assert fault.target_node == "sam-node"
        assert fault.fault == "drop_ack_once"
        assert fault.ledger_journal_ref == "sam-node recorded_seq=8"
        assert fault.recorded_at == "epoch 72"
        assert "ledger:fault_hook" not in fault.ledger_journal_ref

        with pytest.raises(ControlPortError) as caught:
            port.start_exit_drill()
        assert str(caught.value) == "exit drill hook not available"
        assert not isinstance(caught.value, ControlDisabledError)

        attack = port.run_attack("rt1")
        assert attack.status == "passed"
        assert attack.reason_codes == ("ACTION_NOT_IN_MANDATE",)

        journal = port.get_snapshot().journal
        assert len(journal) == 3
        assert journal[0].ledger_journal_ref == "Ledger block #4"
        assert journal[0].ledger_tx_id == "tx-clock-4"
        assert journal[1].ledger_tx_id is None

    assert all(call.path != "/demo/v1/status" for call in hooks.seen)
    assert any(call.method == "GET" and call.path == "/demo/v1/log" for call in hooks.seen)
    clock_calls = [call for call in hooks.seen if call.path == "/demo/v1/clock/advance"]
    assert len(clock_calls) == 1
    assert clock_calls[0].body == {"hours": 24, "reason": "Advance +24 h"}
    # The snapshot read above is epoch 72, and this call names no step.
    assert clock_calls[0].idempotency_key == "ctrl-clock-72-h24"
    assert clock_calls[0].authorization == f"Bearer {_HOOK_TOKEN}"
    fault_calls = [call for call in hooks.seen if call.path == "/demo/v1/faults"]
    assert len(fault_calls) == 1
    assert fault_calls[0].body == {"fault": "drop_ack_once", "active": True}
    assert _IDEMPOTENCY_KEY_RE.fullmatch(fault_calls[0].idempotency_key or "")
    assert fault_calls[0].authorization == f"Bearer {_HOOK_TOKEN}"


def test_clock_journal_ref_is_the_tx_id_when_checkpoint_seq_is_null() -> None:
    """A null checkpoint_seq is shown as the tx id alone, never an invented ledger ref."""
    hooks = FrozenHooksTransport(
        clock_body={
            "recorded_seq": "1",
            "previous_epoch": "10",
            "new_epoch": "11",
            "hours_advanced": 1,
            "tx_id": "tx-only",
            "checkpoint_seq": None,
        }
    )
    with httpx.Client(transport=hooks.transport) as client:
        port = HttpControlPort(endpoints=_hook_endpoints(), control_token=_HOOK_TOKEN, client=client)
        result = port.advance_clock(1, reason="one hour")
    assert result.previous_epoch == 10
    assert result.current_epoch == 11
    assert result.ledger_journal_ref == "tx-only"
    assert "ledger:clock_advance" not in result.ledger_journal_ref


def test_clock_response_without_tx_id_is_refused() -> None:
    """A clock response that omits tx_id is an error, not a made-up journal reference."""
    hooks = FrozenHooksTransport(
        clock_body={
            "recorded_seq": "1",
            "previous_epoch": "0",
            "new_epoch": "1",
            "hours_advanced": 1,
        }
    )
    with httpx.Client(transport=hooks.transport) as client:
        port = HttpControlPort(endpoints=_hook_endpoints(), control_token=_HOOK_TOKEN, client=client)
        with pytest.raises(ControlPortError, match="tx_id"):
            port.advance_clock(1)


def test_empty_hook_log_means_controls_on_at_epoch_zero() -> None:
    """A 200 log with no clock_advance entry is controls on at epoch 0, not off."""
    hooks = FrozenHooksTransport(enabled=True, log_entries=[])
    with httpx.Client(transport=hooks.transport) as client:
        port = HttpControlPort(endpoints=_hook_endpoints(), control_token=_HOOK_TOKEN, client=client)
        snap = port.get_snapshot()
    assert snap.controls_enabled is True
    assert snap.clock.epoch == 0
    assert any(call.path == "/demo/v1/log" for call in hooks.seen)
    assert all(call.path != "/demo/v1/status" for call in hooks.seen)


def test_hook_log_missing_entries_is_an_error() -> None:
    """A 200 log without entries is a bad payload, not a silent epoch of 0."""
    hooks = FrozenHooksTransport(log_body={"service_id": "ledger-sequencer"})
    with httpx.Client(transport=hooks.transport) as client:
        port = HttpControlPort(endpoints=_hook_endpoints(), control_token=_HOOK_TOKEN, client=client)
        with pytest.raises(ControlPortError, match="entries"):
            port.get_snapshot()


def test_rejected_control_token_is_not_reported_as_controls_off() -> None:
    """401 on the sequencer log raises 'control token rejected' (snapshot 401, not 404)."""
    hooks = FrozenHooksTransport(enabled=True, log_entries=[])
    with httpx.Client(transport=hooks.transport) as client:
        port = HttpControlPort(endpoints=_hook_endpoints(), control_token="wrong-token", client=client)
        with pytest.raises(ControlPortError) as caught:
            port.get_snapshot()
    assert str(caught.value) == "control token rejected"
    assert not isinstance(caught.value, ControlDisabledError)
    assert any(call.path == "/demo/v1/log" and call.method == "GET" for call in hooks.seen)


def test_unmounted_hooks_listener_is_controls_off() -> None:
    """404 on GET /demo/v1/log means the listener mounted no routes (snapshot 404)."""
    hooks = FrozenHooksTransport(enabled=False)
    with httpx.Client(transport=hooks.transport) as client:
        port = HttpControlPort(endpoints=_hook_endpoints(), control_token=_HOOK_TOKEN, client=client)
        snap = port.get_snapshot()
        assert snap.controls_enabled is False
        assert snap.clock.epoch == 0
        with pytest.raises(ControlDisabledError, match="OFF"):
            port.advance_clock(1)
    assert any(call.method == "GET" and call.path == "/demo/v1/log" for call in hooks.seen)
    assert any(call.method == "POST" and call.path == "/demo/v1/clock/advance" for call in hooks.seen)
    assert all(call.path != "/demo/v1/status" for call in hooks.seen)


def test_http_control_port_accepts_an_injected_transport() -> None:
    """A caller can pass a transport so real hooks apps can be mounted over ASGI."""
    hooks = FrozenHooksTransport(enabled=True, log_entries=[])
    port = HttpControlPort(
        endpoints=_hook_endpoints(),
        control_token=_HOOK_TOKEN,
        transport=hooks.transport,
    )
    try:
        snap = port.get_snapshot()
    finally:
        port.close()
    assert snap.controls_enabled is True
    assert snap.clock.epoch == 0


def test_http_control_port_refuses_client_and_transport_together() -> None:
    """client and transport are alternative injections, not a combined stack."""
    hooks = FrozenHooksTransport()
    with httpx.Client(transport=hooks.transport) as client:
        with pytest.raises(ValueError, match="not both"):
            HttpControlPort(
                endpoints=_hook_endpoints(),
                control_token=_HOOK_TOKEN,
                client=client,
                transport=hooks.transport,
            )


def test_empty_control_token_constructs_nothing() -> None:
    """HttpControlPort itself still refuses an empty token; the runner selects the off port."""
    with pytest.raises(ValueError, match="WWAA_CONTROL_TOKEN"):
        HttpControlPort(endpoints=_hook_endpoints(), control_token="")


def test_settings_from_env_and_runtime_port_selection(caplog: pytest.LogCaptureFixture) -> None:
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

    # Hook URLs with an empty token stay up on the off port and say why.
    no_token = ControlSettings.from_env({"WWAA_SEQUENCER_HOOK_URL": "http://ledger-sequencer:7900"})
    with caplog.at_level(logging.WARNING):
        runtime_off = build_runtime_port(no_token)
    assert isinstance(runtime_off, InMemoryControlPort)
    assert runtime_off.get_snapshot().controls_enabled is False
    assert "WWAA_CONTROL_TOKEN" in caplog.text
    assert "empty" in caplog.text
    assert "off" in caplog.text
    off_page, _ = make_client(port=runtime_off)
    rendered = off_page.get("/")
    assert rendered.status_code == 200
    assert "DEMO CONTROLS: OFF" in rendered.text
    assert "Demo controls disabled" in rendered.text

    blank_token = ControlSettings.from_env(
        {
            "WWAA_SEQUENCER_HOOK_URL": "http://ledger-sequencer:7900",
            "WWAA_CONTROL_TOKEN": "   ",
        }
    )
    assert blank_token.control_token is None
    assert build_runtime_port(blank_token).get_snapshot().controls_enabled is False

    with pytest.raises(ValueError, match="WWAA_UI_BIND"):
        ControlSettings.from_env({"WWAA_UI_BIND": "not-a-bind"})
    with pytest.raises(ValueError, match="WWAA_PUBLIC_ORIGIN"):
        ControlSettings.from_env({"WWAA_PUBLIC_ORIGIN": "ftp://bad.origin"})


def test_control_page_disables_htmx_indicator_styles() -> None:
    """style-src 'self' forbids the inline style htmx would inject for its indicator."""
    client, _ = make_client("on")
    page = client.get("/")
    assert page.status_code == 200
    assert (
        "<meta name=\"htmx-config\" content="
        "'{\"allowEval\":false,\"allowScriptTags\":false,\"historyCacheSize\":0,"
        "\"includeIndicatorStyles\":false}'>"
    ) in page.text


def test_act1_control_page_strings_stay_exact() -> None:
    """Act 1 matches these strings. They stay byte-for-byte on the control page."""
    port = InMemoryControlPort(controls_enabled=True, initial_epoch=0)
    client, _ = make_client(port=port)
    page = client.get("/")
    assert "DEMO CONTROLS: ON" in page.text
    assert "Drop next acknowledgement once" in page.text
    assert "Target node" in page.text
    assert "To check-out (epoch 72)" in page.text
    assert "+72 h to Act check-out" in page.text
    assert "+24 hours" in page.text

    csrf = fetch_csrf_token(client)
    armed = client.post(
        "/v1/faults",
        data={"_csrf": csrf, "fault": "drop_ack_once", "target_node": "sam-node"},
        headers=auth_headers(),
    )
    assert armed.status_code == 200
    assert "Armed one-shot acknowledgement drop" in armed.text

    to_checkout = client.post(
        "/v1/clock/advance",
        data={"_csrf": csrf, "step": "to_checkout"},
        headers=auth_headers(),
    )
    assert to_checkout.status_code == 200
    assert "Demo clock advanced forward" in to_checkout.text
    assert "Epoch 72" in to_checkout.text
    assert "+24 hours" in to_checkout.text
    assert (
        "+24 h (24 h after check-out). Next: the host releases the refundable hold. "
        "Nothing is returned automatically before the 168 h limit."
    ) in to_checkout.text

    to_96 = client.post(
        "/v1/clock/advance",
        data={"_csrf": csrf, "step": "plus_24h"},
        headers=auth_headers(),
    )
    assert to_96.status_code == 200
    assert "Demo clock advanced forward" in to_96.text
    assert "Epoch 96" in to_96.text

    off_client, _ = make_client("off")
    off_page = off_client.get("/")
    assert "DEMO CONTROLS: OFF" in off_page.text
    assert "Demo controls disabled" in off_page.text

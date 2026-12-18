"""Shared pytest helpers and spy ControlPort for scenarios/control tests."""

from __future__ import annotations

import re

from fastapi.testclient import TestClient

from scenarios.control.app import create_app
from scenarios.control.config import DEFAULT_PUBLIC_ORIGIN, ControlSettings
from scenarios.control.fixture_port import FixtureStateName, InMemoryControlPort
from scenarios.control.models import (
    AttackId,
    AttackResult,
    ClockAdvanceResult,
    ControlSnapshot,
    ExitDrillResult,
    FaultResult,
    FaultTarget,
)

CSRF_INPUT_RE = re.compile(r'name="_csrf"\s+value="([^"]+)"')


class SpyControlPort:
    """Thin wrapper around ``InMemoryControlPort`` that records every call and arguments."""

    def __init__(self, inner: InMemoryControlPort) -> None:
        self.inner = inner
        self.calls: list[tuple[str, dict[str, object]]] = []

    def get_snapshot(self) -> ControlSnapshot:
        return self.inner.get_snapshot()

    def advance_clock(
        self,
        hours: int,
        *,
        reason: str = "",
        step: str = "",
        basis_epoch: int | None = None,
    ) -> ClockAdvanceResult:
        self.calls.append(
            (
                "advance_clock",
                {
                    "hours": hours,
                    "reason": reason,
                    "step": step,
                    "basis_epoch": basis_epoch,
                },
            )
        )
        return self.inner.advance_clock(
            hours, reason=reason, step=step, basis_epoch=basis_epoch
        )

    def inject_drop_ack_once(self, target_node: FaultTarget = "sam-node") -> FaultResult:
        self.calls.append(("inject_drop_ack_once", {"target_node": target_node}))
        return self.inner.inject_drop_ack_once(target_node=target_node)

    def start_exit_drill(self) -> ExitDrillResult:
        self.calls.append(("start_exit_drill", {}))
        return self.inner.start_exit_drill()

    def run_attack(self, attack_id: AttackId) -> AttackResult:
        self.calls.append(("run_attack", {"attack_id": attack_id}))
        return self.inner.run_attack(attack_id)


def make_client(
    state: FixtureStateName = "on",
    *,
    port: InMemoryControlPort | SpyControlPort | None = None,
    settings: ControlSettings | None = None,
) -> tuple[TestClient, InMemoryControlPort | SpyControlPort]:
    """Create a FastAPI TestClient backed by a fixture or spy ControlPort."""
    resolved_port = port if port is not None else InMemoryControlPort.for_state(state)
    app = create_app(resolved_port, settings=settings or ControlSettings())
    return TestClient(app), resolved_port


def fetch_csrf_token(client: TestClient) -> str:
    """Load ``GET /`` to obtain the CSRF session cookie and form token."""
    resp = client.get("/")
    assert resp.status_code == 200
    match = CSRF_INPUT_RE.search(resp.text)
    assert match is not None, "Expected hidden _csrf input in control page HTML"
    return match.group(1)


def auth_headers(
    *,
    origin: str = DEFAULT_PUBLIC_ORIGIN,
    hx_request: bool = False,
    csrf_header: str | None = None,
) -> dict[str, str]:
    """Build standard browser Origin (and optional htmx/CSRF) headers for POSTs."""
    headers: dict[str, str] = {"Origin": origin}
    if hx_request:
        headers["HX-Request"] = "true"
    if csrf_header is not None:
        headers["X-CSRF-Token"] = csrf_header
    return headers

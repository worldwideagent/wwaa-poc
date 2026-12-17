"""Entry point for ``python -m scenarios.control``.

Reads ``WWAA_UI_BIND`` (default ``127.0.0.1:8084``), ``WWAA_PUBLIC_ORIGIN``,
``WWAA_CONTROL_TOKEN``, and the harness hook endpoints from the environment,
then serves the demo control page via uvicorn.

When hook endpoints are not configured (or ``WWAA_DEMO_MODE=1``), runs in
standalone demo mode backed by ``InMemoryControlPort``.
"""

from __future__ import annotations

import os
import sys

import uvicorn

from scenarios.control.app import create_app
from scenarios.control.config import ControlSettings
from scenarios.control.fixture_port import InMemoryControlPort
from scenarios.control.http_port import HttpControlPort
from scenarios.control.port import ControlPort


def build_runtime_port(settings: ControlSettings) -> ControlPort:
    """Select either ``HttpControlPort`` or standalone ``InMemoryControlPort``."""
    demo_mode = os.environ.get("WWAA_DEMO_MODE", "").strip().lower() in {"1", "true", "yes"}
    if settings.endpoints.is_configured and not demo_mode:
        if not settings.control_token:
            raise ValueError("WWAA_CONTROL_TOKEN is required when hook endpoints are configured")
        return HttpControlPort(
            endpoints=settings.endpoints,
            control_token=settings.control_token,
            timeout_seconds=settings.http_timeout_seconds,
        )
    return InMemoryControlPort.for_state(settings.fixture_state)


def main() -> int:
    """Start the demo control ASGI server."""
    settings = ControlSettings.from_env()
    port = build_runtime_port(settings)
    app = create_app(port, settings=settings)
    uvicorn.run(
        app,
        host=settings.bind_host,
        port=settings.bind_port,
        log_level="info",
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())

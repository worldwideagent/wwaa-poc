"""Entrypoint for `python -m nomad_client`.

Reads runtime settings from the environment:
- `WWAA_UI_BIND`: `<host>:<port>` (default `127.0.0.1:8083`)
- `WWAA_NODE_URL`: Local Agent API base URL (unset or `WWAA_DEMO_MODE=1` uses
  the in-memory fixture port for standalone demo mode)
- `WWAA_APP_TOKEN` or `WWAA_APP_TOKEN_FILE`: bearer token for `SdkNomadPort`
- `WWAA_PUBLIC_ORIGIN`: public origin for Origin validation
  (default `http://nomad.localhost:8083`)
- `WWAA_CONSOLE_ORIGIN`: owner approval console origin for link handoffs
  (default `http://owner.localhost:8088`)
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

import uvicorn

from nomad_client.app import DEFAULT_PUBLIC_ORIGIN, create_app
from nomad_client.fixture_port import DEFAULT_CONSOLE_ORIGIN, FixtureScenario, InMemoryNomadPort
from nomad_client.port import NomadNodePort
from nomad_client.sdk_port import SdkNomadPort


def parse_bind(bind_value: str) -> tuple[str, int]:
    """Split a `<host>:<port>` bind string into `(host, port)`."""
    if ":" not in bind_value:
        raise ValueError(f"WWAA_UI_BIND must be '<host>:<port>', got {bind_value!r}")
    host, port_str = bind_value.rsplit(":", 1)
    port = int(port_str)
    if not host or port < 1 or port > 65535:
        raise ValueError(f"Invalid WWAA_UI_BIND value: {bind_value!r}")
    return host, port


def _read_app_token() -> str:
    token = os.environ.get("WWAA_APP_TOKEN", "").strip()
    if token:
        return token
    token_file = os.environ.get("WWAA_APP_TOKEN_FILE", "").strip()
    return Path(token_file).read_text(encoding="utf-8").strip() if token_file else ""


def build_runtime_port() -> NomadNodePort:
    """Select either `SdkNomadPort` or standalone `InMemoryNomadPort` from env."""
    node_url = os.environ.get("WWAA_NODE_URL", "").strip()
    app_token = _read_app_token()
    demo_mode = os.environ.get("WWAA_DEMO_MODE", "").strip().lower() in ("1", "true", "yes")
    console_origin = os.environ.get("WWAA_CONSOLE_ORIGIN", DEFAULT_CONSOLE_ORIGIN).strip()

    if node_url and not demo_mode:
        return SdkNomadPort(node_url=node_url, app_token=app_token)

    scenario_raw = os.environ.get("NOMAD_FIXTURE_SCENARIO", "imported").strip()
    valid_scenarios: set[str] = {
        "pre_import",
        "imported",
        "mismatch_refused",
        "resealed",
        "checked_out",
        "resolved",
        "hostile_text",
        "plain_booked",
    }
    scenario: FixtureScenario = (
        scenario_raw if scenario_raw in valid_scenarios else "imported"  # type: ignore[assignment]
    )
    return InMemoryNomadPort(scenario=scenario, console_origin=console_origin)


def main() -> int:
    bind_raw = os.environ.get("WWAA_UI_BIND", "127.0.0.1:8083")
    public_origin = os.environ.get("WWAA_PUBLIC_ORIGIN", DEFAULT_PUBLIC_ORIGIN)
    host, port = parse_bind(bind_raw)
    app = create_app(build_runtime_port(), public_origin=public_origin)
    uvicorn.run(app, host=host, port=port, log_level="info")
    return 0


if __name__ == "__main__":
    sys.exit(main())

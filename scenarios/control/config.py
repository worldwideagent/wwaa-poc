"""Runtime configuration for the demo control page (harness plane).

Environment variables (Reference C1 section 6 and package CTRL brief):
- ``WWAA_UI_BIND``: listener ``<host>:<port>`` (default ``127.0.0.1:8084``).
- ``WWAA_PUBLIC_ORIGIN``: browser origin for Origin checks
  (default ``http://control.localhost:8084``).
- ``WWAA_CONTROL_TOKEN``: bearer token for node/sequencer demo-control hook
  listeners on the internal ``hooks`` network (never an application token).
- ``WWAA_SEQUENCER_HOOK_URL``: sequencer hook base URL (e.g. ``http://ledger-sequencer:7900``).
- ``WWAA_SAM_HOOK_URL``: sam-node hook base URL (e.g. ``http://sam-node:7900``).
- ``WWAA_ALEX_HOOK_URL``: alex-node hook base URL (e.g. ``http://alex-node:7900``).
- ``WWAA_REDTEAM_URL``: redteam-actor trigger base URL on the ``harness`` network
  (e.g. ``http://redteam-actor:7700``).
- ``WWAA_DEMO_FIXTURE_STATE``: fixture preset used in standalone mode
  (default ``on``).
- ``WWAA_CONTROL_TIMEOUT_SECONDS``: hook client timeout. Unset means 45s.
  The clock-advance read never goes below that, even when this is lower:
  the deployed quorum is 20s, and a clock click may wait for two of them.

This page belongs to the demo harness, never to the protocol plane and never to
any application. It holds no application token and never talks to an app.
"""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass
from urllib.parse import urlsplit

DEFAULT_UI_BIND = "127.0.0.1:8084"
DEFAULT_PUBLIC_ORIGIN = "http://control.localhost:8084"
DEFAULT_FIXTURE_STATE = "on"

# Deployed sequencer quorum is WWAA_QUORUM_TIMEOUT_MS=20000. A clock ticket
# waits one quorum, and a frozen pending block is re-offered for another
# before the new block. Two waits plus a 5s margin. One validator signature
# is 2.8s idle and up to 6.5s under load; a block needs 2 of 3.
CLOCK_READ_TIMEOUT_SECONDS = 45.0


def parse_bind(bind_value: str) -> tuple[str, int]:
    """Validate and split a ``<host>:<port>`` bind address."""
    value = bind_value.strip()
    if ":" not in value:
        raise ValueError(f"WWAA_UI_BIND must have '<host>:<port>' form, got {bind_value!r}")
    host, port_str = value.rsplit(":", 1)
    host = host.strip()
    if not host:
        raise ValueError(f"WWAA_UI_BIND host must not be empty, got {bind_value!r}")
    if not port_str.isdecimal():
        raise ValueError(f"WWAA_UI_BIND port must be an integer, got {port_str!r}")
    port = int(port_str)
    if not (1 <= port <= 65535):
        raise ValueError(f"WWAA_UI_BIND port out of range: {port}")
    return host, port


def normalize_origin(origin: str) -> str:
    """Return lowercase ``scheme://netloc`` for an HTTP(S) origin, or ``""`` if invalid."""
    parsed = urlsplit(origin.strip())
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.netloc:
        return ""
    if parsed.path not in {"", "/"} or parsed.query or parsed.fragment:
        return ""
    return f"{parsed.scheme.lower()}://{parsed.netloc.lower()}"


@dataclass(frozen=True, slots=True)
class ControlEndpoints:
    """Harness-only hook and red-team endpoints (never application or Local Agent APIs)."""

    sequencer_hook_url: str | None = None
    sam_hook_url: str | None = None
    alex_hook_url: str | None = None
    redteam_url: str | None = None

    @property
    def is_configured(self) -> bool:
        """True when at least the sequencer hook endpoint is configured for live HTTP mode."""
        return self.sequencer_hook_url is not None


@dataclass(frozen=True, slots=True)
class ControlSettings:
    """Validated runtime settings for the demo control server."""

    ui_bind: str = DEFAULT_UI_BIND
    public_origin: str = DEFAULT_PUBLIC_ORIGIN
    control_token: str | None = None
    endpoints: ControlEndpoints = ControlEndpoints()
    fixture_state: str = DEFAULT_FIXTURE_STATE
    http_timeout_seconds: float = CLOCK_READ_TIMEOUT_SECONDS
    guest_origin: str | None = None
    nomad_origin: str | None = None

    @property
    def bind_host(self) -> str:
        """Return the host portion of ``WWAA_UI_BIND``."""
        host, _ = parse_bind(self.ui_bind)
        return host

    @property
    def bind_port(self) -> int:
        """Return the TCP port portion of ``WWAA_UI_BIND``."""
        _, port = parse_bind(self.ui_bind)
        return port

    @property
    def allowed_origins(self) -> frozenset[str]:
        """Exact set of browser origins allowed to submit unsafe POST requests."""
        origins: set[str] = set()
        normalized_public = normalize_origin(self.public_origin)
        if normalized_public:
            origins.add(normalized_public)
        port = self.bind_port
        origins.add(f"http://127.0.0.1:{port}")
        origins.add(f"http://localhost:{port}")
        return frozenset(origins)

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> ControlSettings:
        """Load and validate demo control settings from environment variables."""
        source = os.environ if env is None else env
        ui_bind = (source.get("WWAA_UI_BIND") or DEFAULT_UI_BIND).strip()
        parse_bind(ui_bind)

        raw_origin = (source.get("WWAA_PUBLIC_ORIGIN") or DEFAULT_PUBLIC_ORIGIN).strip()
        public_origin = normalize_origin(raw_origin)
        if not public_origin:
            raise ValueError(f"WWAA_PUBLIC_ORIGIN must be a valid HTTP(S) origin, got {raw_origin!r}")

        control_token = (source.get("WWAA_CONTROL_TOKEN") or "").strip() or None
        endpoints = ControlEndpoints(
            sequencer_hook_url=_clean_optional_url(source.get("WWAA_SEQUENCER_HOOK_URL")),
            sam_hook_url=_clean_optional_url(source.get("WWAA_SAM_HOOK_URL")),
            alex_hook_url=_clean_optional_url(source.get("WWAA_ALEX_HOOK_URL")),
            redteam_url=_clean_optional_url(source.get("WWAA_REDTEAM_URL")),
        )
        fixture_state = (source.get("WWAA_DEMO_FIXTURE_STATE") or DEFAULT_FIXTURE_STATE).strip() or DEFAULT_FIXTURE_STATE

        raw_timeout = (source.get("WWAA_CONTROL_TIMEOUT_SECONDS") or "").strip()
        timeout = float(raw_timeout) if raw_timeout else CLOCK_READ_TIMEOUT_SECONDS
        if timeout <= 0:
            raise ValueError("WWAA_CONTROL_TIMEOUT_SECONDS must be positive")

        return cls(
            ui_bind=ui_bind,
            public_origin=public_origin,
            control_token=control_token,
            endpoints=endpoints,
            fixture_state=fixture_state,
            http_timeout_seconds=timeout,
            guest_origin=_local_app_origin(source.get("WWAA_GUEST_ORIGIN"), "guest"),
            nomad_origin=_local_app_origin(source.get("WWAA_NOMAD_ORIGIN"), "nomad"),
        )


def _local_app_origin(raw: str | None, app: str) -> str | None:
    """Restrict browser hand-offs to the matching local UI, with no embedded credentials."""
    if not raw:
        return None
    origin = normalize_origin(raw)
    parsed = urlsplit(origin)
    if (parsed.hostname not in {"127.0.0.1", "localhost", f"{app}.localhost"}
            or parsed.username is not None or parsed.password is not None or not parsed.port):
        return None
    return origin


def _clean_optional_url(raw: str | None) -> str | None:
    if not raw:
        return None
    cleaned = raw.strip().rstrip("/")
    return cleaned or None

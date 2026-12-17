"""Runtime configuration loaded from environment variables.

Settings follow Reference C1 section 6 (`WWAA_UI_BIND`, `WWAA_NODE_URL`,
`WWAA_APP_TOKEN`, `WWAA_PUBLIC_ORIGIN`). When `WWAA_NODE_URL` is unset, the app
starts in standalone fixture demo mode on an in-memory data port.
"""

from __future__ import annotations

import os
from dataclasses import dataclass

DEFAULT_UI_BIND = "127.0.0.1:8085"
DEFAULT_PUBLIC_ORIGIN = "http://publisher.localhost:8085"
DEFAULT_FIXTURE_STATE = "unpublished"


@dataclass(frozen=True)
class AppSettings:
    """Validated runtime settings for the turnover_oracle web application."""

    ui_bind: str = DEFAULT_UI_BIND
    node_url: str | None = None
    app_token: str | None = None
    public_origin: str = DEFAULT_PUBLIC_ORIGIN
    fixture_state: str = DEFAULT_FIXTURE_STATE
    poll_interval_seconds: float = 2.0

    @property
    def bind_host(self) -> str:
        """Return the host portion of WWAA_UI_BIND."""
        host, _ = _split_bind(self.ui_bind)
        return host

    @property
    def bind_port(self) -> int:
        """Return the TCP port portion of WWAA_UI_BIND."""
        _, port = _split_bind(self.ui_bind)
        return port

    @property
    def allowed_origins(self) -> frozenset[str]:
        """Origins permitted for unsafe HTTP methods (Origin header check)."""
        origins = {self.public_origin.rstrip("/")}
        # Also allow loopback forms corresponding to the configured port.
        port = self.bind_port
        origins.add(f"http://127.0.0.1:{port}")
        origins.add(f"http://localhost:{port}")
        origins.add(f"http://publisher.localhost:{port}")
        return frozenset(origins)

    @classmethod
    def from_env(cls, env: dict[str, str] | None = None) -> AppSettings:
        """Build settings from environment variables."""
        source = os.environ if env is None else env
        ui_bind = (source.get("WWAA_UI_BIND") or DEFAULT_UI_BIND).strip()
        _split_bind(ui_bind)  # Validate early so bad binds fail closed.
        node_url = (source.get("WWAA_NODE_URL") or "").strip() or None
        app_token = (source.get("WWAA_APP_TOKEN") or "").strip() or None
        public_origin = (source.get("WWAA_PUBLIC_ORIGIN") or DEFAULT_PUBLIC_ORIGIN).strip().rstrip("/")
        fixture_state = (source.get("WWAA_FIXTURE_STATE") or DEFAULT_FIXTURE_STATE).strip() or DEFAULT_FIXTURE_STATE
        raw_interval = (source.get("WWAA_POLL_INTERVAL_SECONDS") or "").strip()
        poll_interval = float(raw_interval) if raw_interval else 2.0
        if poll_interval <= 0:
            raise ValueError("WWAA_POLL_INTERVAL_SECONDS must be positive")
        return cls(
            ui_bind=ui_bind,
            node_url=node_url,
            app_token=app_token,
            public_origin=public_origin,
            fixture_state=fixture_state,
            poll_interval_seconds=poll_interval,
        )


def _split_bind(bind: str) -> tuple[str, int]:
    """Split `<host>:<port>` without permitting empty host or invalid port."""
    if ":" not in bind:
        raise ValueError(f"WWAA_UI_BIND must be '<host>:<port>', got {bind!r}")
    host, port_str = bind.rsplit(":", 1)
    host = host.strip()
    if not host:
        raise ValueError(f"WWAA_UI_BIND host must not be empty, got {bind!r}")
    try:
        port = int(port_str)
    except ValueError as exc:
        raise ValueError(f"WWAA_UI_BIND port must be an integer, got {port_str!r}") from exc
    if not (1 <= port <= 65535):
        raise ValueError(f"WWAA_UI_BIND port out of range: {port}")
    return host, port

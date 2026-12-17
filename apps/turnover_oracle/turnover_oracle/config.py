"""Runtime configuration loaded from environment variables.

Settings follow Reference C1 section 6 (`WWAA_UI_BIND`, `WWAA_NODE_URL`,
`WWAA_APP_TOKEN`, `WWAA_APP_TOKEN_FILE`, `WWAA_PUBLIC_ORIGIN`).

Mode selection:
- When `WWAA_NODE_URL` and `WWAA_APP_TOKEN` (or `WWAA_APP_TOKEN_FILE`) are set,
  the application runs in node mode backed by `SdkPublisherDataPort`.
- When none of those are set, the application runs in standalone demo mode on
  `InMemoryPublisherPort` and displays a visible standalone banner.
- Setting `WWAA_NODE_URL` without a token fails closed rather than silently
  falling back to sample data.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlparse

DEFAULT_UI_BIND = "127.0.0.1:8085"
DEFAULT_PUBLIC_ORIGIN = "http://publisher.localhost:8085"
DEFAULT_FIXTURE_STATE = "unpublished"
DEFAULT_POLL_WAIT_MS = 5000


@dataclass(frozen=True)
class AppSettings:
    """Validated runtime settings for the turnover_oracle web application."""

    ui_bind: str = DEFAULT_UI_BIND
    node_url: str | None = None
    app_token: str | None = None
    app_token_file: str | None = None
    public_origin: str = DEFAULT_PUBLIC_ORIGIN
    fixture_state: str = DEFAULT_FIXTURE_STATE
    poll_interval_seconds: float = 2.0
    poll_wait_ms: int = DEFAULT_POLL_WAIT_MS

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
    def is_node_mode(self) -> bool:
        """Return True when configured to talk to an owner's Local Agent API."""
        return bool(self.node_url)

    @property
    def normalized_node_base_url(self) -> str | None:
        """Return base URL expected by `AgentClient` (without trailing `/agent/v1`)."""
        if not self.node_url:
            return None
        trimmed = self.node_url.strip().rstrip("/")
        if trimmed.endswith("/agent/v1"):
            trimmed = trimmed[: -len("/agent/v1")]
        return trimmed

    @property
    def node_display_label(self) -> str | None:
        """Return a scheme-free host:port label for display in UI headers/errors."""
        if not self.node_url:
            return None
        parsed = urlparse(self.node_url.strip())
        if parsed.netloc:
            return parsed.netloc
        return self.node_url.strip()

    def resolve_app_token(self) -> str | None:
        """Read bearer token from `app_token` or `app_token_file`.

        Raises ValueError if `app_token_file` is configured but missing,
        unreadable, or empty (never falls back silently to sample data).
        """
        if self.app_token and self.app_token.strip():
            return self.app_token.strip()
        if self.app_token_file:
            path = Path(self.app_token_file)
            try:
                content = path.read_text(encoding="utf-8").strip()
            except OSError as exc:
                raise ValueError(f"Cannot read WWAA_APP_TOKEN_FILE ({path}): {exc}") from exc
            if not content:
                raise ValueError(f"WWAA_APP_TOKEN_FILE ({path}) is empty")
            return content
        return None

    @property
    def allowed_origins(self) -> frozenset[str]:
        """Origins permitted for unsafe HTTP methods (Origin header check)."""
        return frozenset({self.public_origin.rstrip("/")})

    @classmethod
    def from_env(cls, env: dict[str, str] | None = None) -> AppSettings:
        """Build settings from environment variables."""
        source = os.environ if env is None else env
        ui_bind = (source.get("WWAA_UI_BIND") or DEFAULT_UI_BIND).strip()
        _split_bind(ui_bind)  # Validate early so bad binds fail closed.
        node_url = (source.get("WWAA_NODE_URL") or "").strip() or None
        app_token = (source.get("WWAA_APP_TOKEN") or "").strip() or None
        app_token_file = (source.get("WWAA_APP_TOKEN_FILE") or "").strip() or None
        if node_url and not (app_token or app_token_file):
            raise ValueError(
                "WWAA_NODE_URL is set without WWAA_APP_TOKEN or WWAA_APP_TOKEN_FILE"
            )
        public_origin = (source.get("WWAA_PUBLIC_ORIGIN") or DEFAULT_PUBLIC_ORIGIN).strip().rstrip("/")
        fixture_state = (source.get("WWAA_FIXTURE_STATE") or DEFAULT_FIXTURE_STATE).strip() or DEFAULT_FIXTURE_STATE
        raw_interval = (source.get("WWAA_POLL_INTERVAL_SECONDS") or "").strip()
        poll_interval = float(raw_interval) if raw_interval else 2.0
        if poll_interval <= 0:
            raise ValueError("WWAA_POLL_INTERVAL_SECONDS must be positive")
        raw_wait_ms = (source.get("WWAA_POLL_WAIT_MS") or "").strip()
        poll_wait_ms = int(raw_wait_ms) if raw_wait_ms else DEFAULT_POLL_WAIT_MS
        if poll_wait_ms < 0:
            raise ValueError("WWAA_POLL_WAIT_MS must be non-negative")
        return cls(
            ui_bind=ui_bind,
            node_url=node_url,
            app_token=app_token,
            app_token_file=app_token_file,
            public_origin=public_origin,
            fixture_state=fixture_state,
            poll_interval_seconds=poll_interval,
            poll_wait_ms=poll_wait_ms,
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

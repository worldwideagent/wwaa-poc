"""Process settings for the guest UI.

``WWAA_NODE_URL`` together with ``WWAA_APP_TOKEN`` (or the file named by
``WWAA_APP_TOKEN_FILE``) selects the SDK adapter. When both are empty the
in-memory fixture runs and the page keeps its standalone banner. A token
file, when set, wins over ``WWAA_APP_TOKEN``. A missing file means an empty
token, not the fixture.

``WWAA_INSPECTOR_ORIGIN`` is an optional origin for a plain link from a
receipt to a ledger block. Empty means the page shows the block number the
node reported and no link. This process does not fetch that origin.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlparse

# Hosts the process answers in addition to the public origin's own host.
# Ruling 6: the page is published on the bind address as well as the public name.
_LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1"})


@dataclass(frozen=True)
class Settings:
    """How this process listens, and which node it should talk to."""

    ui_bind: str
    node_url: str
    app_token: str
    public_origin: str
    # Copied into a mandate request. Empty env values keep these defaults.
    mandate_limit: str = "600000000"
    mandate_duration_epochs: str = "168"
    # Optional inspector origin. Empty hides the block link.
    inspector_origin: str = ""
    ollama_base_url: str = ""
    ollama_model: str = ""
    ollama_timeout: str = "45"

    @classmethod
    def from_env(cls) -> Settings:
        """Read the bind, the node URL, the app token, and the public origin.

        ``WWAA_APP_TOKEN_FILE`` replaces ``WWAA_APP_TOKEN`` when the variable
        is set. The file is read as text and stripped. If it cannot be read,
        the token is empty.
        """
        token = os.environ.get("WWAA_APP_TOKEN", "").strip()
        token_file = os.environ.get("WWAA_APP_TOKEN_FILE", "").strip()
        if token_file:
            try:
                token = Path(token_file).read_text(encoding="utf-8").strip()
            except OSError:
                token = ""
        limit = os.environ.get("WWAA_MANDATE_LIMIT", "").strip()
        window = os.environ.get("WWAA_MANDATE_DURATION_EPOCHS", "").strip()
        return cls(
            ui_bind=os.environ.get("WWAA_UI_BIND", "127.0.0.1:8081"),
            node_url=os.environ.get("WWAA_NODE_URL", "").strip(),
            app_token=token,
            public_origin=os.environ.get("WWAA_PUBLIC_ORIGIN", "http://guest.localhost:8081").strip(),
            mandate_limit=limit or "600000000",
            mandate_duration_epochs=window or "168",
            inspector_origin=os.environ.get("WWAA_INSPECTOR_ORIGIN", "").strip(),
            ollama_base_url=os.environ.get("OLLAMA_BASE_URL", "").strip(),
            ollama_model=os.environ.get("OLLAMA_MODEL", "").strip(),
            ollama_timeout=os.environ.get("OLLAMA_TIMEOUT_S", "45").strip(),
        )

    def node_label(self) -> str:
        """Hostname and port of ``WWAA_NODE_URL``, with no scheme and no userinfo.

        The header can show which node this process is attached to without
        embedding a URL in the page.
        """
        if self.node_url == "":
            return ""
        try:
            parsed = urlparse(self.node_url.strip())
        except ValueError:
            return ""
        host = parsed.hostname
        if host is None or host == "":
            return ""
        if parsed.port is None:
            return host
        return host + ":" + str(parsed.port)

    def bind_host_port(self) -> tuple[str, int]:
        """Split ``WWAA_UI_BIND`` (``host:port``) for uvicorn."""
        host, separator, port_text = self.ui_bind.rpartition(":")
        if separator == "" or host == "" or not port_text.isdigit():
            raise ValueError("WWAA_UI_BIND must look like 127.0.0.1:8081")
        return host, int(port_text)

    def host_accepted(self, host_header: str) -> bool:
        """True when ``Host`` is the public origin, or loopback on that same port.

        A browser opened at ``http://127.0.0.1:8081`` sends ``Host: 127.0.0.1:8081``.
        That is this page, not a foreign host. A different port is refused.
        An omitted port means the scheme default (80 or 443), not "any port".
        """
        published = _parse_origin(self.public_origin)
        got = _parse_host_header(host_header)
        if published is None or got is None:
            return False
        scheme, expected_host, expected_port = published
        name, port = got
        if port is None:
            port = 443 if scheme == "https" else 80
        if port != expected_port:
            return False
        return name == expected_host or name in _LOOPBACK_HOSTS

    def origin_accepted(self, origin: str | None) -> bool:
        """True when a state-changing request may proceed.

        A missing ``Origin`` is allowed: the test client and other non-browser
        callers omit it. ``Origin: null`` (what a browser sends for an opaque
        origin, including under ``Referrer-Policy: no-referrer``) is refused.
        A present origin is accepted when it is the configured public origin,
        or the same scheme and port on localhost or 127.0.0.1. Those two are
        the same publication as the public name, not foreign origins. Any
        other origin is refused (ruling 6).
        """
        if origin is None:
            return True
        published = _parse_origin(self.public_origin)
        got = _parse_origin(origin)
        if published is None or got is None:
            return False
        scheme, expected_host, expected_port = published
        got_scheme, name, port = got
        if got_scheme != scheme or port != expected_port:
            return False
        return name == expected_host or name in _LOOPBACK_HOSTS


def _parse_origin(value: str) -> tuple[str, str, int] | None:
    """Scheme, lowercase host, and explicit-or-default port. None if it is not an origin."""
    try:
        parsed = urlparse(value.strip())
        port = parsed.port
    except ValueError:
        return None
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"} or parsed.hostname is None:
        return None
    if parsed.username or parsed.password or parsed.query or parsed.fragment:
        return None
    if parsed.path not in {"", "/"}:
        return None
    if port is None:
        port = 443 if scheme == "https" else 80
    return scheme, parsed.hostname.lower(), port


def _parse_host_header(value: str) -> tuple[str, int | None] | None:
    """Lowercase host from a ``Host`` header, and the port when the header has one."""
    text = value.strip().lower()
    if text == "" or any(mark in text for mark in (" ", "@", "/", "\\", "[", "]")):
        return None
    if ":" in text:
        name, separator, port_text = text.rpartition(":")
        if separator == "" or name == "" or not port_text.isdigit():
            return None
        port = int(port_text)
        if port < 1 or port > 65535:
            return None
        return name, port
    return text, None

"""Process settings for the guest UI.

The four variables are the ones the brief names. An empty node URL selects
the in-memory fixture (standalone demo). A node URL selects the SDK-shaped
port, which is still a stub until package 0S freezes the client.
"""

from __future__ import annotations

import os
from dataclasses import dataclass


@dataclass(frozen=True)
class Settings:
    """How this process listens, and which node it should talk to."""

    ui_bind: str
    node_url: str
    app_token: str
    public_origin: str

    @classmethod
    def from_env(cls) -> Settings:
        """Read ``WWAA_UI_BIND``, ``WWAA_NODE_URL``, ``WWAA_APP_TOKEN``, ``WWAA_PUBLIC_ORIGIN``."""
        return cls(
            ui_bind=os.environ.get("WWAA_UI_BIND", "127.0.0.1:8081"),
            node_url=os.environ.get("WWAA_NODE_URL", "").strip(),
            app_token=os.environ.get("WWAA_APP_TOKEN", ""),
            public_origin=os.environ.get("WWAA_PUBLIC_ORIGIN", "http://guest.localhost:8081").strip(),
        )

    def bind_host_port(self) -> tuple[str, int]:
        """Split ``WWAA_UI_BIND`` (``host:port``) for uvicorn."""
        host, separator, port_text = self.ui_bind.rpartition(":")
        if separator == "" or host == "" or not port_text.isdigit():
            raise ValueError("WWAA_UI_BIND must look like 127.0.0.1:8081")
        return host, int(port_text)

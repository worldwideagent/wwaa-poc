"""Environment and command-line configuration for the inspector listener."""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from urllib.parse import urlsplit

_NODE_ID = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")


def _url(value: str, name: str) -> str:
    parsed = urlsplit(value)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise ValueError(f"{name} must be an absolute HTTP URL")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError(f"{name} must not contain credentials")
    return value.rstrip("/")


def parse_node_urls(values: list[str] | tuple[str, ...]) -> dict[str, str]:
    """Parse repeated ``node-id=http://node:7000`` reader endpoints."""
    result: dict[str, str] = {}
    for value in values:
        node_id, separator, base_url = value.partition("=")
        if not separator or not _NODE_ID.fullmatch(node_id):
            raise ValueError("node endpoints must have node-id=URL form")
        if node_id in result:
            raise ValueError(f"duplicate node endpoint: {node_id}")
        result[node_id] = _url(base_url, "node URL")
    return result


@dataclass(frozen=True, slots=True)
class Settings:
    """Public listener, upstream readers, and public verification-anchor location."""

    bind: str = "127.0.0.1:8080"
    ledger_url: str = "http://ledger-sequencer:7200"
    node_urls: dict[str, str] | None = None
    public_origin: str = "http://inspector.localhost:8080"
    genesis_path: str = "/etc/wwaa/genesis/genesis.json"
    timeout: float = 5.0

    def __post_init__(self) -> None:
        self.listener()
        _url(self.ledger_url, "WWAA_LEDGER_URL")
        _url(self.public_origin, "WWAA_PUBLIC_ORIGIN")
        if self.timeout <= 0:
            raise ValueError("timeout must be positive")
        nodes = parse_node_urls([f"{key}={value}" for key, value in (self.node_urls or {}).items()])
        object.__setattr__(self, "node_urls", nodes)

    @classmethod
    def from_environment(cls) -> Settings:
        """Read the manifest variables plus the requested node-endpoint list."""
        raw_nodes = os.environ.get("WWAA_NODE_URLS", "")
        values = [item.strip() for item in raw_nodes.split(",") if item.strip()]
        return cls(
            bind=os.environ.get("WWAA_UI_BIND", "127.0.0.1:8080"),
            ledger_url=os.environ.get("WWAA_LEDGER_URL", "http://ledger-sequencer:7200"),
            node_urls=parse_node_urls(values),
            public_origin=os.environ.get(
                "WWAA_PUBLIC_ORIGIN", "http://inspector.localhost:8080"
            ),
            genesis_path="/etc/wwaa/genesis/genesis.json",
            timeout=5.0,
        )

    def listener(self) -> tuple[str, int]:
        """Return one non-wildcard TCP address and its port."""
        address, separator, port_text = self.bind.rpartition(":")
        if not separator or not address or not port_text.isdecimal():
            raise ValueError("WWAA_UI_BIND must have address:port form")
        if address in {"0.0.0.0", "::", "[::]"}:
            raise ValueError("the inspector must bind one configured address")
        port = int(port_text)
        if not 1 <= port <= 65535:
            raise ValueError("listener port is out of range")
        return address, port

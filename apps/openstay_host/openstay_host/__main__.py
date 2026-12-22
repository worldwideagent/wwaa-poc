"""Run the standalone fixture or the SDK-backed host application."""

import os
from dataclasses import dataclass
from pathlib import Path

import uvicorn
from wwaa_app_sdk.closure import ClosureClient

from .app import create_app
from .fixture import FixtureState, InMemoryHostDataPort
from .ports import HostDataPort
from .sdk_adapter import SdkHostDataPort


@dataclass(frozen=True, slots=True)
class Settings:
    """Environment settings for the app listener and its owner-node connection."""

    bind: str
    node_url: str | None
    app_token: str | None
    app_token_file: str | None
    public_origin: str
    fixture_state: FixtureState

    @classmethod
    def from_environment(cls) -> "Settings":
        """Read the listener, node connection, token-file, origin and fixture settings."""
        return cls(
            bind=os.environ.get("WWAA_UI_BIND", "127.0.0.1:8082"),
            node_url=os.environ.get("WWAA_NODE_URL") or None,
            app_token=os.environ.get("WWAA_APP_TOKEN") or None,
            app_token_file=os.environ.get("WWAA_APP_TOKEN_FILE") or None,
            public_origin=os.environ.get("WWAA_PUBLIC_ORIGIN", "http://host.localhost:8082"),
            fixture_state=FixtureState(os.environ.get("WWAA_FIXTURE_STATE", "draft")),
        )

    def listener(self) -> tuple[str, int]:
        """Split a host:port binding without guessing a deployment default."""
        host, separator, port = self.bind.rpartition(":")
        if not separator or not host or not port.isdecimal():
            raise ValueError("WWAA_UI_BIND must have host:port form")
        return host, int(port)

    def data_port(self) -> HostDataPort:
        """Select node mode only when a URL and token or token file are configured."""
        if self.node_url is None:
            return InMemoryHostDataPort(self.fixture_state)
        token = self.app_token
        if token is None and self.app_token_file is not None:
            token = Path(self.app_token_file).read_text(encoding="utf-8").strip()
        if not token:
            raise ValueError("WWAA_APP_TOKEN or WWAA_APP_TOKEN_FILE is required with WWAA_NODE_URL")
        return SdkHostDataPort(self.node_url, token)


def main() -> None:
    """Start uvicorn with no automatic documentation endpoints."""
    settings = Settings.from_environment()
    host, port = settings.listener()
    token = os.environ.get("WWAA_CLOSE_TOKEN")
    if token and host != "127.0.0.1":
        raise ValueError("Local checkout requires a loopback listener")
    checkout = None
    if token:
        owner_port = int(os.environ.get("WWAA_CLOSE_PORT", "8096"))
        checkout = ClosureClient(token, owner_port=owner_port)
    app = create_app(
        settings.data_port(),
        public_origin=settings.public_origin,
        closure=checkout,
    )
    if token and "WWAA_CLOSE_FD" in os.environ:
        uvicorn.run(app, fd=int(os.environ["WWAA_CLOSE_FD"]), proxy_headers=False)
    else:
        uvicorn.run(app, host=host, port=port)


if __name__ == "__main__":
    main()

"""Start the inspector with environment settings or test-friendly CLI equivalents."""

from __future__ import annotations

import argparse
from collections.abc import Sequence

import uvicorn

from wwaa_services.agent_node.mesh_contract import InspectClient
from wwaa_services.ledger_node.contract import SequencerClient

from .anchors import VerificationAnchors
from .app import create_app
from .config import Settings, parse_node_urls


def parser() -> argparse.ArgumentParser:
    """Expose every deployment setting as a command-line option."""
    result = argparse.ArgumentParser(description="Read-only local WWAA PoC inspector")
    result.add_argument("--bind")
    result.add_argument("--ledger-url")
    result.add_argument("--node-url", action="append", default=[])
    result.add_argument("--public-origin")
    result.add_argument("--genesis-path")
    result.add_argument("--timeout", type=float)
    return result


def main(argv: Sequence[str] | None = None) -> None:
    """Run uvicorn on the single configured non-wildcard listener."""
    args = vars(parser().parse_args(argv))
    settings = Settings.from_environment()
    overrides = {key: value for key, value in args.items() if value not in (None, [])}
    if "node_url" in overrides:
        overrides["node_urls"] = parse_node_urls(overrides.pop("node_url"))
    values = {
        "bind": settings.bind,
        "ledger_url": settings.ledger_url,
        "node_urls": settings.node_urls,
        "public_origin": settings.public_origin,
        "genesis_path": settings.genesis_path,
        "timeout": settings.timeout,
        **overrides,
    }
    configured = Settings(**values)
    address, port = configured.listener()
    anchors = VerificationAnchors.load(configured.genesis_path)
    ledger_endpoint = configured.ledger_url or anchors.ledger_url
    node_endpoints = configured.node_urls if configured.node_urls is not None else anchors.node_urls
    ledger = SequencerClient(ledger_endpoint, timeout=configured.timeout)
    nodes = {
        node_id: InspectClient(base_url, timeout=configured.timeout)
        for node_id, base_url in node_endpoints.items()
    }
    app = create_app(
        ledger,
        nodes,
        anchors=anchors,
        public_origin=configured.public_origin,
    )
    uvicorn.run(app, address, port, log_config=None)


if __name__ == "__main__":
    main()

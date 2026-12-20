"""Start the inspector with environment settings or test-friendly CLI equivalents."""

from __future__ import annotations

import argparse
import io
import signal
import sys
from collections.abc import Sequence
from contextlib import redirect_stdout
from pathlib import Path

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


def main(argv: Sequence[str] | None = None) -> int:
    """Run uvicorn on the single configured non-wildcard listener."""
    try:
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
        # Fail before importing the server if the public bootstrap file is
        # unavailable. Validate exactly the bytes we read, with the same
        # strict validator as bootstrap.load.
        path = Path(configured.genesis_path)
        try:
            raw = path.read_bytes()
        except OSError as exc:
            raise ValueError(f"cannot read genesis file {path}: {exc}") from exc

        with redirect_stdout(io.StringIO()):
            import uvicorn

            from wwaa_services.agent_node.mesh_contract import InspectClient
            from wwaa_services.bootstrap import validate_genesis
            from wwaa_services.ledger_node.contract import SequencerClient

            from . import VerificationAnchors, create_app

        anchors = VerificationAnchors.from_genesis(validate_genesis(raw))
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
    except (OSError, ValueError) as exc:
        message = " ".join(str(exc).splitlines())
        print(f"inspector startup failed: {message}", file=sys.stderr, flush=True)
        return 2

    uv_config = uvicorn.Config(
        app,
        address,
        port,
        access_log=False,
        log_level="warning",
    )
    server = uvicorn.Server(uv_config)

    def request_exit(_signum: int, _frame: object) -> None:
        server.should_exit = True

    signal.signal(signal.SIGTERM, request_exit)
    signal.signal(signal.SIGINT, request_exit)
    try:
        server.run()
    finally:
        ledger.close()
        for client in nodes.values():
            client.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

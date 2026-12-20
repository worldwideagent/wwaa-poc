"""Process entrypoint: ``python -m wwaa_services.agent_node``.

Starts the three configured TCP listeners (Local Agent API on ``app-<p>``,
mesh border/owner/inspect on ``mesh``, and demo hooks on ``hooks``) inside one
asyncio event loop under a non-root read-only container with ``/tmp`` scratch.
"""

from __future__ import annotations

import asyncio
import json
import signal
import sys
from collections.abc import Sequence

import uvicorn

from wwaa_services.agent_node.app import build_node_apps
from wwaa_services.agent_node.config import AgentNodeConfig, ConfigError
from wwaa_services.agent_node.runtime.engine import AgentNodeEngine
from wwaa_services.bootstrap.genesis import GenesisError
from wwaa_services.bootstrap.genesis import load as load_genesis


def _make_server(app: object, bind_address: str, bind_port: int) -> uvicorn.Server:
    """Create a uvicorn server bound to one explicit non-wildcard address."""
    cfg = uvicorn.Config(
        app,  # type: ignore[arg-type]
        bind_address,
        bind_port,
        access_log=False,
        log_level="warning",
        lifespan="off",
    )
    server = uvicorn.Server(cfg)
    # Signal handlers are installed centrally so all three listeners shut down cleanly.
    server.install_signal_handlers = lambda: None  # type: ignore[method-assign]
    return server


async def _serve_all(engine: AgentNodeEngine) -> None:
    apps = build_node_apps(engine)
    cfg = engine.config
    servers = [
        _make_server(apps.api_app, cfg.api_bind.address, cfg.api_bind.port),
        _make_server(apps.mesh_app, cfg.border_bind.address, cfg.border_bind.port),
        _make_server(apps.hooks_app, cfg.hooks_bind.address, cfg.hooks_bind.port),
    ]

    loop = asyncio.get_running_loop()

    def _trigger_shutdown() -> None:
        for srv in servers:
            srv.should_exit = True

    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, _trigger_shutdown)
        except NotImplementedError:
            signal.signal(sig, lambda *_a: _trigger_shutdown())

    sys.stdout.write(
        json.dumps(
            {
                "event": "node_started",
                "node_id": engine.node_id,
                "account_id": engine.account_id,
                "api_bind": cfg.api_bind.as_str(),
                "border_bind": cfg.border_bind.as_str(),
                "hooks_bind": cfg.hooks_bind.as_str(),
                "hooks_enabled": cfg.demo_hooks_enabled,
            },
            sort_keys=True,
            separators=(",", ":"),
        )
        + "\n"
    )
    sys.stdout.flush()
    async def retire_after_export() -> None:
        while not engine.export_delivered.is_set():
            await asyncio.sleep(0.25)
        # Uvicorn drains the response already in flight before closing.
        _trigger_shutdown()

    retirement = asyncio.create_task(retire_after_export())
    try:
        await asyncio.gather(*(srv.serve() for srv in servers))
    finally:
        retirement.cancel()


def main(argv: Sequence[str] | None = None) -> int:
    """Parse configuration, initialise ``AgentNodeEngine``, and serve all three listeners."""
    try:
        config = AgentNodeConfig.from_env_and_args(sys.argv[1:] if argv is None else argv)
        genesis = load_genesis(config.genesis_path)
    except (ConfigError, GenesisError, OSError) as exc:
        sys.stderr.write(f"agent_node startup error: {exc}\n")
        return 2

    engine = AgentNodeEngine(config=config, genesis=genesis)
    try:
        asyncio.run(_serve_all(engine))
    finally:
        engine.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

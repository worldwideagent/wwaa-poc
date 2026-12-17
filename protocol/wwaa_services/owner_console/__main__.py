"""CLI entry point for ``python -m wwaa_services.owner_console``.

Runs the fail-closed liboqs self-test (unless ``--skip-selftest`` is passed in
tests), loads configuration from the manifest environment variables and CLI
flags, loads the read-only genesis directory, opens the append-only outcome log
under ``data_dir``, and binds uvicorn to the configured non-wildcard address.
"""

from __future__ import annotations

import sys
from collections.abc import Sequence

import uvicorn
from wwaa_core.crypto_pq.selftest import run_selftest

from wwaa_services.owner_console.app import create_app
from wwaa_services.owner_console.audit import OutcomeAuditLog
from wwaa_services.owner_console.config import OwnerConsoleConfig, config_from_cli
from wwaa_services.owner_console.directory import load_genesis_directory
from wwaa_services.owner_console.service import OwnerConsoleService


def build_runtime_service(config: OwnerConsoleConfig) -> OwnerConsoleService:
    """Construct the live ``OwnerConsoleService`` from ``config``."""
    directory = load_genesis_directory(
        config.genesis_file,
        node_urls=config.node_urls,
        allow_missing=bool(config.node_urls),
    )
    audit_log = OutcomeAuditLog(config.audit_log_path)
    return OwnerConsoleService(
        config=config,
        directory=directory,
        audit_log=audit_log,
    )


def main(argv: Sequence[str] | None = None) -> int:
    """Start the owner console HTTP server."""
    config, skip_selftest = config_from_cli(argv)
    if not skip_selftest:
        run_selftest()
    service = build_runtime_service(config)
    app = create_app(service)
    # Positional second argument is the bind address; access_log disabled so our
    # middleware emits exactly one structured JSON line per request to stdout.
    uv_config = uvicorn.Config(
        app,
        config.bind_address,
        port=config.bind_port,
        access_log=False,
        log_level="warning",
    )
    server = uvicorn.Server(uv_config)
    try:
        server.run()
    finally:
        service.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())

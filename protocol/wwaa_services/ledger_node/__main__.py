"""CLI entry point: ``python -m wwaa_services.ledger_node sequencer|validator``.

Reads all configuration from the environment variables declared in
``deploy/services.manifest.json`` and ``deploy/compose.protocol.yml``, with a
command-line equivalent for every setting.

Imports are lazy per subcommand so ``sequencer`` never imports
``wwaa_services.ledger_node.validator`` or ``wwaa_core.crypto_pq.secret``.
"""

from __future__ import annotations

import argparse
import asyncio
import sys
from collections.abc import Sequence

import uvicorn
from wwaa_ledger.journal import JournalError

from wwaa_services.bootstrap.genesis import GenesisError
from wwaa_services.ledger_node.config import (
    parse_validator_urls,
    sequencer_config_from_env,
    validator_config_from_env,
)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m wwaa_services.ledger_node",
        description="WWAA PoC local permissioned ledger service (sequencer or validator).",
    )
    sub = parser.add_subparsers(dest="role", required=True)

    seq = sub.add_parser("sequencer", help="Run the keyless ledger sequencer (mesh:7200, hooks:7900).")
    seq.add_argument("--data-dir", default=None, help="Directory for sequencer SQLite files (WWAA_DATA_DIR).")
    seq.add_argument("--genesis-path", default=None, help="Path to genesis.json (WWAA_GENESIS_PATH).")
    seq.add_argument("--bind-address", default=None, help="Explicit non-wildcard mesh bind address.")
    seq.add_argument("--port", type=int, default=None, help="Sequencer listen port (default 7200).")
    seq.add_argument("--hooks-bind-address", default=None, help="Explicit non-wildcard hooks bind address.")
    seq.add_argument("--hooks-port", type=int, default=None, help="Hooks listen port (default 7900).")
    seq.add_argument(
        "--demo-hooks",
        action="store_true",
        default=None,
        help="Enable demo clock hook routes (equivalent to WWAA_DEMO_HOOKS=1).",
    )
    seq.add_argument("--hooks-token", default=None, help="Bearer token for hooks listener (WWAA_HOOKS_TOKEN).")
    seq.add_argument("--linger-ms", type=int, default=None, help="Batch linger window in ms (WWAA_LINGER_MS).")
    seq.add_argument(
        "--quorum-timeout-ms",
        type=int,
        default=None,
        help="Validator quorum wait limit in ms (WWAA_QUORUM_TIMEOUT_MS).",
    )
    seq.add_argument("--max-status-age", type=int, default=None, help="Status watermark max age in epochs.")
    seq.add_argument(
        "--validator-urls",
        default=None,
        help="Comma-separated validator_id=http://... overrides (WWAA_VALIDATOR_URLS).",
    )

    val = sub.add_parser("validator", help="Run one validator replica (ledger:7300).")
    val.add_argument("--validator-id", default=None, help="Validator identifier (WWAA_VALIDATOR_ID).")
    val.add_argument("--keys-dir", default=None, help="0600 secret keys directory (WWAA_KEYS_DIR).")
    val.add_argument("--data-dir", default=None, help="Replica and vote store directory (WWAA_DATA_DIR).")
    val.add_argument("--pub-dir", default=None, help="Public record export directory (WWAA_PUB_DIR).")
    val.add_argument("--genesis-path", default=None, help="Path to genesis.json (WWAA_GENESIS_PATH).")
    val.add_argument("--bind-address", default=None, help="Explicit non-wildcard ledger bind address.")
    val.add_argument("--port", type=int, default=None, help="Validator listen port (default 7300).")
    val.add_argument(
        "--signing-profile",
        default=None,
        choices=("production-128s", "test-128f"),
        help="Signing profile (WWAA_SIGNING_PROFILE; default production-128s).",
    )
    return parser


def _make_uvicorn_server(app: object, bind_address: str, port: int) -> uvicorn.Server:
    # Pass bind_address and port positionally to uvicorn.Config (2nd and 3rd params).
    cfg = uvicorn.Config(app, bind_address, port, access_log=False, log_level="warning")  # type: ignore[arg-type]
    return uvicorn.Server(cfg)


async def _serve_many(servers: list[uvicorn.Server]) -> None:
    await asyncio.gather(*(srv.serve() for srv in servers))


def _run_sequencer(args: argparse.Namespace) -> int:
    from wwaa_services.ledger_node.sequencer.service import SequencerService

    vurls = parse_validator_urls(args.validator_urls) if args.validator_urls else None
    cfg = sequencer_config_from_env(
        data_dir=args.data_dir,
        genesis_path=args.genesis_path,
        bind_address=args.bind_address,
        port=args.port,
        hooks_bind_address=args.hooks_bind_address,
        hooks_port=args.hooks_port,
        demo_hooks=args.demo_hooks,
        hooks_token=args.hooks_token,
        linger_ms=args.linger_ms,
        quorum_timeout_ms=args.quorum_timeout_ms,
        max_status_age=args.max_status_age,
        validator_urls=vurls,
    )
    service = SequencerService(cfg)
    try:
        service.start()
        seq_app = service.create_app()
        servers = [_make_uvicorn_server(seq_app, cfg.bind_address, cfg.port)]
        if cfg.hooks_bind_address is not None:
            hooks_app = service.create_hooks_app(enabled=cfg.demo_hooks)
            servers.append(_make_uvicorn_server(hooks_app, cfg.hooks_bind_address, cfg.hooks_port))
        asyncio.run(_serve_many(servers))
    finally:
        service.close()
    return 0


def _run_validator(args: argparse.Namespace) -> int:
    from wwaa_services.ledger_node.validator.service import ValidatorService

    cfg = validator_config_from_env(
        validator_id=args.validator_id,
        keys_dir=args.keys_dir,
        data_dir=args.data_dir,
        pub_dir=args.pub_dir,
        genesis_path=args.genesis_path,
        bind_address=args.bind_address,
        port=args.port,
        signing_profile=args.signing_profile,
    )
    service = ValidatorService(cfg)
    try:
        app = service.create_app()
        server = _make_uvicorn_server(app, cfg.bind_address, cfg.port)
        asyncio.run(server.serve())
    finally:
        service.close()
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    try:
        if args.role == "sequencer":
            return _run_sequencer(args)
        if args.role == "validator":
            return _run_validator(args)
    except (GenesisError, JournalError) as exc:
        sys.stderr.write(f"ledger_node {args.role} cannot run: {exc}\n")
        return 2
    parser.error(f"unknown role {args.role!r}")
    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))

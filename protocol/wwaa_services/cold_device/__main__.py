"""CLI entry point for ``python -m wwaa_services.cold_device``."""

from __future__ import annotations

import argparse
import os
import sys
from collections.abc import Sequence
from pathlib import Path

from wwaa_services.cold_device.daemon.server import (
    DEFAULT_COLD_OWNERS,
    ColdDeviceConfig,
    ColdDeviceDaemon,
)
from wwaa_services.cold_device.protocol import COLD_SOCKET


def _parse_uids(raw: str) -> frozenset[int]:
    uids: set[int] = set()
    for part in raw.split(","):
        stripped = part.strip()
        if stripped:
            uids.add(int(stripped))
    return frozenset(uids)


def _parse_csv(raw: str) -> tuple[str, ...]:
    return tuple(part.strip() for part in raw.split(",") if part.strip())


def build_parser() -> argparse.ArgumentParser:
    """Build the command-line argument parser for the simulated cold device."""
    parser = argparse.ArgumentParser(
        prog="python -m wwaa_services.cold_device",
        description="Run the simulated cold-device Unix-socket daemon.",
    )
    parser.add_argument(
        "--socket-path",
        default=os.environ.get("WWAA_COLD_SOCKET", COLD_SOCKET),
        help="Path for cold.sock (default /run/wwaa/cold.sock)",
    )
    parser.add_argument(
        "--keys-dir",
        default=os.environ.get("WWAA_COLD_KEYS_DIR", "/var/lib/wwaa/keys"),
        help="Directory for 0600 owner 128s cold-root key files",
    )
    parser.add_argument(
        "--pub-dir",
        default=os.environ.get("WWAA_PUB_DIR"),
        help="Optional directory to write public-only cold-root key records",
    )
    parser.add_argument(
        "--audit-log",
        default=os.environ.get("WWAA_COLD_AUDIT_LOG"),
        help="Path for the append-only hash-chained JSONL audit log",
    )
    parser.add_argument(
        "--allowed-uids",
        default=os.environ.get("WWAA_COLD_ALLOWED_UIDS", "10004"),
        help="Comma-separated peer UIDs permitted by SO_PEERCRED",
    )
    parser.add_argument(
        "--owners",
        default=os.environ.get("WWAA_COLD_OWNERS", ",".join(DEFAULT_COLD_OWNERS)),
        help="Comma-separated owner account_ids held by this simulated device",
    )
    parser.add_argument(
        "--expected-approval-codes",
        default=os.environ.get("WWAA_COLD_EXPECTED_CODES"),
        help="Optional comma-separated allow-list of valid approval codes",
    )
    parser.add_argument(
        "--seed",
        default=os.environ.get("WWAA_SEED_FILE"),
        help=(
            "Optional read-only path to seed JSON for signing height-zero genesis "
            "acceptances into cold_acceptances.json (env: WWAA_SEED_FILE)"
        ),
    )
    parser.add_argument(
        "--ready-file",
        default=os.environ.get("WWAA_READY_FILE"),
        help="Optional path created once self-test, keys, and cold.sock are ready",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Start the simulated cold device daemon and serve until stopped."""
    args = build_parser().parse_args(argv)
    expected_codes = (
        frozenset(_parse_csv(args.expected_approval_codes))
        if args.expected_approval_codes
        else None
    )
    config = ColdDeviceConfig(
        socket_path=Path(args.socket_path),
        keys_dir=Path(args.keys_dir),
        pub_dir=Path(args.pub_dir) if args.pub_dir else None,
        audit_log=Path(args.audit_log) if args.audit_log else None,
        allowed_uids=_parse_uids(args.allowed_uids),
        owners=_parse_csv(args.owners),
        expected_approval_codes=expected_codes,
        seed_path=Path(args.seed) if args.seed else None,
        ready_file=Path(args.ready_file) if args.ready_file else None,
    )
    daemon = ColdDeviceDaemon(config)
    daemon.start()
    daemon.serve_forever()
    return 0


if __name__ == "__main__":
    sys.exit(main())

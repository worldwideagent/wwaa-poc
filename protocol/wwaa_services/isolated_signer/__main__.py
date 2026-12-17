"""CLI entry point for ``python -m wwaa_services.isolated_signer``."""

from __future__ import annotations

import argparse
import os
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from wwaa_core.canonical import loads_strict
from wwaa_core.types import validate

from wwaa_services.isolated_signer.daemon.recheck import DEFAULT_RECHECK_HOOK
from wwaa_services.isolated_signer.daemon.server import (
    IsolatedSignerConfig,
    IsolatedSignerDaemon,
)


def _parse_uids(raw: str) -> frozenset[int]:
    uids: set[int] = set()
    for part in raw.split(","):
        stripped = part.strip()
        if not stripped:
            continue
        uids.add(int(stripped))
    return frozenset(uids)


def _load_cold_root_key(path: Path) -> dict[str, Any]:
    raw = loads_strict(path.read_bytes(), reject_noncanonical=False)
    if type(raw) is not dict:
        raise ValueError("cold root key file must contain a JSON object")
    if "key" in raw and isinstance(raw["key"], dict):
        return validate("key", raw["key"])
    return validate("key", raw)


def build_parser() -> argparse.ArgumentParser:
    """Build the command-line argument parser for the isolated signer daemon."""
    parser = argparse.ArgumentParser(
        prog="python -m wwaa_services.isolated_signer",
        description="Run the isolated signer Unix-socket daemon.",
    )
    parser.add_argument(
        "--socket-dir",
        default=os.environ.get("WWAA_SOCKET_DIR", "/run/wwaa"),
        help="Directory for delegate.sock, adjudicator.sock, and kem.sock",
    )
    parser.add_argument(
        "--keys-dir",
        default=os.environ.get("WWAA_KEYS_DIR", "/var/lib/wwaa/keys"),
        help="Directory for 0600 secret key files and durable state",
    )
    parser.add_argument(
        "--pub-dir",
        default=os.environ.get("WWAA_PUB_DIR"),
        help="Optional directory to write public-only key records",
    )
    parser.add_argument(
        "--audit-log",
        default=os.environ.get("WWAA_AUDIT_LOG"),
        help="Path for the append-only hash-chained JSONL audit log",
    )
    parser.add_argument(
        "--allowed-uids",
        default=os.environ.get("WWAA_ALLOWED_UIDS", "10002"),
        help="Comma-separated peer UIDs permitted by SO_PEERCRED",
    )
    parser.add_argument(
        "--recheck-hook",
        default=os.environ.get("WWAA_RECHECK_HOOK", DEFAULT_RECHECK_HOOK),
        help="Dotted module:callable path for stateless dispatch/child-mandate re-check",
    )
    parser.add_argument(
        "--account-id",
        default=os.environ.get("WWAA_ACCOUNT_ID"),
        help="Optional pinned account_id that signing requests must match",
    )
    parser.add_argument(
        "--cold-root-key-file",
        default=os.environ.get("WWAA_COLD_ROOT_KEY_FILE"),
        help="Path to JSON file holding the pinned cold-root public key record",
    )
    parser.add_argument(
        "--genesis-path",
        default=os.environ.get("WWAA_GENESIS_PATH"),
        help="Path to genesis.json used for lazy cold-root pinning once present",
    )
    parser.add_argument(
        "--initial-epoch",
        type=int,
        default=int(os.environ.get("WWAA_INITIAL_EPOCH", "1")),
        help="Initial policy epoch on first start (ignored if state already exists)",
    )
    parser.add_argument(
        "--ready-file",
        default=os.environ.get("WWAA_READY_FILE"),
        help="Optional path created once self-test, keys, and sockets are ready",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Start the isolated signer daemon and serve until stopped."""
    args = build_parser().parse_args(argv)
    pinned_cold_root = (
        _load_cold_root_key(Path(args.cold_root_key_file))
        if args.cold_root_key_file
        else None
    )
    config = IsolatedSignerConfig(
        socket_dir=Path(args.socket_dir),
        keys_dir=Path(args.keys_dir),
        pub_dir=Path(args.pub_dir) if args.pub_dir else None,
        audit_log=Path(args.audit_log) if args.audit_log else None,
        allowed_uids=_parse_uids(args.allowed_uids),
        recheck_hook=args.recheck_hook,
        account_id=args.account_id,
        pinned_cold_root=pinned_cold_root,
        genesis_path=Path(args.genesis_path) if args.genesis_path else None,
        initial_epoch=args.initial_epoch,
        ready_file=Path(args.ready_file) if args.ready_file else None,
    )
    daemon = IsolatedSignerDaemon(config)
    try:
        daemon.start()
    except ValueError as exc:
        print(f"isolated_signer startup refused: {exc}", file=sys.stderr)
        return 2
    daemon.serve_forever()
    return 0


if __name__ == "__main__":
    sys.exit(main())

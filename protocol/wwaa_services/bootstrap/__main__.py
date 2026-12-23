"""One-shot bootstrap entry point: ``python -m wwaa_services.bootstrap``.

Reads public-only key records from key-holder public directories (``/pub/<holder>``),
a validated seed document, and a configured peer directory, then atomically writes
``genesis.json`` (mode ``0444``) into the genesis volume.

Properties:
- Holds no secret key, opens no socket, makes no network call.
- Deterministic: identical inputs produce byte-identical RFC 8785 canonical JSON.
- Idempotent: re-running with the same inputs leaves ``genesis.json`` untouched
  and exits 0.
- Fail-closed: if ``genesis.json`` already exists with different contents, or if
  any public directory contains secret-looking material or invalid keys, refuses
  and exits non-zero without replacing the existing file.
"""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import secrets
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

with contextlib.redirect_stdout(sys.stderr):
    from wwaa_core.canonical import CanonicalError, loads_strict  # noqa: E402
    from wwaa_ledger.quorum import QuorumError, SigningProfile  # noqa: E402

from wwaa_services.bootstrap.genesis import (
    GENESIS_SCHEMA,
    Genesis,
    GenesisError,
    build_genesis,
    check_hold_rules,
)
from wwaa_services.bootstrap.pub_reader import PublicRecordError, read_public_directories
from wwaa_services.bootstrap.seed import (
    PeerDirectory,
    SeedError,
    load_peers,
    load_seed,
    validate_peers,
)

DEFAULT_GENESIS_DIR = "/etc/wwaa/genesis"
DEFAULT_SEED_FILE = "/etc/wwaa/seed/seed.v1.json"
DEFAULT_COLD_HOLDER = "cold-device"


@dataclass(frozen=True, slots=True)
class BootstrapResult:
    """Structured outcome of one bootstrap execution."""

    status: str  # "written" or "unchanged"
    output_path: Path
    genesis: Genesis


def _parse_bool_env(raw: str | None) -> bool:
    if raw is None:
        return False
    lowered = raw.strip().lower()
    if lowered in {"", "0", "false", "no", "off"}:
        return False
    if lowered in {"1", "true", "yes", "on"}:
        return True
    raise ValueError(f"invalid boolean flag value: {raw!r}")


def _emit_log(payload: dict[str, Any], *, stream: Any = None) -> None:
    target = sys.stdout if stream is None else stream
    target.write(json.dumps(payload, sort_keys=True, separators=(",", ":")) + "\n")
    target.flush()


def _fsync_dir(directory: Path) -> None:
    try:
        dir_fd = os.open(directory, os.O_RDONLY)
    except OSError:
        return
    try:
        with contextlib.suppress(OSError):
            os.fsync(dir_fd)
    finally:
        os.close(dir_fd)


def _atomic_write_readonly(dest: Path, data: bytes) -> None:
    """Atomically write ``data`` to ``dest`` with mode ``0444`` (temp + fsync + replace)."""
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = dest.parent / f".{dest.name}.tmp.{os.getpid()}.{secrets.token_hex(8)}"
    fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        try:
            os.write(fd, data)
            os.fsync(fd)
        finally:
            os.close(fd)
        os.chmod(tmp_path, 0o444)
        os.replace(tmp_path, dest)
        _fsync_dir(dest.parent)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp_path)
        raise


def _resolve_pub_dirs(pub_dirs_csv: str | None, pub_root: str | None) -> list[Path]:
    if pub_dirs_csv:
        dirs = [Path(part.strip()) for part in pub_dirs_csv.split(",") if part.strip()]
        if not dirs:
            raise ValueError("pub_dirs list is empty")
        return sorted(dirs, key=lambda p: p.name)
    if pub_root:
        root = Path(pub_root)
        if not root.is_dir():
            raise ValueError(f"pub_root directory does not exist: {root}")
        dirs = sorted((entry for entry in root.iterdir() if entry.is_dir()), key=lambda p: p.name)
        if not dirs:
            raise ValueError(f"pub_root directory contains no holder directories: {root}")
        return dirs
    raise ValueError("either WWAA_PUB_DIRS / --pub-dirs or WWAA_PUB_ROOT / --pub-root is required")


def _resolve_peers(peers_inline: str | None, peers_file: str | None) -> PeerDirectory:
    if peers_inline:
        return validate_peers(peers_inline)
    if peers_file:
        return load_peers(peers_file)
    raise SeedError(
        "peer directory configuration is required (set WWAA_PEERS / --peers or WWAA_PEERS_FILE / --peers-file)"
    )


def run_bootstrap(
    *,
    pub_dirs: Sequence[Path | str],
    seed_path: Path | str,
    peers: PeerDirectory | str | Path,
    output_path: Path | str,
    demo_hooks: bool = False,
    signing_profile: SigningProfile | str = SigningProfile.PRODUCTION_128S,
    cold_holder_id: str = DEFAULT_COLD_HOLDER,
    allow_unsigned_acceptances: bool = False,
) -> BootstrapResult:
    """Execute the network-less bootstrap flow and write ``genesis.json`` atomically.

    Raises ``GenesisError``, ``PublicRecordError``, ``SeedError``, or ``FileExistsError``
    (on existing-file mismatch) without modifying any existing ``genesis.json``.
    """
    seed_cfg = load_seed(seed_path)
    if isinstance(peers, PeerDirectory):
        peers_cfg = peers
    elif isinstance(peers, Path):
        peers_cfg = load_peers(peers)
    else:
        peers_cfg = validate_peers(peers)

    profile = SigningProfile.parse(signing_profile)

    expected_signers = [rt.signer_id for rt in seed_cfg.runtimes]
    expected_validators = list(seed_cfg.validators.ids)
    required_actors = sorted(
        {extra.holder_id for extra in seed_cfg.extra_delegates if not extra.optional}
    )
    optional_actors = sorted(
        {extra.holder_id for extra in seed_cfg.extra_delegates if extra.optional}
    )

    bundle = read_public_directories(
        pub_dirs,
        expected_signers=expected_signers,
        expected_validators=expected_validators,
        expected_actors=required_actors,
        optional_actors=optional_actors,
        cold_holder_id=cold_holder_id,
        signing_profile=profile,
    )

    genesis = build_genesis(
        seed_cfg,
        bundle,
        peers_cfg,
        demo_hooks=demo_hooks,
        signing_profile=profile,
        allow_unsigned_acceptances=allow_unsigned_acceptances,
    )

    dest = Path(output_path)
    if dest.exists():
        if dest.is_symlink() or not dest.is_file():
            raise GenesisError(f"existing genesis target {dest} is not a regular file")
        existing = dest.read_bytes()
        if existing == genesis.canonical_bytes:
            return BootstrapResult(status="unchanged", output_path=dest, genesis=genesis)
        # An old history gets its own reason before the general one.
        with contextlib.suppress(CanonicalError):
            document = loads_strict(existing, reject_noncanonical=True)
            if isinstance(document, dict) and document.get("schema") == GENESIS_SCHEMA:
                check_hold_rules(document)
        raise FileExistsError(
            f"existing genesis file {dest} differs from computed genesis; refusing to replace"
        )

    _atomic_write_readonly(dest, genesis.canonical_bytes)
    return BootstrapResult(status="written", output_path=dest, genesis=genesis)


def build_parser() -> argparse.ArgumentParser:
    """Build the CLI parser with an option for every environment variable."""
    parser = argparse.ArgumentParser(
        prog="python -m wwaa_services.bootstrap",
        description="Assemble height-zero genesis.json from public-only key records.",
    )
    parser.add_argument(
        "--pub-dirs",
        default=os.environ.get("WWAA_PUB_DIRS"),
        help="Comma-separated paths to holder public directories (env: WWAA_PUB_DIRS)",
    )
    parser.add_argument(
        "--pub-root",
        default=os.environ.get("WWAA_PUB_ROOT"),
        help="Parent directory containing per-holder public subdirectories (env: WWAA_PUB_ROOT)",
    )
    parser.add_argument(
        "--seed",
        default=os.environ.get("WWAA_SEED_FILE", DEFAULT_SEED_FILE),
        help="Path to seed JSON file (env: WWAA_SEED_FILE)",
    )
    parser.add_argument(
        "--peers-file",
        default=os.environ.get("WWAA_PEERS_FILE"),
        help="Path to peer-directory JSON file (env: WWAA_PEERS_FILE)",
    )
    parser.add_argument(
        "--peers",
        default=os.environ.get("WWAA_PEERS"),
        help="Inline JSON peer-directory document (env: WWAA_PEERS)",
    )
    parser.add_argument(
        "--genesis-dir",
        default=os.environ.get("WWAA_GENESIS_DIR", DEFAULT_GENESIS_DIR),
        help="Output directory for genesis.json (env: WWAA_GENESIS_DIR)",
    )
    parser.add_argument(
        "--output",
        default=os.environ.get("WWAA_GENESIS_FILE"),
        help="Explicit output path for genesis.json (env: WWAA_GENESIS_FILE)",
    )
    parser.add_argument(
        "--demo-hooks",
        action="store_true",
        default=_parse_bool_env(os.environ.get("WWAA_DEMO_HOOKS")),
        help="Record demo hooks as enabled in genesis demo_flags (env: WWAA_DEMO_HOOKS)",
    )
    parser.add_argument(
        "--signing-profile",
        default=os.environ.get("WWAA_SIGNING_PROFILE", SigningProfile.PRODUCTION_128S.value),
        choices=[SigningProfile.PRODUCTION_128S.value, SigningProfile.TEST_128F.value],
        help="Validator signing profile (env: WWAA_SIGNING_PROFILE)",
    )
    parser.add_argument(
        "--cold-holder-id",
        default=os.environ.get("WWAA_COLD_HOLDER_ID", DEFAULT_COLD_HOLDER),
        help="Directory name of the cold-device public holder (env: WWAA_COLD_HOLDER_ID)",
    )
    parser.add_argument(
        "--allow-unsigned-acceptances",
        action="store_true",
        default=_parse_bool_env(os.environ.get("WWAA_ALLOW_UNSIGNED_ACCEPTANCES")),
        help=(
            "Explicit opt-in to accept unsigned height-zero royalty acceptances when "
            "cold_acceptances.json is absent; defaults to REFUSE "
            "(env: WWAA_ALLOW_UNSIGNED_ACCEPTANCES)"
        ),
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Run the bootstrap one-shot and emit one structured JSON log line to stdout."""
    try:
        args = build_parser().parse_args(argv)
        pub_dirs = _resolve_pub_dirs(args.pub_dirs, args.pub_root)
        peers_cfg = _resolve_peers(args.peers, args.peers_file)
        output_path = Path(args.output) if args.output else (Path(args.genesis_dir) / "genesis.json")

        result = run_bootstrap(
            pub_dirs=pub_dirs,
            seed_path=Path(args.seed),
            peers=peers_cfg,
            output_path=output_path,
            demo_hooks=bool(args.demo_hooks),
            signing_profile=args.signing_profile,
            cold_holder_id=args.cold_holder_id,
            allow_unsigned_acceptances=bool(args.allow_unsigned_acceptances),
        )
    except FileExistsError as exc:
        _emit_log(
            {
                "event": "genesis_conflict",
                "ok": False,
                "error": str(exc),
            }
        )
        return 2
    except (PublicRecordError, SeedError, GenesisError, QuorumError, ValueError, OSError) as exc:
        _emit_log(
            {
                "event": "genesis_error",
                "ok": False,
                "error_type": type(exc).__name__,
                "error": str(exc),
            }
        )
        return 1

    _emit_log(
        {
            "event": f"genesis_{result.status}",
            "ok": True,
            "output": str(result.output_path),
            "bytes": len(result.genesis.canonical_bytes),
            "genesis_digest": result.genesis.digest_text,
            "validator_set_digest": result.genesis.validators.validator_set_digest,
            "accounts": len(result.genesis.accounts),
            "validators": len(result.genesis.validators.members),
            "initial_ops": len(result.genesis.initial_ledger_ops),
            "hooks_enabled": result.genesis.demo_flags.hooks_enabled,
            "unsigned_acceptances_allowed": result.genesis.demo_flags.unsigned_acceptances_allowed,
        }
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())

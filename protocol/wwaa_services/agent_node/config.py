"""Configuration and CLI loading for the agent node process.

Reads the environment variables declared in ``deploy/services.manifest.json``
and ``deploy/compose.protocol.yml`` (plus CLI flag equivalents for tests).
Rejects wildcard bind addresses so each listener binds only its configured
interface (boundary rules 7 and 9). Generates and persists the single
application bearer token on first start with mode ``0440`` without logging it.
"""

from __future__ import annotations

import argparse
import ipaddress
import os
import secrets
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

from wwaa_core.types.bundle import CAPABILITIES

DEFAULT_GENESIS_PATH = Path("/etc/wwaa/genesis/genesis.json")
DEFAULT_DATA_DIR = Path("/var/lib/wwaa/data")
DEFAULT_SIGNER_SOCK_DIR = Path("/run/wwaa")
DEFAULT_LEDGER_URL = "http://ledger-sequencer:7200"
DEFAULT_CONSOLE_ORIGIN = "http://owner.localhost:8088"
DEFAULT_MAX_STATUS_AGE = 10
DEFAULT_LEDGER_WAIT_MS = 20000
MAX_LEDGER_WAIT_MS = 30000

_WILDCARD_ADDRESSES = frozenset({"", "0.0.0.0", "::", "[::]", "*"})


class ConfigError(ValueError):
    """Invalid or incomplete agent node configuration."""


@dataclass(frozen=True, slots=True)
class BindEndpoint:
    """One non-wildcard TCP bind coordinate ``(address, port)``."""

    address: str
    port: int

    def as_str(self) -> str:
        """Render ``address:port``."""
        return f"{self.address}:{self.port}"


def parse_bind(raw: str, *, field_name: str) -> BindEndpoint:
    """Parse ``<ip>:<port>`` using ``ipaddress`` and fail closed on wildcard, hostname, or invalid values."""
    text = raw.strip()
    if not text:
        raise ConfigError(f"{field_name} must be a non-empty address:port")
    if text.startswith("["):
        closing = text.find("]")
        if closing < 0 or closing + 2 > len(text) or text[closing + 1] != ":":
            raise ConfigError(f"{field_name} has malformed IPv6 bind syntax: {raw!r}")
        addr = text[1:closing].strip()
        port_raw = text[closing + 2 :].strip()
    else:
        if text.count(":") != 1:
            raise ConfigError(f"{field_name} must have the form <address>:<port>, got {raw!r}")
        addr, port_raw = (part.strip() for part in text.split(":", 1))
    if addr in _WILDCARD_ADDRESSES:
        raise ConfigError(f"{field_name} must not use a wildcard bind address ({addr!r})")
    try:
        ip_obj = ipaddress.ip_address(addr)
    except ValueError as exc:
        raise ConfigError(f"{field_name} must be a literal IP address, got {addr!r}") from exc
    if ip_obj.is_unspecified or (
        isinstance(ip_obj, ipaddress.IPv6Address)
        and ip_obj.ipv4_mapped is not None
        and ip_obj.ipv4_mapped.is_unspecified
    ):
        raise ConfigError(f"{field_name} must not use an unspecified bind address ({addr!r})")
    try:
        port = int(port_raw)
    except ValueError as exc:
        raise ConfigError(f"{field_name} has non-integer port {port_raw!r}") from exc
    if not 1 <= port <= 65535:
        raise ConfigError(f"{field_name} port must be in 1..65535, got {port}")
    return BindEndpoint(address=str(ip_obj), port=port)


def _parse_int_env(raw: str | None, *, default: int, field_name: str) -> int:
    if raw is None or not raw.strip():
        return default
    try:
        value = int(raw.strip())
    except ValueError as exc:
        raise ConfigError(f"{field_name} must be an integer, got {raw!r}") from exc
    if value < 0:
        raise ConfigError(f"{field_name} must be non-negative, got {value}")
    return value


@dataclass(frozen=True, slots=True)
class AgentNodeConfig:
    """Runtime configuration for one owner's agent node.

    Every option has both an environment variable and a CLI flag equivalent.
    ``app_token`` and ``hooks_token`` are never included in ``__repr__`` or logs.
    """

    runtime_id: str
    node_id: str
    account_id: str | None
    app_id: str
    genesis_path: Path
    data_dir: Path
    signer_sock_dir: Path
    ledger_url: str
    console_origin: str
    api_bind: BindEndpoint
    border_bind: BindEndpoint
    hooks_bind: BindEndpoint
    app_token_file: Path
    app_token: str | None = None
    app_capabilities: tuple[str, ...] = CAPABILITIES
    demo_hooks_enabled: bool = False
    hooks_token: str | None = None
    max_status_age: int = DEFAULT_MAX_STATUS_AGE
    ledger_wait_ms: int = DEFAULT_LEDGER_WAIT_MS

    def __post_init__(self) -> None:
        if not 0 <= self.ledger_wait_ms <= MAX_LEDGER_WAIT_MS:
            raise ConfigError(
                f"WWAA_LEDGER_WAIT_MS must be in 0..{MAX_LEDGER_WAIT_MS}, got {self.ledger_wait_ms}"
            )

    def __repr__(self) -> str:
        return (
            f"AgentNodeConfig(runtime_id={self.runtime_id!r}, node_id={self.node_id!r}, "
            f"account_id={self.account_id!r}, api_bind={self.api_bind.as_str()!r}, "
            f"border_bind={self.border_bind.as_str()!r}, hooks_bind={self.hooks_bind.as_str()!r}, "
            f"demo_hooks_enabled={self.demo_hooks_enabled!r})"
        )

    @property
    def db_path(self) -> Path:
        """SQLite path for the node's own state database."""
        return self.data_dir / "node.sqlite"

    @property
    def spine_db_path(self) -> Path:
        """SQLite path for the node's SPINE memory store."""
        return self.data_dir / "spine.sqlite"

    @classmethod
    def from_env_and_args(
        cls,
        argv: Sequence[str] | None = None,
        env: Mapping[str, str] | None = None,
    ) -> AgentNodeConfig:
        """Build a validated config from environment variables overlaid with CLI arguments."""
        source = os.environ if env is None else env
        parser = _build_arg_parser()
        ns = parser.parse_args(list(argv) if argv is not None else [])

        runtime_id = (ns.runtime or source.get("WWAA_RUNTIME", "")).strip()
        if not runtime_id:
            raise ConfigError("WWAA_RUNTIME (or --runtime) is required")

        node_id = (ns.node_id or source.get("WWAA_SERVICE") or f"{runtime_id}-node").strip()
        account_id_raw = ns.account_id if ns.account_id is not None else source.get("WWAA_ACCOUNT_ID")
        account_id = account_id_raw.strip() if account_id_raw and account_id_raw.strip() else None
        app_id = (ns.app_id or source.get("WWAA_APP_ID") or f"{runtime_id}-app").strip()

        genesis_path = Path(
            ns.genesis_path or source.get("WWAA_GENESIS_PATH") or str(DEFAULT_GENESIS_PATH)
        )
        data_dir = Path(ns.data_dir or source.get("WWAA_DATA_DIR") or str(DEFAULT_DATA_DIR))
        signer_sock_dir = Path(
            ns.signer_sock_dir or source.get("WWAA_SIGNER_SOCK_DIR") or str(DEFAULT_SIGNER_SOCK_DIR)
        )
        ledger_url = (ns.ledger_url or source.get("WWAA_LEDGER_URL") or DEFAULT_LEDGER_URL).strip()
        console_origin = (
            ns.console_origin or source.get("WWAA_CONSOLE_ORIGIN") or DEFAULT_CONSOLE_ORIGIN
        ).strip()

        api_bind_raw = ns.api_bind or source.get("WWAA_API_BIND") or "127.0.0.1:7100"
        border_bind_raw = ns.border_bind or source.get("WWAA_BORDER_BIND") or "127.0.0.1:7000"
        hooks_bind_raw = ns.hooks_bind or source.get("WWAA_HOOKS_BIND") or "127.0.0.1:7900"

        api_bind = parse_bind(api_bind_raw, field_name="WWAA_API_BIND")
        border_bind = parse_bind(border_bind_raw, field_name="WWAA_BORDER_BIND")
        hooks_bind = parse_bind(hooks_bind_raw, field_name="WWAA_HOOKS_BIND")

        coords = [
            ("WWAA_API_BIND", (ipaddress.ip_address(api_bind.address), api_bind.port)),
            ("WWAA_BORDER_BIND", (ipaddress.ip_address(border_bind.address), border_bind.port)),
            ("WWAA_HOOKS_BIND", (ipaddress.ip_address(hooks_bind.address), hooks_bind.port)),
        ]
        seen_coords: dict[tuple[ipaddress.IPv4Address | ipaddress.IPv6Address, int], str] = {}
        for name, coord in coords:
            if coord in seen_coords:
                raise ConfigError(
                    f"{name} collides with {seen_coords[coord]} on {coord[0]}:{coord[1]}; "
                    "listeners must bind distinct addresses/ports"
                )
            seen_coords[coord] = name

        token_file_raw = ns.app_token_file or source.get("WWAA_APP_TOKEN_FILE")
        app_token_file = Path(token_file_raw) if token_file_raw else (data_dir / "app.token")

        app_token_raw = ns.app_token if ns.app_token is not None else source.get("WWAA_APP_TOKEN")
        app_token = app_token_raw.strip() if app_token_raw and app_token_raw.strip() else None

        if ns.demo_hooks is not None:
            hooks_enabled = bool(ns.demo_hooks)
        else:
            hooks_enabled = source.get("WWAA_DEMO_HOOKS") == "1"

        hooks_token_raw = ns.hooks_token if ns.hooks_token is not None else source.get("WWAA_HOOKS_TOKEN")
        hooks_token = hooks_token_raw.strip() if hooks_token_raw and hooks_token_raw.strip() else None

        max_status_age = (
            ns.max_status_age
            if ns.max_status_age is not None
            else _parse_int_env(
                source.get("WWAA_MAX_STATUS_AGE"),
                default=DEFAULT_MAX_STATUS_AGE,
                field_name="WWAA_MAX_STATUS_AGE",
            )
        )
        if max_status_age < 0:
            raise ConfigError("max_status_age must be non-negative")

        ledger_wait_ms = (
            ns.ledger_wait_ms
            if ns.ledger_wait_ms is not None
            else _parse_int_env(
                source.get("WWAA_LEDGER_WAIT_MS"),
                default=DEFAULT_LEDGER_WAIT_MS,
                field_name="WWAA_LEDGER_WAIT_MS",
            )
        )
        if not 0 <= ledger_wait_ms <= MAX_LEDGER_WAIT_MS:
            raise ConfigError(
                f"WWAA_LEDGER_WAIT_MS must be in 0..{MAX_LEDGER_WAIT_MS}, got {ledger_wait_ms}"
            )

        return cls(
            runtime_id=runtime_id,
            node_id=node_id,
            account_id=account_id,
            app_id=app_id,
            genesis_path=genesis_path,
            data_dir=data_dir,
            signer_sock_dir=signer_sock_dir,
            ledger_url=ledger_url.rstrip("/"),
            console_origin=console_origin.rstrip("/"),
            api_bind=api_bind,
            border_bind=border_bind,
            hooks_bind=hooks_bind,
            app_token_file=app_token_file,
            app_token=app_token,
            demo_hooks_enabled=hooks_enabled,
            hooks_token=hooks_token,
            max_status_age=max_status_age,
            ledger_wait_ms=ledger_wait_ms,
        )


def ensure_app_token(config: AgentNodeConfig) -> str:
    """Resolve the application bearer token, creating ``app_token_file`` (0440) on first start.

    Never writes the token to stdout/stderr. If ``config.app_token`` is set,
    that value is used directly (and written to ``app_token_file`` if absent).
    """
    if config.app_token:
        token = config.app_token
    elif config.app_token_file.is_file():
        token = config.app_token_file.read_text(encoding="utf-8").strip()
        if not token:
            raise ConfigError(f"app token file {config.app_token_file} is empty")
        return token
    else:
        token = secrets.token_urlsafe(32)

    if not config.app_token_file.exists():
        config.app_token_file.parent.mkdir(parents=True, exist_ok=True)
        tmp_path = config.app_token_file.parent / f".{config.app_token_file.name}.tmp.{os.getpid()}"
        fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(token + "\n")
            os.chmod(tmp_path, 0o440)
            os.replace(tmp_path, config.app_token_file)
        except BaseException:
            if tmp_path.exists():
                tmp_path.unlink()
            raise
    return token


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m wwaa_services.agent_node",
        description="Run one owner's WWAA PoC agent node.",
    )
    parser.add_argument("--runtime", default=None, help="Runtime id (WWAA_RUNTIME).")
    parser.add_argument("--node-id", default=None, help="Node service id (WWAA_SERVICE).")
    parser.add_argument("--account-id", default=None, help="Owner account id override (WWAA_ACCOUNT_ID).")
    parser.add_argument("--app-id", default=None, help="Application identifier (WWAA_APP_ID).")
    parser.add_argument("--genesis-path", default=None, help="Genesis JSON path (WWAA_GENESIS_PATH).")
    parser.add_argument("--data-dir", default=None, help="Writable node data directory (WWAA_DATA_DIR).")
    parser.add_argument(
        "--signer-sock-dir",
        default=None,
        help="Isolated signer Unix socket directory (WWAA_SIGNER_SOCK_DIR).",
    )
    parser.add_argument("--ledger-url", default=None, help="Ledger sequencer base URL (WWAA_LEDGER_URL).")
    parser.add_argument(
        "--console-origin",
        default=None,
        help="Owner console origin for approval hand-offs (WWAA_CONSOLE_ORIGIN).",
    )
    parser.add_argument("--api-bind", default=None, help="Local Agent API ip:port (WWAA_API_BIND).")
    parser.add_argument("--border-bind", default=None, help="Mesh WWAP/owner/inspect ip:port (WWAA_BORDER_BIND).")
    parser.add_argument("--hooks-bind", default=None, help="Demo hooks ip:port (WWAA_HOOKS_BIND).")
    parser.add_argument("--app-token", default=None, help="Explicit app bearer token (WWAA_APP_TOKEN).")
    parser.add_argument(
        "--app-token-file",
        default=None,
        help="Path for generated app bearer token (WWAA_APP_TOKEN_FILE).",
    )
    parser.add_argument(
        "--demo-hooks",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="Enable governed demo hooks listener (WWAA_DEMO_HOOKS=1).",
    )
    parser.add_argument("--hooks-token", default=None, help="Bearer token for demo hooks (WWAA_HOOKS_TOKEN).")
    parser.add_argument(
        "--max-status-age",
        type=int,
        default=None,
        help="Maximum watermark age in ledger epochs (WWAA_MAX_STATUS_AGE).",
    )
    parser.add_argument(
        "--ledger-wait-ms",
        type=int,
        default=None,
        help=(
            "Wait limit in milliseconds for ledger finality "
            f"(WWAA_LEDGER_WAIT_MS; default {DEFAULT_LEDGER_WAIT_MS}, max {MAX_LEDGER_WAIT_MS})."
        ),
    )
    return parser


__all__ = [
    "DEFAULT_CONSOLE_ORIGIN",
    "DEFAULT_DATA_DIR",
    "DEFAULT_GENESIS_PATH",
    "DEFAULT_LEDGER_URL",
    "DEFAULT_LEDGER_WAIT_MS",
    "DEFAULT_MAX_STATUS_AGE",
    "DEFAULT_SIGNER_SOCK_DIR",
    "MAX_LEDGER_WAIT_MS",
    "AgentNodeConfig",
    "BindEndpoint",
    "ConfigError",
    "ensure_app_token",
    "parse_bind",
]

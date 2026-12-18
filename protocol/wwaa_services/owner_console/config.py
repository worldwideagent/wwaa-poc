"""Configuration loading for ``wwaa_services.owner_console``.

Reads settings from the environment variables declared in
``deploy/services.manifest.json`` (and ``deploy/compose.protocol.yml``) with
explicit command-line equivalents for every option so tests and operators can
configure the process identically.

Boundary and hardening notes:
- Bind address is validated to refuse wildcard addresses (``0.0.0.0``, ``::``,
  ``*``) per reference C2 ("every listener binds one configured address, never
  a wildcard address in the stack").
- Public origin is normalized to ``scheme://authority`` for strict Ruling 6
  same-origin verification.
"""

from __future__ import annotations

import argparse
import json
import os
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

from wwaa_services.cold_device.protocol import COLD_SOCKET

DEFAULT_UI_BIND = "127.0.0.1:8088"
DEFAULT_PUBLIC_ORIGIN = "http://owner.localhost:8088"
DEFAULT_LEDGER_URL = "http://ledger-sequencer:7200"
DEFAULT_GENESIS_FILE = "/etc/wwaa/genesis/genesis.json"
DEFAULT_DATA_DIR = "/var/lib/wwaa/data"
# Reads use http_timeout. Signed deliveries wait for ledger finality:
# the node blocks on WWAA_LEDGER_WAIT_MS while each validator signs.
DEFAULT_HTTP_TIMEOUT = 15.0
DEFAULT_SIGNED_DELIVERY_TIMEOUT = 45.0

_WILDCARD_ADDRESSES: frozenset[str] = frozenset({"", "0.0.0.0", "::", "[::]", "*"})


def normalize_origin(raw: str) -> str:
    """Normalize an HTTP(S) origin to ``scheme://netloc`` or raise ``ValueError``."""
    if not isinstance(raw, str):
        raise ValueError("origin must be a string")
    stripped = raw.strip()
    if not stripped or stripped.lower() == "null":
        raise ValueError("origin cannot be empty or null")
    parsed = urlsplit(stripped)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise ValueError(f"origin must be an http(s) scheme and authority, got {raw!r}")
    if parsed.path not in {"", "/"} or parsed.query or parsed.fragment:
        raise ValueError(f"origin must not include a path, query, or fragment: {raw!r}")
    return f"{parsed.scheme.lower()}://{parsed.netloc.lower()}"


def parse_bind_address(bind: str) -> tuple[str, int]:
    """Parse ``address:port`` and refuse wildcard addresses."""
    if not isinstance(bind, str) or ":" not in bind:
        raise ValueError("bind address must have '<address>:<port>' form")
    addr, _, port_text = bind.strip().rpartition(":")
    if not addr or not port_text.isdecimal():
        raise ValueError(f"invalid bind address {bind!r}")
    cleaned_addr = addr.strip()
    if cleaned_addr in _WILDCARD_ADDRESSES:
        raise ValueError(f"wildcard bind address {cleaned_addr!r} is forbidden")
    port = int(port_text)
    if not 1 <= port <= 65535:
        raise ValueError(f"bind port must be in 1..65535, got {port}")
    return cleaned_addr, port


def parse_timeout_seconds(raw: object, *, name: str) -> float:
    """Parse a positive finite number of seconds or raise ``ValueError``."""
    if isinstance(raw, bool) or not isinstance(raw, (int, float, str)):
        raise ValueError(f"{name} must be a positive number of seconds")
    text = raw.strip() if isinstance(raw, str) else raw
    try:
        value = float(text)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{name} must be a positive number of seconds") from exc
    if value != value or value == float("inf") or value <= 0:
        raise ValueError(f"{name} must be a positive number of seconds")
    return value


def parse_node_urls_json(raw: str | None) -> dict[str, str]:
    """Parse an optional JSON object mapping ``node_id -> mesh base URL``."""
    if not raw or not raw.strip():
        return {}
    parsed = json.loads(raw)
    if not isinstance(parsed, dict):
        raise ValueError("WWAA_NODE_URLS must be a JSON object mapping node_id to URL")
    result: dict[str, str] = {}
    for node_id, url in parsed.items():
        if not isinstance(node_id, str) or not node_id.strip():
            raise ValueError("WWAA_NODE_URLS keys must be non-empty strings")
        if not isinstance(url, str) or not url.strip():
            raise ValueError(f"WWAA_NODE_URLS[{node_id!r}] must be a non-empty URL")
        scheme = urlsplit(url.strip()).scheme
        if scheme not in {"http", "https"}:
            raise ValueError(f"WWAA_NODE_URLS[{node_id!r}] must use http or https")
        result[node_id.strip()] = url.strip().rstrip("/")
    return result


@dataclass(frozen=True, slots=True)
class OwnerConsoleConfig:
    """Validated runtime configuration for the owner console HTTP service."""

    ui_bind: str = DEFAULT_UI_BIND
    public_origin: str = DEFAULT_PUBLIC_ORIGIN
    cold_socket: Path = field(default_factory=lambda: Path(COLD_SOCKET))
    genesis_file: Path = field(default_factory=lambda: Path(DEFAULT_GENESIS_FILE))
    data_dir: Path = field(default_factory=lambda: Path(DEFAULT_DATA_DIR))
    ledger_url: str | None = DEFAULT_LEDGER_URL
    node_urls: dict[str, str] = field(default_factory=dict)
    max_status_age: int = 24
    cold_timeout: float = 30.0
    http_timeout: float = DEFAULT_HTTP_TIMEOUT
    # POST /owner/v1/approvals and policy-update delivery. Not read from
    # deploy/services.manifest.json until package 0D adds
    # WWAA_SIGNED_DELIVERY_TIMEOUT_S; the default applies until then.
    signed_delivery_timeout: float = DEFAULT_SIGNED_DELIVERY_TIMEOUT

    def __post_init__(self) -> None:
        parse_bind_address(self.ui_bind)
        normalized = normalize_origin(self.public_origin)
        object.__setattr__(self, "public_origin", normalized)
        if self.ledger_url is not None:
            cleaned = self.ledger_url.strip().rstrip("/")
            if cleaned:
                parsed = urlsplit(cleaned)
                if parsed.scheme not in {"http", "https"} or not parsed.netloc:
                    raise ValueError(f"invalid ledger_url {self.ledger_url!r}")
                object.__setattr__(self, "ledger_url", cleaned)
            else:
                object.__setattr__(self, "ledger_url", None)
        if self.max_status_age < 0:
            raise ValueError("max_status_age must be non-negative")
        object.__setattr__(
            self,
            "http_timeout",
            parse_timeout_seconds(self.http_timeout, name="http_timeout"),
        )
        object.__setattr__(
            self,
            "signed_delivery_timeout",
            parse_timeout_seconds(self.signed_delivery_timeout, name="signed_delivery_timeout"),
        )

    @property
    def bind_address(self) -> str:
        """Configured listener IP/hostname without port."""
        addr, _port = parse_bind_address(self.ui_bind)
        return addr

    @property
    def bind_port(self) -> int:
        """Configured listener TCP port."""
        _addr, port = parse_bind_address(self.ui_bind)
        return port

    @property
    def audit_log_path(self) -> Path:
        """Path to the append-only local outcome audit log inside ``data_dir``."""
        return self.data_dir / "owner_console_outcomes.jsonl"

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> OwnerConsoleConfig:
        """Build configuration from the manifest environment variables."""
        source = os.environ if env is None else env
        ledger_raw = source.get("WWAA_LEDGER_URL", DEFAULT_LEDGER_URL)
        ledger_url = ledger_raw.strip() if ledger_raw is not None and ledger_raw.strip() else None
        return cls(
            ui_bind=source.get("WWAA_UI_BIND", DEFAULT_UI_BIND),
            public_origin=source.get("WWAA_PUBLIC_ORIGIN", DEFAULT_PUBLIC_ORIGIN),
            cold_socket=Path(source.get("WWAA_COLD_SOCKET", COLD_SOCKET)),
            genesis_file=Path(source.get("WWAA_GENESIS_FILE", DEFAULT_GENESIS_FILE)),
            data_dir=Path(source.get("WWAA_DATA_DIR", DEFAULT_DATA_DIR)),
            ledger_url=ledger_url,
            node_urls=parse_node_urls_json(source.get("WWAA_NODE_URLS")),
            max_status_age=int(source.get("WWAA_MAX_STATUS_AGE", "24")),
            signed_delivery_timeout=parse_timeout_seconds(
                source.get("WWAA_SIGNED_DELIVERY_TIMEOUT_S", str(int(DEFAULT_SIGNED_DELIVERY_TIMEOUT))),
                name="WWAA_SIGNED_DELIVERY_TIMEOUT_S",
            ),
        )


def build_arg_parser(env: Mapping[str, str] | None = None) -> argparse.ArgumentParser:
    """Create the CLI parser giving every environment variable a flag equivalent."""
    source = os.environ if env is None else env
    parser = argparse.ArgumentParser(
        prog="python -m wwaa_services.owner_console",
        description="Run the WWAA PoC owner console trusted approval surface.",
    )
    parser.add_argument(
        "--ui-bind",
        default=source.get("WWAA_UI_BIND", DEFAULT_UI_BIND),
        help="Static bind '<address>:<port>' (env: WWAA_UI_BIND; wildcards rejected).",
    )
    parser.add_argument(
        "--public-origin",
        default=source.get("WWAA_PUBLIC_ORIGIN", DEFAULT_PUBLIC_ORIGIN),
        help="Browser public origin for Origin checks (env: WWAA_PUBLIC_ORIGIN).",
    )
    parser.add_argument(
        "--cold-socket",
        default=source.get("WWAA_COLD_SOCKET", COLD_SOCKET),
        help="Path to the simulated cold-device Unix socket (env: WWAA_COLD_SOCKET).",
    )
    parser.add_argument(
        "--genesis-file",
        default=source.get("WWAA_GENESIS_FILE", DEFAULT_GENESIS_FILE),
        help="Path to the read-only genesis directory JSON (env: WWAA_GENESIS_FILE).",
    )
    parser.add_argument(
        "--data-dir",
        default=source.get("WWAA_DATA_DIR", DEFAULT_DATA_DIR),
        help="Writable directory for the append-only outcome log (env: WWAA_DATA_DIR).",
    )
    parser.add_argument(
        "--ledger-url",
        default=source.get("WWAA_LEDGER_URL", DEFAULT_LEDGER_URL),
        help="Ledger sequencer mesh URL; pass empty string to disable (env: WWAA_LEDGER_URL).",
    )
    parser.add_argument(
        "--node-urls",
        default=source.get("WWAA_NODE_URLS", ""),
        help="Optional JSON object mapping node_id to mesh base URL (env: WWAA_NODE_URLS).",
    )
    parser.add_argument(
        "--max-status-age",
        type=int,
        default=int(source.get("WWAA_MAX_STATUS_AGE", "24")),
        help="Maximum acceptable ledger status age in epochs (env: WWAA_MAX_STATUS_AGE).",
    )
    parser.add_argument(
        "--signed-delivery-timeout",
        type=float,
        default=parse_timeout_seconds(
            source.get("WWAA_SIGNED_DELIVERY_TIMEOUT_S", str(int(DEFAULT_SIGNED_DELIVERY_TIMEOUT))),
            name="WWAA_SIGNED_DELIVERY_TIMEOUT_S",
        ),
        help=(
            "Seconds to wait when delivering a signed decision "
            "(POST /owner/v1/approvals and policy-update delivery). "
            "Reads keep the 15 s budget (env: WWAA_SIGNED_DELIVERY_TIMEOUT_S)."
        ),
    )
    parser.add_argument(
        "--skip-selftest",
        action="store_true",
        default=False,
        help="Skip startup liboqs self-test (intended for test harnesses only).",
    )
    return parser


def config_from_cli(
    argv: Sequence[str] | None = None,
    *,
    env: Mapping[str, str] | None = None,
) -> tuple[OwnerConsoleConfig, bool]:
    """Parse CLI arguments and environment defaults into ``(config, skip_selftest)``."""
    args = build_arg_parser(env).parse_args(argv)
    ledger_url = args.ledger_url.strip() if args.ledger_url and args.ledger_url.strip() else None
    cfg = OwnerConsoleConfig(
        ui_bind=args.ui_bind,
        public_origin=args.public_origin,
        cold_socket=Path(args.cold_socket),
        genesis_file=Path(args.genesis_file),
        data_dir=Path(args.data_dir),
        ledger_url=ledger_url,
        node_urls=parse_node_urls_json(args.node_urls),
        max_status_age=args.max_status_age,
        signed_delivery_timeout=args.signed_delivery_timeout,
    )
    return cfg, bool(args.skip_selftest)


__all__ = [
    "DEFAULT_DATA_DIR",
    "DEFAULT_GENESIS_FILE",
    "DEFAULT_HTTP_TIMEOUT",
    "DEFAULT_LEDGER_URL",
    "DEFAULT_PUBLIC_ORIGIN",
    "DEFAULT_SIGNED_DELIVERY_TIMEOUT",
    "DEFAULT_UI_BIND",
    "OwnerConsoleConfig",
    "build_arg_parser",
    "config_from_cli",
    "normalize_origin",
    "parse_bind_address",
    "parse_node_urls_json",
    "parse_timeout_seconds",
]

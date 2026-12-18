"""Environment and CLI configuration for the ledger sequencer and validators.

Reads the environment variables declared in ``deploy/services.manifest.json``
and ``deploy/compose.protocol.yml`` (including ``WWAA_LISTEN``,
``WWAA_HOOKS_BIND``, ``WWAA_VALIDATOR_ID``, ``WWAA_KEYS_DIR``,
``WWAA_PUB_DIR``, ``WWAA_DEMO_HOOKS``) with explicit CLI equivalents for tests.

Every listener binds one explicit, non-wildcard IP/address (boundary rule 9
and service rules: wildcard binds such as ``0.0.0.0`` or ``::`` are refused).
This module never imports ``wwaa_core.crypto_pq.secret``.
"""

from __future__ import annotations

import ipaddress
import json
import os
import sys
import time
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Request, Response
from starlette.concurrency import run_in_threadpool
from wwaa_ledger.quorum import SigningProfile

from wwaa_services.agent_node.hooks_contract import HOOKS_ENV_VAR, HOOKS_PORT
from wwaa_services.ledger_node.contract import SEQUENCER_PORT, VALIDATOR_PORT

DEFAULT_DATA_DIR = Path("/var/lib/wwaa/data")
DEFAULT_KEYS_DIR = Path("/var/lib/wwaa/keys")
DEFAULT_PUB_DIR = Path("/var/lib/wwaa/pub")
DEFAULT_GENESIS_PATH = Path("/etc/wwaa/genesis/genesis.json")
DEFAULT_LINGER_MS = 150
DEFAULT_QUORUM_TIMEOUT_MS = 10_000
DEFAULT_MAX_STATUS_AGE = 24

def reject_wildcard_bind(address: str, *, label: str = "bind address") -> str:
    """Parse ``address`` as a literal IP address and refuse unspecified/wildcard binds.

    Uses ``ipaddress.ip_address`` so every equivalent spelling of an unspecified
    address (``0.0.0.0``, ``0``, ``0.0.0``, ``::``, ``::0``, ``0:0:0:0:0:0:0:0``,
    ``::ffff:0.0.0.0``) and non-literal names are refused (Ruling 12, finding 25).
    """
    cleaned = address.strip()
    if cleaned.startswith("[") and cleaned.endswith("]"):
        cleaned = cleaned[1:-1].strip()
    if not cleaned:
        raise ValueError(f"{label} must be an explicit non-wildcard IP address, got {address!r}")
    try:
        parsed = ipaddress.ip_address(cleaned)
    except ValueError as exc:
        raise ValueError(
            f"{label} must be an explicit non-wildcard IP address, got {address!r}"
        ) from exc
    if parsed.is_unspecified or (
        isinstance(parsed, ipaddress.IPv6Address)
        and parsed.ipv4_mapped is not None
        and parsed.ipv4_mapped.is_unspecified
    ):
        raise ValueError(
            f"{label} must be a non-wildcard, non-unspecified IP address, got {address!r}"
        )
    return str(parsed)


def parse_address_port(spec: str, *, default_port: int) -> tuple[str, int]:
    """Parse ``[tcp:]<address>:<port>`` or ``<address>`` into ``(address, port)``."""
    raw = spec.strip()
    if raw.startswith("tcp:"):
        raw = raw[4:]
    if not raw:
        raise ValueError("empty listen specification")
    if raw.startswith("["):
        end = raw.find("]")
        if end < 0:
            raise ValueError(f"malformed IPv6 bind spec: {spec!r}")
        addr = raw[1:end]
        rest = raw[end + 1 :]
        if rest.startswith(":"):
            port = int(rest[1:])
        elif not rest:
            port = default_port
        else:
            raise ValueError(f"malformed IPv6 bind spec: {spec!r}")
    elif raw.count(":") == 1:
        addr, port_str = raw.rsplit(":", 1)
        port = int(port_str)
    else:
        addr = raw
        port = default_port
    if not 1 <= port <= 65535:
        raise ValueError(f"port out of range: {port}")
    return reject_wildcard_bind(addr), port


def parse_listen_entries(raw: str) -> list[tuple[str, int]]:
    """Parse comma-separated ``WWAA_LISTEN`` entries (e.g. ``tcp:10.213.77.6:7200,...``)."""
    entries: list[tuple[str, int]] = []
    for part in raw.split(","):
        item = part.strip()
        if not item:
            continue
        entries.append(parse_address_port(item, default_port=SEQUENCER_PORT))
    return entries


def parse_validator_urls(raw: str) -> dict[str, str]:
    """Parse comma-separated ``validator_id=http://...`` pairs."""
    out: dict[str, str] = {}
    for part in raw.split(","):
        item = part.strip()
        if not item:
            continue
        if "=" not in item:
            raise ValueError(f"validator url entry must be id=url, got {item!r}")
        vid, url = item.split("=", 1)
        vid = vid.strip()
        url = url.strip()
        if not vid or not url:
            raise ValueError(f"invalid validator url entry: {item!r}")
        out[vid] = url.rstrip("/")
    return out


@dataclass(frozen=True, slots=True)
class SequencerConfig:
    """Runtime configuration for the keyless ledger sequencer process."""

    data_dir: Path
    genesis_path: Path
    bind_address: str
    port: int = SEQUENCER_PORT
    hooks_bind_address: str | None = None
    hooks_port: int = HOOKS_PORT
    demo_hooks: bool = False
    hooks_token: str = ""
    linger_ms: int = DEFAULT_LINGER_MS
    quorum_timeout_ms: int = DEFAULT_QUORUM_TIMEOUT_MS
    max_status_age: int = DEFAULT_MAX_STATUS_AGE
    validator_urls: Mapping[str, str] | None = None

    def __post_init__(self) -> None:
        reject_wildcard_bind(self.bind_address, label="sequencer bind_address")
        if self.hooks_bind_address is not None:
            reject_wildcard_bind(self.hooks_bind_address, label="hooks bind_address")
        if not 1 <= self.port <= 65535:
            raise ValueError(f"sequencer port out of range: {self.port}")
        if not 1 <= self.hooks_port <= 65535:
            raise ValueError(f"hooks port out of range: {self.hooks_port}")
        if self.linger_ms < 0:
            raise ValueError("linger_ms must be non-negative")
        if self.quorum_timeout_ms < 1:
            raise ValueError("quorum_timeout_ms must be positive")
        if self.max_status_age < 0:
            raise ValueError("max_status_age must be non-negative")


@dataclass(frozen=True, slots=True)
class ValidatorConfig:
    """Runtime configuration for one validator replica process."""

    validator_id: str
    keys_dir: Path
    data_dir: Path
    pub_dir: Path
    genesis_path: Path
    bind_address: str
    port: int = VALIDATOR_PORT
    signing_profile: SigningProfile = SigningProfile.PRODUCTION_128S

    def __post_init__(self) -> None:
        if not self.validator_id or not self.validator_id.strip():
            raise ValueError("validator_id must be non-empty")
        reject_wildcard_bind(self.bind_address, label="validator bind_address")
        if not 1 <= self.port <= 65535:
            raise ValueError(f"validator port out of range: {self.port}")


def sequencer_config_from_env(
    env: Mapping[str, str] | None = None,
    *,
    data_dir: str | Path | None = None,
    genesis_path: str | Path | None = None,
    bind_address: str | None = None,
    port: int | None = None,
    hooks_bind_address: str | None = None,
    hooks_port: int | None = None,
    demo_hooks: bool | None = None,
    hooks_token: str | None = None,
    linger_ms: int | None = None,
    quorum_timeout_ms: int | None = None,
    max_status_age: int | None = None,
    validator_urls: Mapping[str, str] | None = None,
) -> SequencerConfig:
    """Build ``SequencerConfig`` from manifest environment variables plus CLI overrides."""
    src = os.environ if env is None else env

    resolved_data = Path(data_dir or src.get("WWAA_DATA_DIR") or DEFAULT_DATA_DIR)
    resolved_genesis = Path(genesis_path or src.get("WWAA_GENESIS_PATH") or DEFAULT_GENESIS_PATH)

    listen_entries = parse_listen_entries(src["WWAA_LISTEN"]) if src.get("WWAA_LISTEN") else []
    seq_addr = bind_address or src.get("WWAA_SEQUENCER_BIND_ADDRESS")
    seq_port = port if port is not None else _opt_int(src.get("WWAA_SEQUENCER_PORT"))
    if seq_addr is None:
        if src.get("WWAA_SEQUENCER_BIND"):
            seq_addr, p = parse_address_port(src["WWAA_SEQUENCER_BIND"], default_port=SEQUENCER_PORT)
            seq_port = seq_port if seq_port is not None else p
        elif listen_entries:
            seq_addr, p = listen_entries[0]
            seq_port = seq_port if seq_port is not None else p
        else:
            seq_addr = "127.0.0.1"
    seq_port = SEQUENCER_PORT if seq_port is None else seq_port

    h_addr = hooks_bind_address or src.get("WWAA_HOOKS_BIND_ADDRESS")
    h_port = hooks_port if hooks_port is not None else _opt_int(src.get("WWAA_HOOKS_PORT"))
    if h_addr is None:
        if src.get("WWAA_HOOKS_BIND"):
            h_addr, hp = parse_address_port(src["WWAA_HOOKS_BIND"], default_port=HOOKS_PORT)
            h_port = h_port if h_port is not None else hp
        elif len(listen_entries) > 1:
            h_addr, hp = listen_entries[1]
            h_port = h_port if h_port is not None else hp
    h_port = HOOKS_PORT if h_port is None else h_port

    resolved_demo_hooks = (
        demo_hooks if demo_hooks is not None else (src.get(HOOKS_ENV_VAR) == "1")
    )
    resolved_hooks_token = (
        hooks_token if hooks_token is not None else src.get("WWAA_HOOKS_TOKEN", "")
    )
    resolved_linger = (
        linger_ms
        if linger_ms is not None
        else (_opt_int(src.get("WWAA_LINGER_MS")) if src.get("WWAA_LINGER_MS") else DEFAULT_LINGER_MS)
    )
    resolved_timeout = (
        quorum_timeout_ms
        if quorum_timeout_ms is not None
        else (
            _opt_int(src.get("WWAA_QUORUM_TIMEOUT_MS"))
            if src.get("WWAA_QUORUM_TIMEOUT_MS")
            else DEFAULT_QUORUM_TIMEOUT_MS
        )
    )
    resolved_max_age = (
        max_status_age
        if max_status_age is not None
        else (
            _opt_int(src.get("WWAA_MAX_STATUS_AGE"))
            if src.get("WWAA_MAX_STATUS_AGE")
            else DEFAULT_MAX_STATUS_AGE
        )
    )
    resolved_vurls: Mapping[str, str] | None = validator_urls
    if resolved_vurls is None and src.get("WWAA_VALIDATOR_URLS"):
        resolved_vurls = parse_validator_urls(src["WWAA_VALIDATOR_URLS"])

    assert resolved_linger is not None
    assert resolved_timeout is not None
    assert resolved_max_age is not None

    return SequencerConfig(
        data_dir=resolved_data,
        genesis_path=resolved_genesis,
        bind_address=seq_addr,
        port=seq_port,
        hooks_bind_address=h_addr,
        hooks_port=h_port,
        demo_hooks=resolved_demo_hooks,
        hooks_token=resolved_hooks_token,
        linger_ms=resolved_linger,
        quorum_timeout_ms=resolved_timeout,
        max_status_age=resolved_max_age,
        validator_urls=resolved_vurls,
    )


def validator_config_from_env(
    env: Mapping[str, str] | None = None,
    *,
    validator_id: str | None = None,
    keys_dir: str | Path | None = None,
    data_dir: str | Path | None = None,
    pub_dir: str | Path | None = None,
    genesis_path: str | Path | None = None,
    bind_address: str | None = None,
    port: int | None = None,
    signing_profile: SigningProfile | str | None = None,
) -> ValidatorConfig:
    """Build ``ValidatorConfig`` from manifest environment variables plus CLI overrides."""
    src = os.environ if env is None else env
    resolved_id = validator_id or src.get("WWAA_VALIDATOR_ID") or src.get("WWAA_SERVICE") or ""
    if not resolved_id:
        raise ValueError("WWAA_VALIDATOR_ID (or --validator-id) is required")

    resolved_keys = Path(keys_dir or src.get("WWAA_KEYS_DIR") or DEFAULT_KEYS_DIR)
    resolved_data = Path(data_dir or src.get("WWAA_DATA_DIR") or DEFAULT_DATA_DIR)
    resolved_pub = Path(pub_dir or src.get("WWAA_PUB_DIR") or DEFAULT_PUB_DIR)
    resolved_genesis = Path(genesis_path or src.get("WWAA_GENESIS_PATH") or DEFAULT_GENESIS_PATH)

    listen_entries = parse_listen_entries(src["WWAA_LISTEN"]) if src.get("WWAA_LISTEN") else []
    val_addr = bind_address or src.get("WWAA_BIND_ADDRESS")
    val_port = port if port is not None else _opt_int(src.get("WWAA_PORT"))
    if val_addr is None:
        if listen_entries:
            val_addr, p = listen_entries[0]
            val_port = val_port if val_port is not None else p
        else:
            val_addr = "127.0.0.1"
    val_port = VALIDATOR_PORT if val_port is None else val_port

    raw_profile = signing_profile or src.get("WWAA_SIGNING_PROFILE") or SigningProfile.PRODUCTION_128S
    resolved_profile = SigningProfile.parse(raw_profile)

    return ValidatorConfig(
        validator_id=resolved_id,
        keys_dir=resolved_keys,
        data_dir=resolved_data,
        pub_dir=resolved_pub,
        genesis_path=resolved_genesis,
        bind_address=val_addr,
        port=val_port,
        signing_profile=resolved_profile,
    )


def install_json_request_logging(app: FastAPI, *, service_id: str) -> FastAPI:
    """Install one-JSON-line-per-request stdout logging with zero secret material.

    Does not add, rename, or remove any route (boundary rule 12).
    """

    @app.middleware("http")
    async def _log_json_request(request: Request, call_next: Any) -> Response:
        started = time.monotonic()
        status_code = 500
        try:
            response: Response = await call_next(request)
            status_code = response.status_code
            return response
        finally:
            elapsed_ms = int((time.monotonic() - started) * 1000)
            entry = {
                "service": service_id,
                "method": request.method,
                "path": request.url.path,
                "status": status_code,
                "duration_ms": elapsed_ms,
            }
            sys.stdout.write(json.dumps(entry, sort_keys=True, ensure_ascii=True) + "\n")
            sys.stdout.flush()

    return app


class _AsyncThreadpoolBackendProxy:
    """Wrap a synchronous FastAPI backend so contract ``_invoke`` runs methods off the event loop (TMO-07)."""

    def __init__(self, target: Any) -> None:
        self._target = target

    def __getattr__(self, name: str) -> Any:
        attr = getattr(self._target, name)
        if not callable(attr):
            return attr

        async def _offloaded(*args: Any, **kwargs: Any) -> Any:
            return await run_in_threadpool(attr, *args, **kwargs)

        return _offloaded


def async_threadpool_backend(target: Any) -> Any:
    """Return an async proxy that runs ``target``'s sync methods in Starlette's threadpool."""
    return _AsyncThreadpoolBackendProxy(target)


def _opt_int(value: str | None) -> int | None:
    if value is None or not value.strip():
        return None
    return int(value.strip())


__all__ = [
    "DEFAULT_DATA_DIR",
    "DEFAULT_GENESIS_PATH",
    "DEFAULT_KEYS_DIR",
    "DEFAULT_LINGER_MS",
    "DEFAULT_MAX_STATUS_AGE",
    "DEFAULT_PUB_DIR",
    "DEFAULT_QUORUM_TIMEOUT_MS",
    "SequencerConfig",
    "ValidatorConfig",
    "async_threadpool_backend",
    "install_json_request_logging",
    "parse_address_port",
    "parse_listen_entries",
    "parse_validator_urls",
    "reject_wildcard_bind",
    "sequencer_config_from_env",
    "validator_config_from_env",
]

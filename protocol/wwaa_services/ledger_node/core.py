"""In-process ledger cluster assembly (one keyless sequencer + three validators).

Wires one real ``SequencerService`` and three real ``ValidatorService``
instances through the frozen contract FastAPI apps, ``SequencerClient``,
``ValidatorClient``, ``SequencerHooksClient``, and ``SyncASGITransport``.

Uses real SLH-DSA cryptography, real 0600 validator key files, real
``validator_public_key.json`` exports, real SQLite journals and vote stores,
and real genesis records — with zero test-only shortcuts that the real
processes do not have. Defaults to the labelled ``test-128f`` signing profile
for fast-tier suites (plan ruling 9); pass ``signing_profile="production-128s"``
for production-profile tests.
"""

from __future__ import annotations

import shutil
import tempfile
from collections.abc import Callable, Mapping
from pathlib import Path
from types import TracebackType

import httpx
from fastapi import FastAPI
from wwaa_ledger.checkpoint import FinalizedCheckpoint
from wwaa_ledger.quorum import SigningProfile

from wwaa_services.agent_node.hooks_contract import SequencerHooksClient
from wwaa_services.bootstrap.genesis import Genesis
from wwaa_services.ledger_node.config import SequencerConfig, ValidatorConfig
from wwaa_services.ledger_node.contract import (
    SequencerClient,
    SyncASGITransport,
    ValidatorClient,
)
from wwaa_services.ledger_node.sequencer.service import SequencerService
from wwaa_services.ledger_node.validator.service import ValidatorService

DEFAULT_VALIDATOR_IDS: tuple[str, ...] = ("validator-1", "validator-2", "validator-3")


class _SwitchableASGITransport(httpx.BaseTransport):
    """Wraps ``SyncASGITransport`` so tests can simulate a stopped validator cleanly."""

    def __init__(self, app: FastAPI, *, label: str) -> None:
        self._inner = SyncASGITransport(app)
        self._label = label
        self.online = True

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        if not self.online:
            raise httpx.ConnectError(f"validator {self._label!r} is stopped", request=request)
        return self._inner.handle_request(request)


class InProcessLedger:
    """In-process assembly of one sequencer and three validators for fast-tier tests.

    Typical usage::

        ledger = InProcessLedger(
            genesis_factory=lambda val_pubs: build_my_genesis(val_pubs),
            signing_profile=SigningProfile.TEST_128F,
        )
        ledger.start()
        try:
            health = ledger.client.get_healthz()
        finally:
            ledger.stop()

    Callers that already built ``genesis`` against pre-existing validator key
    directories can pass ``genesis=...`` and ``validator_keys_dirs=...``.
    """

    def __init__(
        self,
        *,
        genesis: Genesis | None = None,
        genesis_factory: Callable[[dict[str, Path]], Genesis] | None = None,
        validator_keys_dirs: Mapping[str, Path] | None = None,
        validator_ids: tuple[str, ...] = DEFAULT_VALIDATOR_IDS,
        signing_profile: SigningProfile | str = SigningProfile.TEST_128F,
        demo_hooks: bool = True,
        hooks_token: str = "ledger-demo-hooks-token",
        linger_ms: int = 0,
        quorum_timeout_ms: int = 60000,
        max_status_age: int = 24,
        base_dir: Path | None = None,
    ) -> None:
        if genesis is None and genesis_factory is None:
            raise ValueError("either genesis or genesis_factory must be provided")
        if genesis is not None and genesis_factory is not None:
            raise ValueError("pass either genesis or genesis_factory, not both")

        self._initial_genesis = genesis
        self._genesis_factory = genesis_factory
        self._external_keys_dirs = None if validator_keys_dirs is None else dict(validator_keys_dirs)
        self._validator_ids = tuple(validator_ids)
        self.signing_profile = SigningProfile.parse(signing_profile)
        self.demo_hooks = demo_hooks
        self.hooks_token = hooks_token
        self.linger_ms = linger_ms
        self.quorum_timeout_ms = quorum_timeout_ms
        self.max_status_age = max_status_age

        self._owns_dir = base_dir is None
        self.base_dir: Path = (
            Path(tempfile.mkdtemp(prefix="wwaa-ledger-")) if base_dir is None else Path(base_dir)
        )
        self.base_dir.mkdir(parents=True, exist_ok=True)

        self._genesis: Genesis | None = None
        self._validators: dict[str, ValidatorService] = {}
        self._validator_apps: dict[str, FastAPI] = {}
        self._validator_transports: dict[str, _SwitchableASGITransport] = {}
        self._validator_clients: dict[str, ValidatorClient] = {}
        self._sequencer: SequencerService | None = None
        self._sequencer_app: FastAPI | None = None
        self._hooks_app: FastAPI | None = None
        self._client: SequencerClient | None = None
        self._hooks_client: SequencerHooksClient | None = None
        self._started = False

    def start(self) -> InProcessLedger:
        """Start the three validators, write/load genesis, and start the sequencer."""
        if self._started:
            return self

        genesis_path = self.base_dir / "genesis" / "genesis.json"
        genesis_path.parent.mkdir(parents=True, exist_ok=True)

        # 1. Start validators first so each generates/loads 0600 keys and exports its public record.
        val_pub_dirs: dict[str, Path] = {}
        for idx, vid in enumerate(self._validator_ids):
            keys_dir = (
                self._external_keys_dirs[vid]
                if self._external_keys_dirs is not None and vid in self._external_keys_dirs
                else self.base_dir / "keys" / vid
            )
            data_dir = self.base_dir / "data" / vid
            pub_dir = self.base_dir / "pub" / vid
            vcfg = ValidatorConfig(
                validator_id=vid,
                keys_dir=keys_dir,
                data_dir=data_dir,
                pub_dir=pub_dir,
                genesis_path=genesis_path,
                bind_address=f"127.0.0.{10 + idx}",
                port=7300,
                signing_profile=self.signing_profile,
            )
            svc = ValidatorService(vcfg)
            self._validators[vid] = svc
            val_pub_dirs[vid] = pub_dir

        # 2. Obtain Genesis and write canonical genesis.json for validators & sequencer to load.
        if self._initial_genesis is not None:
            resolved_genesis = self._initial_genesis
        else:
            assert self._genesis_factory is not None
            resolved_genesis = self._genesis_factory(val_pub_dirs)
        genesis_path.write_bytes(resolved_genesis.canonical_bytes)
        self._genesis = resolved_genesis

        # 3. Wire validator apps + switchable ASGI transports + ValidatorClients.
        for vid, svc in self._validators.items():
            app = svc.create_app()
            transport = _SwitchableASGITransport(app, label=vid)
            self._validator_apps[vid] = app
            self._validator_transports[vid] = transport
            self._validator_clients[vid] = ValidatorClient(
                f"http://{vid}:7300",
                transport=transport,
            )

        # 4. Start keyless sequencer wired to validator clients, and finalise Block 0.
        seq_cfg = SequencerConfig(
            data_dir=self.base_dir / "data" / "ledger-sequencer",
            genesis_path=genesis_path,
            bind_address="127.0.0.1",
            port=7200,
            hooks_bind_address="127.0.0.1",
            hooks_port=7900,
            demo_hooks=self.demo_hooks,
            hooks_token=self.hooks_token,
            linger_ms=self.linger_ms,
            quorum_timeout_ms=self.quorum_timeout_ms,
            max_status_age=self.max_status_age,
        )
        self._sequencer = SequencerService(
            seq_cfg,
            validator_clients=self._validator_clients,
        )
        self._sequencer.start()
        self._sequencer.wait_for_final_delivery(timeout=15.0)
        self._sequencer_app = self._sequencer.create_app()
        self._hooks_app = self._sequencer.create_hooks_app(enabled=self.demo_hooks)

        self._client = SequencerClient(
            "http://ledger-sequencer:7200",
            transport=SyncASGITransport(self._sequencer_app),
        )
        if self.demo_hooks:
            self._hooks_client = SequencerHooksClient(
                "http://ledger-sequencer:7900",
                token=self.hooks_token,
                transport=SyncASGITransport(self._hooks_app),
            )
        self._started = True
        return self

    def stop(self) -> None:
        """Stop clients and services and remove owned temporary directories."""
        if self._client is not None:
            self._client.close()
            self._client = None
        if self._hooks_client is not None:
            self._hooks_client.close()
            self._hooks_client = None
        for vc in self._validator_clients.values():
            vc.close()
        self._validator_clients.clear()
        if self._sequencer is not None:
            self._sequencer.close()
            self._sequencer = None
        for svc in self._validators.values():
            svc.close()
        self._validators.clear()
        self._validator_apps.clear()
        self._validator_transports.clear()
        self._sequencer_app = None
        self._hooks_app = None
        self._started = False
        if self._owns_dir and self.base_dir.exists():
            shutil.rmtree(self.base_dir, ignore_errors=True)

    def __enter__(self) -> InProcessLedger:
        return self.start()

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.stop()

    @property
    def client(self) -> SequencerClient:
        """Blocking ``SequencerClient`` wired to the in-process sequencer."""
        if self._client is None:
            raise RuntimeError("InProcessLedger is not started")
        return self._client

    @property
    def sequencer_client(self) -> SequencerClient:
        """Alias for ``client``."""
        return self.client

    @property
    def hooks_client(self) -> SequencerHooksClient | None:
        """Blocking ``SequencerHooksClient`` when ``demo_hooks=True``, else ``None``."""
        return self._hooks_client

    @property
    def validator_clients(self) -> dict[str, ValidatorClient]:
        """Mapping of ``validator_id -> ValidatorClient`` for direct validator probes."""
        return dict(self._validator_clients)

    @property
    def genesis(self) -> Genesis:
        """Loaded ``Genesis`` record for this cluster."""
        if self._genesis is None:
            raise RuntimeError("InProcessLedger is not started")
        return self._genesis

    @property
    def sequencer_app(self) -> FastAPI:
        if self._sequencer_app is None:
            raise RuntimeError("InProcessLedger is not started")
        return self._sequencer_app

    @property
    def hooks_app(self) -> FastAPI:
        if self._hooks_app is None:
            raise RuntimeError("InProcessLedger is not started")
        return self._hooks_app

    @property
    def validator_apps(self) -> dict[str, FastAPI]:
        return dict(self._validator_apps)

    def stop_validator(self, validator_id: str) -> None:
        """Simulate stopping ``validator_id`` (its transport refuses connections)."""
        if self._sequencer is not None:
            self._sequencer.wait_for_final_delivery(timeout=15.0)
        self._validator_transports[validator_id].online = False

    def start_validator(self, validator_id: str) -> None:
        """Restore reachability for ``validator_id``."""
        if self._sequencer is not None:
            self._sequencer.wait_for_final_delivery(timeout=15.0)
        self._validator_transports[validator_id].online = True

    def retry_pending(self, *, wait_ms: int | None = None) -> FinalizedCheckpoint | None:
        """Retry finalising any pending block on the sequencer."""
        if self._sequencer is None:
            raise RuntimeError("InProcessLedger is not started")
        return self._sequencer.retry_pending(wait_ms=wait_ms)

    def wait_for_final_delivery(self, timeout: float | None = None) -> bool:
        """Wait for all scheduled background final deliveries and catch-ups to finish."""
        if self._sequencer is None:
            raise RuntimeError("InProcessLedger is not started")
        return self._sequencer.wait_for_final_delivery(timeout=timeout)

    def hold_batcher(self) -> None:
        """Pause batch release so test threads can enqueue deterministically before cutting."""
        if self._sequencer is None:
            raise RuntimeError("InProcessLedger is not started")
        self._sequencer.hold_batcher()

    def release_batcher(self) -> None:
        """Release a paused batcher to cut all queued items into one block."""
        if self._sequencer is None:
            raise RuntimeError("InProcessLedger is not started")
        self._sequencer.release_batcher()

    def batch_queue_size(self) -> int:
        """Return the number of requests currently waiting in the batcher queue."""
        if self._sequencer is None:
            raise RuntimeError("InProcessLedger is not started")
        return self._sequencer.batch_queue_size()

    def wait_for_batch_queue(self, count: int) -> None:
        """Block on the batch condition until at least ``count`` requests are queued."""
        if self._sequencer is None:
            raise RuntimeError("InProcessLedger is not started")
        self._sequencer.wait_for_batch_queue(count)


__all__ = [
    "DEFAULT_VALIDATOR_IDS",
    "InProcessLedger",
]

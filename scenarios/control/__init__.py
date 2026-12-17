"""WWAA-PoC demo control page package (harness plane).

Public entry points for tests, deployment, and sibling harness packages:
- ``create_app``: FastAPI application factory accepting any ``ControlPort``.
- ``ControlPort``: narrow ``Protocol`` defining the calls the control page makes.
- ``InMemoryControlPort``: in-memory fixture adapter for tests and standalone mode.
- ``HttpControlPort``: live HTTP adapter for the ``hooks`` and ``harness`` networks.
- ``ControlSettings``, ``ControlEndpoints``: environment configuration.
- ``ATTACK_SPECS``, ``ATTACK_ORDER``, ``CLOCK_STEP_KEYS``: static catalog.
- ``HTMX_INTEGRITY``: pinned SRI hash of the vendored htmx script.
"""

from scenarios.control.app import HTMX_INTEGRITY, create_app
from scenarios.control.catalog import (
    ATTACK_ORDER,
    ATTACK_SPECS,
    CLOCK_STEP_KEYS,
    ClockPresetView,
    build_clock_presets,
    compute_clock_delta,
)
from scenarios.control.config import (
    DEFAULT_FIXTURE_STATE,
    DEFAULT_PUBLIC_ORIGIN,
    DEFAULT_UI_BIND,
    ControlEndpoints,
    ControlSettings,
    normalize_origin,
    parse_bind,
)
from scenarios.control.fixture_port import FixtureStateName, InMemoryControlPort
from scenarios.control.http_port import HttpControlPort
from scenarios.control.models import (
    AttackId,
    AttackResult,
    AttackSpec,
    AttackStatus,
    ClockAdvanceResult,
    ClockState,
    ClockStepKey,
    ControlDisabledError,
    ControlPortError,
    ControlSnapshot,
    ExitDrillResult,
    ExitDrillState,
    ExitDrillStatus,
    FaultKind,
    FaultResult,
    FaultState,
    FaultTarget,
    JournalEntry,
)
from scenarios.control.port import ControlPort

__all__ = [
    "ATTACK_ORDER",
    "ATTACK_SPECS",
    "CLOCK_STEP_KEYS",
    "DEFAULT_FIXTURE_STATE",
    "DEFAULT_PUBLIC_ORIGIN",
    "DEFAULT_UI_BIND",
    "HTMX_INTEGRITY",
    "AttackId",
    "AttackResult",
    "AttackSpec",
    "AttackStatus",
    "ClockAdvanceResult",
    "ClockPresetView",
    "ClockState",
    "ClockStepKey",
    "ControlDisabledError",
    "ControlEndpoints",
    "ControlPort",
    "ControlPortError",
    "ControlSettings",
    "ControlSnapshot",
    "ExitDrillResult",
    "ExitDrillState",
    "ExitDrillStatus",
    "FaultKind",
    "FaultResult",
    "FaultState",
    "FaultTarget",
    "FixtureStateName",
    "HttpControlPort",
    "InMemoryControlPort",
    "JournalEntry",
    "build_clock_presets",
    "compute_clock_delta",
    "create_app",
    "normalize_origin",
    "parse_bind",
]

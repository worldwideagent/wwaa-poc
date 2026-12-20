"""Offline SDK acceptance tests against a fresh recording for each test."""

from __future__ import annotations

import sys
from collections.abc import Iterator
from pathlib import Path

import pytest

_SDK_ROOT = str(Path(__file__).resolve().parents[2] / "sdk")
if _SDK_ROOT not in sys.path:
    sys.path.insert(0, _SDK_ROOT)

from tests.e2e.stack_api import RecordedStack  # noqa: E402


@pytest.fixture
def stack() -> Iterator[RecordedStack]:
    """The default pytest run is network-less. Live checks use tools/live_acceptance.py."""
    stub = RecordedStack()
    try:
        yield stub
    finally:
        stub.close()

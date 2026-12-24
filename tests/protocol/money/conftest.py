"""Shared fixtures for money arithmetic tests."""

import json
from pathlib import Path

import pytest
from hypothesis import settings

# No per-example time limit: on a busy machine it fails correct arithmetic.
settings.register_profile("money", database=None, deadline=None)
settings.load_profile("money")


@pytest.fixture(scope="session")
def golden() -> dict:
    """Load the independently generated golden-number fixture."""
    root = Path(__file__).resolve().parents[3]
    path = root / "tests/fixtures/contract/golden_numbers.json"
    return json.loads(path.read_text(encoding="utf-8"))

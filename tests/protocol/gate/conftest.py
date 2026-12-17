"""Pytest session fixture exposing the real-PQ ``GateKeyRing``."""

from __future__ import annotations

import pytest

from tests.protocol.gate.helpers import GateKeyRing, build_keyring


@pytest.fixture(scope="session")
def keyring() -> GateKeyRing:
    """Create session-scoped real SLH-DSA-128s/128f keys and root mandates once."""
    return build_keyring()

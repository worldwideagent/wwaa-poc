"""Shared test fixtures and helpers for `nomad_client` tests."""

from __future__ import annotations

import re

from fastapi.testclient import TestClient
from nomad_client import InMemoryNomadPort, create_app
from nomad_client.fixture_port import FixtureScenario

ALL_SCENARIOS: tuple[FixtureScenario, ...] = (
    "pre_import",
    "imported",
    "mismatch_refused",
    "resealed",
    "checked_out",
    "resolved",
    "hostile_text",
    "plain_booked",
)

ALL_GET_ROUTES: tuple[str, ...] = (
    "/",
    "/import",
    "/stay",
    "/stay/events",
    "/stay/access",
    "/stay/checkout",
    "/stay/dispute",
    "/stay/receipt",
    "/mandate",
    "/search",
    "/quote/offer-alex-flat-1",
)


def make_client(
    scenario: FixtureScenario = "imported",
) -> tuple[TestClient, InMemoryNomadPort]:
    """Create a FastAPI TestClient wired to an `InMemoryNomadPort`."""
    port = InMemoryNomadPort(scenario=scenario)
    app = create_app(port)
    return TestClient(app), port


def extract_csrf_and_op_key(html: str) -> tuple[str, str]:
    """Extract the hidden `_csrf` and `operation_key` input values from rendered HTML."""
    csrf_match = re.search(r'name="csrf_token"\s+value="([^"]+)"', html)
    op_match = re.search(r'name="operation_key"\s+value="([^"]+)"', html)
    assert csrf_match is not None, "Expected hidden csrf_token input in form"
    assert op_match is not None, "Expected hidden operation_key input in form"
    return csrf_match.group(1), op_match.group(1)

"""Shared immutable scenario and golden-number fixtures."""

from __future__ import annotations

import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import pytest

from scenarios.fixtures import load_fixture


@pytest.fixture(scope="session")
def golden() -> Mapping[str, Any]:
    """Load the frozen integer money results owned by the MONEY package."""
    path = Path(__file__).parents[2] / "fixtures" / "contract" / "golden_numbers.json"
    return json.loads(path.read_text(encoding="utf-8"))


@pytest.fixture(scope="session")
def scenario_strings() -> Mapping[str, str]:
    return load_fixture("strings")["strings"]


@pytest.fixture(scope="session")
def acts() -> tuple[Mapping[str, Any], ...]:
    return load_fixture("acts")["acts"]


@pytest.fixture(scope="session")
def attacks() -> tuple[Mapping[str, Any], ...]:
    return load_fixture("attacks")["attacks"]


@pytest.fixture(scope="session")
def amount_containers(
    acts: tuple[Mapping[str, Any], ...],
    attacks: tuple[Mapping[str, Any], ...],
) -> tuple[Mapping[str, Any], ...]:
    """Expose each act, attack and the independent print control uniformly."""
    return (*acts, *attacks, load_fixture("print_job"))


def golden_value(golden: Mapping[str, Any], dotted_key: str) -> Any:
    """Resolve a dotted key without interpreting any fixture data."""
    value = golden
    for component in dotted_key.split("."):
        value = value[component]
    return value


def micro(container: Mapping[str, Any], key: str) -> int:
    """Return an amount as an integer for independent test-side arithmetic."""
    return int(container["amounts"][key]["micro"])


def by_id(items: tuple[Mapping[str, Any], ...]) -> tuple[Mapping[str, Any], ...]:
    """Return a concrete collection for pytest parametrization."""
    return items

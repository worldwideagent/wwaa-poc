"""Shared fixtures and vector loading helpers for tests/verify2."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

VECTORS_DIR: Path = Path(__file__).resolve().parents[2] / "protocol" / "schemas" / "vectors"


def load_vector_file(filename: str) -> dict[str, Any]:
    path = VECTORS_DIR / filename
    return json.loads(path.read_bytes().decode("utf-8"))


@pytest.fixture(scope="session")
def fips205_vectors() -> dict[str, Any]:
    return load_vector_file("fips205_sigver.v1.json")


@pytest.fixture(scope="session")
def jcs_vectors() -> dict[str, Any]:
    return load_vector_file("jcs.v1.json")


@pytest.fixture(scope="session")
def digest_vectors() -> dict[str, Any]:
    return load_vector_file("digest.v1.json")


@pytest.fixture(scope="session")
def merkle_vectors() -> dict[str, Any]:
    return load_vector_file("merkle.v1.json")

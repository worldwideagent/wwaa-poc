"""Test client for the guest UI. The public origin matches Starlette's test host."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient
from wwaaa_client.app import create_app
from wwaaa_client.fixture import FixturePort
from wwaaa_client.settings import Settings


def demo_settings() -> Settings:
    """Settings whose public origin is the host the test client sends."""
    return Settings(
        ui_bind="127.0.0.1:8081",
        node_url="",
        app_token="",
        public_origin="http://testserver",
    )


def client_at(state: str) -> tuple[TestClient, FixturePort]:
    """A client whose port is parked on one Act 1 beat."""
    port = FixturePort.at(state)
    return TestClient(create_app(port, demo_settings())), port


@pytest.fixture
def port() -> FixturePort:
    """A ready fixture. Mutations stay on this object."""
    return FixturePort.at("ready")


@pytest.fixture
def client(port: FixturePort) -> TestClient:
    """Test client bound to ``port``."""
    return TestClient(create_app(port, demo_settings()))

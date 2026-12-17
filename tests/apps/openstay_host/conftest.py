"""Shared app-client helpers; no protocol package is installed in this test image."""

import re
from collections.abc import Callable, Iterator

import pytest
from fastapi.testclient import TestClient
from openstay_host import FixtureState, HostDataPort, InMemoryHostDataPort, create_app

ClientFactory = Callable[[FixtureState | str, HostDataPort | None], TestClient]


@pytest.fixture
def client_factory() -> Iterator[ClientFactory]:
    clients: list[TestClient] = []

    def make(
        state: FixtureState | str = FixtureState.DRAFT,
        port: HostDataPort | None = None,
    ) -> TestClient:
        client = TestClient(create_app(port or InMemoryHostDataPort(state), public_origin="http://testserver"))
        client.__enter__()
        clients.append(client)
        return client

    yield make
    for client in clients:
        client.__exit__(None, None, None)


@pytest.fixture
def client(client_factory: ClientFactory) -> TestClient:
    return client_factory()


def csrf_token(client: TestClient, path: str = "/stays") -> str:
    """Establish a form session and read its rendered synchroniser token."""
    response = client.get(path)
    assert response.status_code == 200
    match = re.search(r'name="csrf_token" value="([^"]+)"', response.text)
    assert match is not None
    return match.group(1)

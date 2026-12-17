"""Process health is local, cookie-free and independent of node availability."""

import httpx
from conftest import ClientFactory
from fastapi.testclient import TestClient
from openstay_host import create_app
from openstay_host.sdk_adapter import SdkHostDataPort
from test_sdk_adapter import make_rig


def test_standalone_health_has_minimal_body_and_no_cookie(client: TestClient) -> None:
    response = client.get("/healthz")
    assert response.status_code == 200
    assert response.json() == {"application": "openstay_host", "mode": "standalone"}
    assert response.headers["cache-control"] == "no-store"
    assert "set-cookie" not in response.headers


def test_node_health_reports_successful_last_contact(client_factory: ClientFactory) -> None:
    rig = make_rig(client_factory)
    response = rig.client.get("/healthz")
    assert response.status_code == 200
    assert response.json() == {
        "application": "openstay_host",
        "mode": "node",
        "node_contact_succeeded": True,
    }
    assert response.headers["cache-control"] == "no-store"
    assert "set-cookie" not in response.headers


def test_unreachable_node_health_is_200_and_makes_no_node_request() -> None:
    calls: list[httpx.Request] = []

    def unreachable(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        raise httpx.ConnectError("offline", request=request)

    port = SdkHostDataPort("http://sam-node:7100", "token", transport=httpx.MockTransport(unreachable))
    client = TestClient(create_app(port, public_origin="http://testserver"))
    try:
        response = client.get("/healthz")
        assert response.status_code == 200
        assert response.json() == {
            "application": "openstay_host",
            "mode": "node",
            "node_contact_succeeded": False,
        }
        assert response.headers["cache-control"] == "no-store"
        assert "set-cookie" not in response.headers
        assert calls == []
    finally:
        client.close()
        port.close()

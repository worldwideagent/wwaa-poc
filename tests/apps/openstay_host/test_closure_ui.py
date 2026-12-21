"""Exercise the v5.6 view through the SDK, without loading any protocol code."""

import httpx
from conftest import csrf_token
from fastapi.testclient import TestClient
from openstay_host import InMemoryHostDataPort, create_app
from wwaa_app_sdk.closure import PROFILE, ROOT, ClosureClient


def test_checkout_status_and_explicit_close():
    op = "1" * 32
    calls = []
    item = {
        "operation_id": op,
        "target": "A",
        "intent_digest": "test-intent",
        "disposition": "PENDING",
        "available": 2,
        "closed": False,
        "next_check": "2026-12-21T00:00:00Z",
        "recovery": "UNRESOLVED",
    }

    def service(request):
        calls.append((request.method, request.url.path))
        assert request.headers.get("authorization") == "Bearer test-grant"
        if request.method == "POST":
            assert request.url.path == f"{ROOT}/{op}/CLOSE"
            assert b"test-intent" in request.content
            item.update(disposition="FENCED_UNUSED", closed=True, available=10, next_check=None)
        if request.url.path == ROOT:
            return httpx.Response(200, json={"profile": PROFILE, "operations": [item]})
        return httpx.Response(200, json=item)

    transport = httpx.MockTransport(service)
    client = httpx.Client(base_url="http://testserver", transport=transport)
    closure = ClosureClient("test-grant", client=client)
    app = create_app(InMemoryHostDataPort(), closure=closure, public_origin="http://testserver")
    path = "/stays/closure"
    with TestClient(app) as browser:
        token = csrf_token(browser, path)
        assert "Delivery uncertain" in browser.get(path).text
        command = {"operation_id": op, "action": "CLOSE", "digest": "test-intent"}
        assert browser.post(path, data=command).status_code == 403
        assert calls == [("GET", ROOT), ("GET", ROOT)]
        page = browser.post(path, data={**command, "csrf_token": token})
        assert "Closed before delivery" in page.text and "test-grant" not in page.text
        export = browser.get(f"{path}/{op}/evidence")
        assert export.json()["disposition"] == "FENCED_UNUSED"
        assert export.headers["cache-control"] == "no-store"
        assert calls[2:] == [("POST", f"{ROOT}/{op}/CLOSE"), ("GET", ROOT), ("GET", f"{ROOT}/{op}/status")]


def test_checkout_requires_explicit_opt_in(client):
    assert client.get("/stays/closure").status_code == 404

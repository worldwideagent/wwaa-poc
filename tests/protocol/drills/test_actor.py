"""The demo listener is closed by default and serializes fixed local drills."""

from fastapi.testclient import TestClient

from wwaa_services.drills import __main__ as actor


def test_actor_requires_an_enabled_listener_distinct_authorization_and_key(monkeypatch):
    called = []

    def check(name):
        called.append(name)
        return {"status": "passed", "verdict": "DENY", "observed_outcome": "refused", "reason_codes": []}

    monkeypatch.setattr(actor, "run_check", check)
    route = "/v1/redteam/rt1"
    for enabled, secret in ((False, "demo"), (True, "")):
        with TestClient(actor.build_app(enabled, secret)) as client:
            assert client.get("/healthz").json()["enabled"] is False
            assert client.post(route).status_code == 404
    with TestClient(actor.build_app(True, "demo")) as client:
        headers = {"Authorization": "Bearer demo"}
        assert client.post(route).status_code == 401
        assert client.post(route, headers=headers).status_code == 400
        headers["Idempotency-Key"] = "trial"
        assert client.post(route + "?other=rt2", headers=headers).status_code == 400
        assert client.post(route, headers=headers, content=b"input").status_code == 400
        assert client.post("/v1/redteam/rt7", headers=headers).status_code == 404
        first = client.post(route, headers=headers).json()
        assert first["attack_id"] == "rt1"
        assert client.post(route, headers=headers).json() == first
        assert client.post("/v1/redteam/rt2", headers=headers).status_code == 409
    assert called == ["rt1"]

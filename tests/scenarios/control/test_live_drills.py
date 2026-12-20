"""Public Act 4 forms must report only the configured actor's evidence."""

import httpx
import pytest
from fastapi.testclient import TestClient

from scenarios.control.app import create_app
from scenarios.control.catalog import ATTACK_ORDER, ATTACK_SPECS
from scenarios.control.config import ControlSettings
from scenarios.control.http_port import HttpControlPort
from tests.scenarios.control.conftest import auth_headers, fetch_csrf_token

pytestmark = [pytest.mark.unit]


def _live(response, *, enabled=True):
    settings = ControlSettings.from_env({
        "WWAA_CONTROL_TOKEN": "private-control-token",
        "WWAA_SEQUENCER_HOOK_URL": "http://ledger-sequencer:7900",
        "WWAA_REDTEAM_URL": "http://redteam-actor:7700",
        "WWAA_GUEST_ORIGIN": "http://guest.localhost:18081",
        "WWAA_NOMAD_ORIGIN": "http://nomad.localhost:18083",
    })
    calls = []

    def handle(request):
        if request.url.host == "ledger-sequencer":
            assert request.method == "GET" and request.url.path == "/demo/v1/log"
            return httpx.Response(200 if enabled else 404, json={"entries": []})
        assert request.url.host == "redteam-actor"
        calls.append(request)
        return response(request)

    port = HttpControlPort(
        endpoints=settings.endpoints, control_token=settings.control_token, transport=httpx.MockTransport(handle)
    )
    return TestClient(create_app(port, settings=settings)), calls


def _result(attack_id):
    return {
        "attack_id": attack_id, "status": "passed", "verdict": "DENY",
        "reason_codes": ["ACTION_NOT_IN_MANDATE"], "observed_outcome": "Controlled denial",
        "signer_calls_before": 2, "signer_calls_after": 2,
        "expected_outcome": "untrusted replacement",
    }


def test_all_six_controls_call_only_the_actor_and_display_the_matching_result() -> None:
    client, calls = _live(lambda req: httpx.Response(200, json=_result(req.url.path.split("/")[-1])))
    csrf = fetch_csrf_token(client)
    page = client.get("/?notice=attack_passed").text
    assert "0 of 6 passed" in page and "· PASS ·" not in page
    assert "isolated test accounts" in page and "Live balances are unchanged" in page
    for address in ("http://guest.localhost:18081/wallet", "http://nomad.localhost:18083/import"):
        assert f'<code class="transfer-address">{address}</code>' in page
        assert page.count(address) == 1
    assert "/v1/drills/exit" not in page
    for number, attack_id in enumerate(ATTACK_ORDER, start=1):
        route = f"/v1/redteam/{attack_id}"
        assert f'href="#{attack_id}"' in page
        assert f'action="{route}"' in page
        response = client.post(route, data={"_csrf": csrf}, headers=auth_headers())
        assert response.status_code == 200
        page = response.text
        assert f"{attack_id.upper()} · PASS · DENY" in page
        assert f"{number} of 6 passed" in page
        assert "Controlled denial" in page and "2 &rarr; 2" in page
        assert ATTACK_SPECS[attack_id].expected_outcome in page
        assert "untrusted replacement" not in page
        assert "private-control-token" not in page and "ledger:redteam" not in page
        assert len(calls) == number
        posted = calls[-1]
        assert posted.url.path == route and posted.method == "POST" and not posted.content
        assert posted.headers["Authorization"] == "Bearer private-control-token"
        assert posted.headers["Idempotency-Key"].startswith(f"drill-{attack_id}-")


@pytest.mark.parametrize("failure", ["timeout", "malformed", "mismatch", "http-error"])
def test_a_missing_result_does_not_leave_a_previous_pass_on_the_card(failure) -> None:
    def handle(request):
        if len(calls) == 1:
            return httpx.Response(200, json=_result("rt1"))
        if failure == "timeout":
            raise httpx.ReadTimeout("private-control-token", request=request)
        if failure == "malformed":
            return httpx.Response(200, json={"status": "passed"})
        if failure == "mismatch":
            return httpx.Response(200, json=_result("rt2"))
        return httpx.Response(503, text="private-control-token")

    client, calls = _live(handle)
    headers = auth_headers(hx_request=True, csrf_header=fetch_csrf_token(client))
    assert "1 of 6 passed" in client.post("/v1/redteam/rt1", headers=headers).text
    page = client.post("/v1/redteam/rt1", headers=headers).text
    assert "0 of 6 passed" in page and "NO RESULT" in page
    assert 'data-attack-status="unavailable"' in page
    assert "private-control-token" not in page
    assert len(calls) == 2


def test_disabled_hooks_refuse_a_direct_post_without_contacting_the_actor() -> None:
    client, calls = _live(lambda request: httpx.Response(200, json={}), enabled=False)
    response = client.post("/v1/redteam/rt6", data={"_csrf": fetch_csrf_token(client)}, headers=auth_headers())
    assert response.status_code == 404 and calls == []

"""A supplied HTTP client keeps its own settings and never carries the node token elsewhere."""

from __future__ import annotations

import httpx
import pytest
from wwaa_app_sdk import AgentApiError, AgentClient

_TOKEN = "fixture-token-not-a-secret"


def _recorder(seen: list[httpx.Request], response: httpx.Response | None = None) -> httpx.MockTransport:
    def answer(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return response or httpx.Response(503, text="stop here")
    return httpx.MockTransport(answer)


def test_the_token_stays_with_requests_to_the_node() -> None:
    seen: list[httpx.Request] = []
    with httpx.Client(transport=_recorder(seen), headers={"X-Mine": "1"}) as shared:
        client = AgentClient("http://node.test:7100", _TOKEN, http_client=shared)
        with pytest.raises(AgentApiError):
            client.get_health()
        shared.get("http://elsewhere.test/")
        assert _TOKEN not in repr(client)
        assert _TOKEN not in repr(shared.headers)
        client.close()
        assert not shared.is_closed
    assert seen[0].headers["Authorization"] == f"Bearer {_TOKEN}"
    assert "Authorization" not in seen[1].headers
    assert seen[1].headers["X-Mine"] == "1"


def test_the_given_node_address_wins_over_the_supplied_client() -> None:
    seen: list[httpx.Request] = []
    with httpx.Client(transport=_recorder(seen), base_url="http://elsewhere.test/other") as shared:
        with pytest.raises(AgentApiError):
            AgentClient("http://node.test:7100/", _TOKEN, http_client=shared).get_health()
    assert str(seen[0].url) == "http://node.test:7100/agent/v1/health"


def test_a_redirect_does_not_carry_the_token_to_another_origin() -> None:
    seen: list[httpx.Request] = []
    away = httpx.Response(307, headers={"Location": "http://elsewhere.test/agent/v1/health"})
    with httpx.Client(transport=_recorder(seen, away), follow_redirects=True) as shared:
        with pytest.raises(AgentApiError) as caught:
            AgentClient("http://node.test:7100", _TOKEN, http_client=shared).get_health()
    assert caught.value.status_code == 307
    assert [request.url.host for request in seen] == ["node.test"]


def test_the_supplied_client_cannot_replace_the_token() -> None:
    seen: list[httpx.Request] = []
    with httpx.Client(transport=_recorder(seen), auth=("someone", "else")) as shared:
        with pytest.raises(AgentApiError):
            AgentClient("http://node.test:7100", _TOKEN, http_client=shared).get_health()
    assert seen[0].headers["Authorization"] == f"Bearer {_TOKEN}"


@pytest.mark.parametrize(
    "response",
    [
        httpx.Response(502, text=f"upstream refused Authorization: Bearer {_TOKEN}"),
        httpx.Response(401, json={
            "type": "about:blank", "code": "TOKEN_INVALID", "title": _TOKEN, "status": 401,
            "detail": f"token {_TOKEN} is not known", "reason_codes": [], "retryable": False,
        }),
    ],
)
def test_an_error_does_not_repeat_the_token(response: httpx.Response) -> None:
    client = AgentClient("http://node.test:7100", _TOKEN, transport=_recorder([], response))
    with client, pytest.raises(AgentApiError) as caught:
        client.get_health()
    error = caught.value
    assert _TOKEN not in str(error) + repr(error) + error.detail + error.title + repr(error.problem)


def test_timeouts_of_a_supplied_client_apply_unless_one_is_given() -> None:
    seen: list[httpx.Request] = []
    with httpx.Client(transport=_recorder(seen), timeout=7.0) as shared:
        for client in (
            AgentClient("http://node.test:7100", _TOKEN, http_client=shared),
            AgentClient("http://node.test:7100", _TOKEN, http_client=shared, timeout=3.0),
        ):
            with pytest.raises(AgentApiError):
                client.get_health()
    assert [request.extensions["timeout"]["read"] for request in seen] == [7.0, 3.0]


@pytest.mark.parametrize("address", ["node.test:7100", "ftp://node.test", "/agent"])
def test_an_address_without_http_is_refused(address: str) -> None:
    with pytest.raises(ValueError, match="http"):
        AgentClient(address, _TOKEN)


def test_a_transport_and_a_client_cannot_both_be_given() -> None:
    with httpx.Client() as shared, pytest.raises(ValueError, match="transport"):
        AgentClient("http://node.test", _TOKEN, http_client=shared, transport=_recorder([]))

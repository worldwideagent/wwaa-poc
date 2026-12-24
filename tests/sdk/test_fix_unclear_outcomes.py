"""A write that was sent but not answered is unknown, not refused and not unreachable."""

from __future__ import annotations

import http.server
import json
import socket
import threading
import time
from collections.abc import Callable, Iterator
from typing import Any

import httpx
import pytest
from wwaa_app_sdk import (
    ActionKind,
    AgentApiError,
    AgentClient,
    DraftIntentRequest,
    DraftProposedParams,
    NodeUnreachable,
    OutcomeUnknown,
    ReasonCode,
    VerificationUnavailableError,
)

_NODE = "http://node.test:7100"
_TOKEN = "fixture-token-not-a-secret"


def _draft() -> DraftIntentRequest:
    return DraftIntentRequest(
        proposal_id="lost-reply", action_kind=ActionKind.DISCOVER, purpose="example:discover", data_scope=[],
        recipient_authority_id="acct-peer", proposed_params=DraftProposedParams(), expires_at="100",
    )


def _client(answer: Callable[[httpx.Request], httpx.Response]) -> AgentClient:
    return AgentClient(_NODE, _TOKEN, transport=httpx.MockTransport(answer))


def _fails(error: type[httpx.RequestError]) -> Callable[[httpx.Request], httpx.Response]:
    def answer(request: httpx.Request) -> httpx.Response:
        raise error("fixture", request=request)
    return answer


_WRITES: dict[str, Callable[[AgentClient], Any]] = {
    "typed": lambda c: c.submit_draft(_draft(), idempotency_key="key-1"),
    "raw": lambda c: c.submit_draft_raw(b'{"proposal_id":"lost-reply"}', idempotency_key="key-1"),
    "raw_with_type": lambda c: c.submit_raw_draft(b"{}", idempotency_key="key-1"),
}


@pytest.mark.parametrize("write", _WRITES.values(), ids=_WRITES)
@pytest.mark.parametrize("error", [httpx.ConnectError, httpx.ConnectTimeout, httpx.PoolTimeout])
def test_a_write_that_was_never_sent_says_so(write, error) -> None:
    with _client(_fails(error)) as client, pytest.raises(NodeUnreachable) as caught:
        write(client)
    assert caught.value.retryable is True
    assert "not sent" in caught.value.detail


@pytest.mark.parametrize("write", _WRITES.values(), ids=_WRITES)
@pytest.mark.parametrize(
    "error",
    [httpx.ReadTimeout, httpx.ReadError, httpx.WriteTimeout, httpx.WriteError, httpx.RemoteProtocolError,
     httpx.DecodingError],
)
def test_a_write_without_an_answer_is_unknown(write, error) -> None:
    with _client(_fails(error)) as client, pytest.raises(OutcomeUnknown) as caught:
        write(client)
    assert isinstance(caught.value, AgentApiError)
    assert caught.value.retryable is False
    assert caught.value.idempotency_key == "key-1"
    assert isinstance(caught.value.__cause__, error)


def test_an_unknown_outcome_names_the_operation_or_the_proposal() -> None:
    with _client(_fails(httpx.ReadTimeout)) as client:
        with pytest.raises(OutcomeUnknown) as known:
            client.reconcile_operation("op-7", idempotency_key="key-2")
        with pytest.raises(OutcomeUnknown) as drafted:
            client.submit_draft(_draft(), idempotency_key="key-1")
    assert known.value.operation_id == "op-7"
    assert drafted.value.operation_id is None
    assert drafted.value.proposal_id == "lost-reply"


@pytest.mark.parametrize(
    "response",
    [
        httpx.Response(502, text="bad gateway"),
        httpx.Response(500, text="Internal Server Error"),
        httpx.Response(200, text="not json"),
        httpx.Response(200, json={"decision": "ALLOW"}),
        httpx.Response(204),
    ],
    ids=["proxy-502", "crash-500", "not-json", "incomplete", "unexpected-2xx"],
)
def test_an_unusable_answer_to_a_write_is_unknown(response: httpx.Response) -> None:
    with _client(lambda _request: response) as client, pytest.raises(OutcomeUnknown) as caught:
        client.submit_draft(_draft(), idempotency_key="key-1")
    assert caught.value.status_code == response.status_code


def test_an_operation_id_in_an_unusual_server_error_is_kept() -> None:
    answer = httpx.Response(503, json={"code": "SOMETHING_NEW", "operation_id": "op-9"})
    with _client(lambda _request: answer) as client, pytest.raises(OutcomeUnknown) as caught:
        client.submit_draft(_draft(), idempotency_key="key-1")
    assert caught.value.operation_id == "op-9"


def test_an_operation_id_in_an_unreadable_success_is_kept() -> None:
    """A newer node may answer with a stage that this SDK does not know."""
    answer = httpx.Response(200, json={"operation_id": "op-9", "decision": "ALLOW", "stage": "SOMETHING_NEW"})
    with _client(lambda _request: answer) as client, pytest.raises(OutcomeUnknown) as caught:
        client.submit_draft(_draft(), idempotency_key="key-1")
    assert caught.value.operation_id == "op-9"
    assert caught.value.status_code == 200


def test_a_typed_refusal_of_a_write_is_not_unknown() -> None:
    refusal = httpx.Response(503, json={
        "type": "about:blank", "code": "VERIFICATION_UNAVAILABLE", "title": "Verification Unavailable",
        "status": 503, "detail": "ledger status is stale", "reason_codes": ["STATUS_WATERMARK_STALE"],
        "retryable": True,
    })
    with _client(lambda _request: refusal) as client, pytest.raises(VerificationUnavailableError) as caught:
        client.submit_draft(_draft(), idempotency_key="key-1")
    assert caught.value.retryable is True
    assert caught.value.reason_codes == (ReasonCode.STATUS_WATERMARK_STALE,)


def test_a_read_still_raises_the_transport_error() -> None:
    with _client(_fails(httpx.ReadTimeout)) as client, pytest.raises(httpx.ReadTimeout):
        client.get_health()


@pytest.fixture()
def dropping_server() -> Iterator[str]:
    """Accept one request, read it and close the socket without a reply."""
    listener = socket.create_server(("127.0.0.1", 0))

    def serve() -> None:
        connection, _address = listener.accept()
        connection.recv(65536)
        connection.close()

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{listener.getsockname()[1]}"
    listener.close()
    thread.join(timeout=5)


def test_a_dropped_connection_after_a_real_request_is_unknown(dropping_server: str) -> None:
    with AgentClient(dropping_server, _TOKEN) as client, pytest.raises(OutcomeUnknown):
        client.submit_draft(_draft(), idempotency_key="key-1")


def test_the_long_poll_waits_longer_than_the_node(monkeypatch: pytest.MonkeyPatch) -> None:
    """The node answers a little after wait_ms, so the client must not give up at the same moment."""
    class Slow(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            time.sleep(0.35)
            body = b'{"events":[],"next_cursor":"0","has_more":false}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_args: Any) -> None:
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Slow)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{server.server_address[1]}"
    try:
        with AgentClient(url, _TOKEN, timeout=0.3) as client:
            assert client.get_events(wait_ms=300).events == []
            with pytest.raises(httpx.ReadTimeout):
                client.get_events(wait_ms=0)
    finally:
        server.shutdown()
        server.server_close()


def test_only_the_long_poll_changes_its_read_timeout() -> None:
    seen: list[dict[str, float | None]] = []

    def answer(request: httpx.Request) -> httpx.Response:
        seen.append(request.extensions["timeout"])
        if request.method == "GET":
            return httpx.Response(200, json={"events": [], "next_cursor": "0", "has_more": False})
        raise httpx.ReadTimeout("fixture", request=request)

    with AgentClient(_NODE, _TOKEN, timeout=30.0, transport=httpx.MockTransport(answer)) as client:
        client.get_events(wait_ms=30000)
        with pytest.raises(OutcomeUnknown):
            client.submit_draft(_draft(), idempotency_key="key-1")
    assert seen[0] == {"connect": 30.0, "read": 35.0, "write": 30.0, "pool": 30.0}
    assert set(seen[1].values()) == {30.0}


def test_redelivery_needs_confirmation_and_names_the_intent() -> None:
    seen: list[httpx.Request] = []

    def answer(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        raise httpx.ReadTimeout("fixture", request=request)

    digest = "s512:" + "0" * 128
    with _client(answer) as client:
        with pytest.raises(ValueError, match="confirm_execute"):
            client.redeliver_operation("op-7", intent_digest=digest, confirm_execute=False, idempotency_key="key-3")
        assert seen == []
        with pytest.raises(OutcomeUnknown) as caught:
            client.redeliver_operation("op-7", intent_digest=digest, confirm_execute=True, idempotency_key="key-3")
    assert caught.value.operation_id == "op-7"
    assert seen[0].url.path == "/agent/v1/operations/op-7/redeliver"
    assert json.loads(seen[0].content) == {"intent_digest": digest, "confirm_execute": True}

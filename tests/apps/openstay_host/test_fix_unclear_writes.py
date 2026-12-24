"""What the host page says when a write has no clear answer, or never left the machine."""

from __future__ import annotations

import time
from collections.abc import Callable
from typing import Any

import httpx
import pytest
from openstay_host import sdk_adapter
from openstay_host.models import SealedDeliveryRequest
from openstay_host.sdk_adapter import NodeAdapterError, OutcomeUnknown, SdkHostDataPort

from tests.stubnode import act1, build_act1_provider_stub_node

_NODE = "http://alex-node:7100"


class _FailWrites(httpx.BaseTransport):
    """Fail every write, either before it is sent or after the node has carried it out."""

    def __init__(self, stub: Any, failure: type[httpx.TransportError], *, carry_out: bool) -> None:
        self._inner = stub.transport()
        self._failure = failure
        self._carry_out = carry_out
        self.active = False
        self.writes = 0

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        if not self.active or request.method == "GET":
            return self._inner.handle_request(request)
        self.writes += 1
        if self._carry_out:
            self._inner.handle_request(request)
        raise self._failure("lost", request=request)


def _port(failure: type[httpx.TransportError], *, carry_out: bool) -> tuple[SdkHostDataPort, _FailWrites]:
    stub = build_act1_provider_stub_node()
    transport = _FailWrites(stub, failure, carry_out=carry_out)
    port = SdkHostDataPort(_NODE, stub.token, transport=transport)
    transport.active = True
    return port, transport


def _writes(port: SdkHostDataPort) -> list[Callable[[], Any]]:
    return [
        lambda: port.reconcile_operation("op-1", operation_key="rec-1"),
        lambda: port.seal_delivery(
            SealedDeliveryRequest(
                recipient_authority_id="sam", term_cid=act1.ACT1_TERM_CID, in_reply_to=None, plaintext="2468"
            ),
            operation_key="seal-1",
        ),
    ]


@pytest.mark.parametrize("failure", [httpx.ReadTimeout, httpx.ReadError, httpx.RemoteProtocolError])
@pytest.mark.parametrize("which", [0, 1])
def test_lost_reply_is_an_unknown_outcome(failure: type[httpx.TransportError], which: int) -> None:
    port, transport = _port(failure, carry_out=True)
    with pytest.raises(OutcomeUnknown):
        _writes(port)[which]()
    assert transport.writes == 1


@pytest.mark.parametrize("which", [0, 1])
def test_unsent_write_says_nothing_was_changed(which: int) -> None:
    port, transport = _port(httpx.ConnectError, carry_out=False)
    with pytest.raises(NodeAdapterError) as caught:
        _writes(port)[which]()
    assert "Not sent" in str(caught.value)
    assert "Nothing was changed" in str(caught.value)
    assert caught.value.status_code is None
    assert transport.writes == 1


def test_an_unexpected_failure_does_not_end_the_event_worker(monkeypatch: pytest.MonkeyPatch) -> None:
    stub = build_act1_provider_stub_node()
    translate = sdk_adapter.event_from_sdk
    failures = [RuntimeError("fixture"), RuntimeError("fixture")]

    def fail_twice(*args: Any) -> Any:
        if failures:
            raise failures.pop()
        return translate(*args)

    monkeypatch.setattr(sdk_adapter, "event_from_sdk", fail_twice)
    stub.push_event("request.quote", payload={"topic_prefix": "offer", "coarse_scope": "x", "max_results": 1})
    port = SdkHostDataPort(_NODE, stub.token, transport=stub.transport())
    port.start()
    try:
        assert "It tries again" in (port.error_message or "")
        deadline = time.monotonic() + 10
        while not port.get_events().events and time.monotonic() < deadline:
            time.sleep(0.02)
        assert port.get_events().events
        assert port.is_polling
        assert port.error_message is None
    finally:
        port.close()

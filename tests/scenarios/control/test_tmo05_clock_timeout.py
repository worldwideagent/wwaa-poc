"""TMO-05: a clock click must survive two quorum waits, and a retry must not advance again.

The deployed sequencer waits ``WWAA_QUORUM_TIMEOUT_MS`` (20s) for a clock ticket.
A frozen pending block is re-offered for that same wait before the new block.
One validator signature takes 2.8s idle and up to 6.5s under load; a block needs
2 of 3. The control page's 15s read gives up while that is still in flight, the
uncaught ``httpx.ReadTimeout`` becomes HTTP 500, and the ledger may already have
committed. ``+24 hours`` is relative, and a fresh Idempotency-Key on the next
click moves the clock again (epoch 96, then 120), past the release the story needs.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field

import httpx
import pytest
from fastapi.testclient import TestClient

from scenarios.control.app import create_app
from scenarios.control.catalog import compute_clock_delta
from scenarios.control.config import ControlEndpoints, ControlSettings
from scenarios.control.http_port import HttpControlPort
from scenarios.control.models import ClockState, ControlDisabledError, ControlPortError
from tests.scenarios.control.conftest import auth_headers, fetch_csrf_token

pytestmark = [pytest.mark.unit]

_HOOK_TOKEN = "ctrl-secret-token"
_PLUS_24H_REASON = compute_clock_delta("plus_24h", ClockState(epoch=72))[1]


def _read_seconds(timeout: object) -> float:
    """Read budget of a timeout passed to ``httpx.Client.post``, or 0 when omitted."""
    if isinstance(timeout, (int, float)):
        return float(timeout)
    if isinstance(timeout, httpx.Timeout):
        read = timeout.read
        return 0.0 if read is None else float(read)
    return 0.0


def _endpoints() -> ControlEndpoints:
    return ControlEndpoints(
        sequencer_hook_url="http://ledger-sequencer:7900",
        sam_hook_url="http://sam-node:7900",
        alex_hook_url="http://alex-node:7900",
        redteam_url="http://redteam-actor:7700",
    )


@dataclass
class _Call:
    method: str
    path: str
    key: str | None
    body: object


@dataclass
class _ClockTransport:
    """Sequencer hook stand-in: same Idempotency-Key and body replay, they do not add hours."""

    epoch: int = 72
    timeout_first_post: bool = False
    fail_log_after_post: bool = False
    calls: list[_Call] = field(default_factory=list)
    _stored: dict[str, tuple[object, dict[str, object]]] = field(default_factory=dict)
    _log: list[dict[str, object]] = field(default_factory=list)
    _seq: int = 1
    _posts: int = 0

    def __post_init__(self) -> None:
        if self.epoch:
            self._log.append(
                {
                    "seq": "1",
                    "hook_kind": "clock_advance",
                    "active": True,
                    "hours": self.epoch,
                    "recorded_epoch": str(self.epoch),
                }
            )
            self._seq = 2
        self.transport = httpx.MockTransport(self.handle)

    def handle(self, request: httpx.Request) -> httpx.Response:
        payload: object = None
        if request.content:
            payload = json.loads(request.content.decode("utf-8"))
        key = request.headers.get("Idempotency-Key")
        call = _Call(request.method.upper(), request.url.path, key, payload)
        self.calls.append(call)
        if call.method == "GET" and call.path == "/demo/v1/log":
            if self.fail_log_after_post and self._posts:
                raise httpx.ConnectError("log unreachable")
            return httpx.Response(
                200,
                json={"service_id": "ledger-sequencer", "entries": list(self._log)},
            )
        if call.method == "POST" and call.path == "/demo/v1/clock/advance":
            return self._clock(key, payload)
        return httpx.Response(404)

    def _clock(self, key: str | None, payload: object) -> httpx.Response:
        self._posts += 1
        if not isinstance(key, str) or not isinstance(payload, dict):
            return httpx.Response(400, json={"detail": "missing key or body"})
        stored = self._stored.get(key)
        if stored is not None:
            stored_body, stored_response = stored
            if stored_body != payload:
                return httpx.Response(409, json={"code": "IDEMPOTENCY_KEY_REUSED"})
            return httpx.Response(200, json=stored_response)
        hours = payload.get("hours")
        if isinstance(hours, bool) or not isinstance(hours, int):
            return httpx.Response(400, json={"detail": "hours"})
        previous = self.epoch
        new_epoch = previous + hours
        seq = str(self._seq)
        self._seq += 1
        response = {
            "recorded_seq": seq,
            "previous_epoch": str(previous),
            "new_epoch": str(new_epoch),
            "hours_advanced": hours,
            "tx_id": f"tx-clock-{seq}",
            "checkpoint_seq": seq,
        }
        self.epoch = new_epoch
        self._log.append(
            {
                "seq": seq,
                "hook_kind": "clock_advance",
                "active": True,
                "hours": hours,
                "recorded_epoch": str(new_epoch),
            }
        )
        self._stored[key] = (payload, response)
        if self.timeout_first_post and self._posts == 1:
            # The ledger has committed. The client never sees the response.
            raise httpx.ReadTimeout("timed out")
        return httpx.Response(200, json=response)

    @property
    def clock_keys(self) -> list[str]:
        return [call.key or "" for call in self.calls if call.path == "/demo/v1/clock/advance"]


class _RecordingClient(httpx.Client):
    """Records the timeout each ``post`` is given, including the client default."""

    def __init__(self, *args: object, **kwargs: object) -> None:
        super().__init__(*args, **kwargs)  # type: ignore[arg-type]
        self.posted_timeouts: list[object] = []

    def post(
        self,
        url: httpx.URL | str,
        *,
        timeout: httpx.Timeout | httpx.UseClientDefault | float | None = httpx.USE_CLIENT_DEFAULT,
        **kwargs: object,
    ) -> httpx.Response:
        self.posted_timeouts.append(timeout)
        return super().post(url, timeout=timeout, **kwargs)  # type: ignore[arg-type]


def test_tmo05_unset_timeout_covers_two_quorum_waits() -> None:
    """Deploy does not set WWAA_CONTROL_TIMEOUT_SECONDS, so the default is what runs.

    Two 20s quorum waits plus margin is 45s. 15s is the defect.
    """
    settings = ControlSettings.from_env({})
    assert settings.http_timeout_seconds >= 45.0


@pytest.mark.parametrize("configured", [15.0, 45.0, 60.0])
def test_tmo05_clock_post_read_timeout_is_at_least_two_quorums(configured: float) -> None:
    """The clock POST's own read timeout stays at least 45s, and keeps a longer setting.

    An injected client (the hooks cross-check passes one) must not keep the 15s
    client default. ``timeout_seconds=60`` stays 60.
    """
    hooks = _ClockTransport(epoch=0, timeout_first_post=False)
    with _RecordingClient(transport=hooks.transport, timeout=configured) as client:
        port = HttpControlPort(
            endpoints=_endpoints(),
            control_token=_HOOK_TOKEN,
            timeout_seconds=configured,
            client=client,
        )
        port.advance_clock(1, reason="Advance demo clock +1 hour")
    assert len(client.posted_timeouts) == 1
    minimum = 45.0 if configured < 45.0 else configured
    assert _read_seconds(client.posted_timeouts[0]) >= minimum


def test_tmo05_timed_out_plus_24h_is_outcome_unknown_and_the_retry_is_a_replay() -> None:
    """Step 33: the clock POST times out after epoch 96 commits; the same click must not reach 120.

    The Idempotency-Key is derived from the snapshot epoch the button was drawn
    from and the step. A second click of that same button is a sequencer replay.
    A click drawn from the new snapshot (epoch 96) is a different key.
    """
    hooks = _ClockTransport(epoch=72, timeout_first_post=True)
    with _RecordingClient(transport=hooks.transport, timeout=5.0) as client:
        port = HttpControlPort(
            endpoints=_endpoints(),
            control_token=_HOOK_TOKEN,
            timeout_seconds=15.0,
            client=client,
        )
        assert port.get_snapshot().clock.epoch == 72
        before = len(hooks.calls)
        with pytest.raises(ControlPortError, match="outcome unknown") as caught:
            port.advance_clock(24, reason=_PLUS_24H_REASON, step="plus_24h", basis_epoch=72)
        assert str(caught.value) == "outcome unknown; re-read the hook log"
        assert not isinstance(caught.value, ControlDisabledError)
        during = hooks.calls[before:]
        assert during[0].path == "/demo/v1/clock/advance"
        assert any(call.method == "GET" and call.path == "/demo/v1/log" for call in during[1:])
        assert port.get_snapshot().clock.epoch == 96

        replayed = port.advance_clock(24, reason=_PLUS_24H_REASON, step="plus_24h", basis_epoch=72)
        assert replayed.previous_epoch == 72
        assert replayed.current_epoch == 96
        assert hooks.epoch == 96
        assert hooks.clock_keys[:2] == ["ctrl-clock-72-plus_24h", "ctrl-clock-72-plus_24h"]

        # The re-rendered button is a new snapshot, so it may advance once more.
        again = port.advance_clock(24, reason=_PLUS_24H_REASON, step="plus_24h", basis_epoch=96)
        assert again.current_epoch == 120
        assert hooks.epoch == 120
        assert hooks.clock_keys[2] == "ctrl-clock-96-plus_24h"


def test_tmo05_failed_log_reread_still_says_outcome_unknown() -> None:
    """A log re-read that also fails must not replace the outcome-unknown error."""
    hooks = _ClockTransport(epoch=72, timeout_first_post=True, fail_log_after_post=True)
    with httpx.Client(transport=hooks.transport, timeout=5.0) as client:
        port = HttpControlPort(
            endpoints=_endpoints(),
            control_token=_HOOK_TOKEN,
            client=client,
        )
        with pytest.raises(ControlPortError) as caught:
            port.advance_clock(24, reason=_PLUS_24H_REASON, step="plus_24h", basis_epoch=72)
    assert str(caught.value) == "outcome unknown; re-read the hook log"
    assert "Could not reach" not in str(caught.value)


def test_tmo05_control_page_timeout_is_502_and_the_same_click_stays_at_epoch_96() -> None:
    """The page turns the lost clock response into 502, not 500, and the retry does not move to 120.

    The button posts the epoch it was rendered against. After the timeout the log
    is already at 96, but the retried form still names 72, so the hook replays.
    """
    hooks = _ClockTransport(epoch=72, timeout_first_post=True)
    with httpx.Client(transport=hooks.transport, timeout=5.0) as http_client:
        port = HttpControlPort(
            endpoints=_endpoints(),
            control_token=_HOOK_TOKEN,
            timeout_seconds=15.0,
            client=http_client,
        )
        client = TestClient(create_app(port), raise_server_exceptions=False)
        page = client.get("/")
        assert page.status_code == 200
        csrf = fetch_csrf_token(client)
        form = {"_csrf": csrf, "step": "plus_24h", "basis_epoch": "72"}
        first = client.post("/v1/clock/advance", data=form, headers=auth_headers(hx_request=True))
        assert first.status_code == 502
        assert first.status_code != 500
        assert first.json()["detail"] == "outcome unknown; re-read the hook log"

        second = client.post("/v1/clock/advance", data=form, headers=auth_headers(hx_request=True))
        assert second.status_code == 200
        assert "Demo clock advanced forward" in second.text
        assert 'data-testid="clock-epoch">Epoch 96</strong>' in second.text
        assert hooks.epoch == 96
        assert hooks.clock_keys[:2] == ["ctrl-clock-72-plus_24h", "ctrl-clock-72-plus_24h"]


def test_tmo05_clock_button_submits_the_rendered_snapshot_epoch() -> None:
    """Each clock button carries the epoch the page rendered, with its step."""
    hooks = _ClockTransport(epoch=72, timeout_first_post=False)
    with httpx.Client(transport=hooks.transport, timeout=5.0) as http_client:
        port = HttpControlPort(
            endpoints=_endpoints(),
            control_token=_HOOK_TOKEN,
            client=http_client,
        )
        client = TestClient(create_app(port))
        page = client.get("/")
    assert page.status_code == 200
    assert page.text.count('name="basis_epoch" value="72"') == 5
    assert 'name="step" value="plus_24h"' in page.text

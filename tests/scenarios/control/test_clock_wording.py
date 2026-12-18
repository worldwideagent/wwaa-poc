"""Clock-notice wording for the full page, the +24 h check-out detail, and the block reference.

Act 1's scripted user does not send the htmx header, so the redirect target is
what the story reads. These tests pin that target and the strings around it.
"""

from __future__ import annotations

import re

import httpx
import pytest

from scenarios.control.fixture_port import InMemoryControlPort
from scenarios.control.http_port import HttpControlPort
from tests.scenarios.control.conftest import auth_headers, fetch_csrf_token, make_client
from tests.scenarios.control.test_actions_and_port import (
    _HOOK_TOKEN,
    FrozenHooksTransport,
    _hook_endpoints,
)

pytestmark = [pytest.mark.unit]

_GENERIC_CLOCK_NOTICE = "Demo clock advanced forward and recorded in the journal."
_CHECKOUT_NOTICE = "Demo clock advanced forward · +72 h: epoch 0 → 72 (check-out)"
_HOUR_NOTICE = "Demo clock advanced forward · +1 h: epoch 0 → 1"
_RELEASE_NOTICE = "Demo clock advanced forward · +24 h: epoch 72 → 96"
_HOLD_LIMIT_NOTICE = "Demo clock advanced forward · +168 h: epoch 0 → 168 (hold limit)"
_RELEASE_DETAIL = (
    "+24 h (24 h after check-out). Next: the host releases the refundable hold. "
    "Nothing is returned automatically before the 168 h limit."
)


def _notice_bdi(text: str) -> str:
    return f"<bdi hx-disable>{text}</bdi>"


def _advance(client, csrf: str, step: str, *, htmx: bool = False):
    return client.post(
        "/v1/clock/advance",
        data={"_csrf": csrf, "step": step},
        headers=auth_headers(hx_request=htmx),
        follow_redirects=False,
    )


def test_full_page_clock_post_shows_the_epoch_transition() -> None:
    """A non-htmx POST redirects with both epochs, and the page names the same transition as htmx."""
    client, _ = make_client("on")
    csrf = fetch_csrf_token(client)
    posted = _advance(client, csrf, "to_checkout")
    assert posted.status_code == 303
    assert posted.headers["location"] == "/?notice=clock_advanced&from=0&to=72"

    page = client.get(posted.headers["location"])
    assert page.status_code == 200
    assert _notice_bdi(_CHECKOUT_NOTICE) in page.text
    assert "Demo clock advanced forward" in page.text
    assert "Epoch 72" in page.text

    htmx_client, _ = make_client("on")
    htmx_csrf = fetch_csrf_token(htmx_client)
    htmx = _advance(htmx_client, htmx_csrf, "to_checkout", htmx=True)
    assert htmx.status_code == 200
    assert _notice_bdi(_CHECKOUT_NOTICE) in htmx.text


def test_full_page_hour_and_hold_limit_notices_name_only_real_milestones() -> None:
    """+1 h has no milestone label; the 168 h step is named hold limit, same on both paths."""
    client, _ = make_client("on")
    csrf = fetch_csrf_token(client)
    posted = _advance(client, csrf, "plus_1h")
    assert posted.headers["location"] == "/?notice=clock_advanced&from=0&to=1"
    page = client.get(posted.headers["location"])
    assert _notice_bdi(_HOUR_NOTICE) in page.text

    hold_client, _ = make_client("on")
    hold_csrf = fetch_csrf_token(hold_client)
    hold = _advance(hold_client, hold_csrf, "to_hold_limit")
    assert hold.headers["location"] == "/?notice=clock_advanced&from=0&to=168"
    hold_page = hold_client.get(hold.headers["location"])
    assert _notice_bdi(_HOLD_LIMIT_NOTICE) in hold_page.text


def test_full_page_plus_24h_after_checkout_shows_epoch_72_to_96() -> None:
    """The +24 h step at check-out tells the full page that the clock moved 72 → 96."""
    port = InMemoryControlPort(controls_enabled=True, initial_epoch=72)
    client, _ = make_client(port=port)
    csrf = fetch_csrf_token(client)
    posted = _advance(client, csrf, "plus_24h")
    assert posted.status_code == 303
    assert posted.headers["location"] == "/?notice=clock_advanced&from=72&to=96"
    page = client.get(posted.headers["location"])
    assert page.status_code == 200
    assert _notice_bdi(_RELEASE_NOTICE) in page.text
    assert "Demo clock advanced forward" in page.text
    assert "Epoch 96" in page.text

    htmx_port = InMemoryControlPort(controls_enabled=True, initial_epoch=72)
    htmx_client, _ = make_client(port=htmx_port)
    htmx = _advance(htmx_client, fetch_csrf_token(htmx_client), "plus_24h", htmx=True)
    assert _notice_bdi(_RELEASE_NOTICE) in htmx.text


def test_plus_24h_detail_at_checkout_says_the_host_releases_the_hold() -> None:
    """At epoch 72 the +24 h button says the host must release the hold; earlier epochs do not."""
    at_checkout = InMemoryControlPort(controls_enabled=True, initial_epoch=72)
    page, _ = make_client(port=at_checkout)
    body = page.get("/").text
    assert _RELEASE_DETAIL in body
    assert "Move to epoch 96" not in body
    assert "+24 hours" in body

    zero, _ = make_client("on")
    zero_body = zero.get("/").text
    assert "Move to epoch 24" in zero_body
    assert "host releases the refundable hold" not in zero_body


@pytest.mark.parametrize(
    ("query", "rejected"),
    (
        ("from=abc&to=72", "abc"),
        ("from=0&to=72x", "72x"),
        ("from=0&to=72.5", "72.5"),
        ("from=-1&to=72", "-1"),
        ("from=1e2&to=200", "1e2"),
        ("from=00&to=72", "00"),
        ("from=80&to=72", None),
        ("from=72&to=72", None),
        ("from=0", None),
        ("to=72", None),
        ("from=&to=72", None),
        ("from=0&to=", None),
    ),
)
def test_non_integer_clock_epochs_fall_back_to_the_generic_notice(query: str, rejected: str | None) -> None:
    """A clock notice with a non-integer, missing, or non-forward epoch pair stays generic."""
    client, _ = make_client("on")
    page = client.get(f"/?notice=clock_advanced&{query}")
    assert page.status_code == 200
    notice = re.search(r'<div\s+class="notice[^"]*"[\s\S]*?</div>', page.text)
    assert notice is not None
    notice_html = notice.group(0)
    assert _GENERIC_CLOCK_NOTICE in notice_html
    assert "→" not in notice_html
    if rejected is not None:
        assert rejected not in notice_html


def test_clock_journal_reference_is_a_ledger_block_with_the_tx_id_in_details() -> None:
    """A clock advance with a checkpoint is 'Ledger block #N', and the sys:clock id sits in details."""
    hooks = FrozenHooksTransport(
        clock_body={
            "recorded_seq": "3",
            "previous_epoch": "0",
            "new_epoch": "72",
            "hours_advanced": 72,
            "tx_id": "sys:clock:ab",
            "checkpoint_seq": "5",
        }
    )
    with httpx.Client(transport=hooks.transport) as http:
        port = HttpControlPort(
            endpoints=_hook_endpoints(),
            control_token=_HOOK_TOKEN,
            client=http,
        )
        result = port.advance_clock(72, reason="Advance demo clock to check-out (epoch 72)")
        assert result.ledger_journal_ref == "Ledger block #5"
        client, _ = make_client(port=port)
        body = client.get("/").text

    assert re.search(
        r"<details\b[^>]*>\s*<summary\b[^>]*>\s*Ledger block #5\s*</summary>[\s\S]*sys:clock:ab[\s\S]*</details>",
        body,
    )
    assert "checkpoint_seq=" not in body
    assert "sys:clock:ab checkpoint_seq=5" not in result.ledger_journal_ref

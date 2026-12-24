"""The checkout client replays a lost reservation and refuses inconsistent owner records."""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from typing import Any

import httpx
import pytest
from conftest import csrf_token
from test_closure_ui import PATH, A, browser_for, item_for
from wwaa_app_sdk.closure import PROFILE, ClosureClient, ClosureRefused


def _client(service: Callable[[httpx.Request], httpx.Response]) -> ClosureClient:
    return ClosureClient(
        "test-grant", client=httpx.Client(base_url="http://testserver", transport=httpx.MockTransport(service))
    )


def test_refusal_keeps_the_owners_reason_and_operation() -> None:
    closure = _client(
        lambda request: httpx.Response(409, json={"detail": "Choice already advanced", "operation_id": A})
    )
    with pytest.raises(ClosureRefused) as caught:
        closure.prepare("A", request_id="reserve-1")
    assert caught.value.status_code == 409
    assert caught.value.detail == "Choice already advanced"
    assert caught.value.operation_id == A
    assert isinstance(caught.value, httpx.HTTPStatusError)
    closure.close()


@pytest.mark.parametrize("body", [b"", b"not json", b"[]", b'{"detail": 7, "operation_id": []}'])
def test_refusal_without_a_usable_body_is_still_typed(body: bytes) -> None:
    closure = _client(lambda request: httpx.Response(422, content=body))
    with pytest.raises(ClosureRefused) as caught:
        closure.status(A)
    assert (caught.value.status_code, caught.value.detail, caught.value.operation_id) == (422, "", None)
    closure.close()


@pytest.mark.parametrize("status", [307, 500, 502, 503])
def test_an_answer_that_may_follow_the_effect_is_not_a_refusal(status: int) -> None:
    def service(request: httpx.Request) -> httpx.Response:
        if request.method == "GET":
            return httpx.Response(200, json={"profile": PROFILE, "operations": [item_for()]})
        return httpx.Response(status, json={"detail": "Internal Server Error"})

    closure = _client(service)
    with pytest.raises(httpx.HTTPStatusError, match="does not say whether") as caught:
        closure.submit(A, "EXECUTE", "digest")
    assert not isinstance(caught.value, ClosureRefused)
    closure.close()

    with browser_for(service) as browser:
        token = csrf_token(browser, PATH)
        form = {"csrf_token": token, "action": "EXECUTE", "operation_id": A, "digest": "digest"}
        page = browser.post(PATH, data=form)
    assert page.status_code == 409
    assert "refused" not in page.text
    assert "<h1 id=\"request-error-title\">Outcome unknown</h1>" in page.text
    assert "the request may have been carried out. Check the original operation" in page.text


def test_page_sent_twice_after_a_lost_reply_reserves_once() -> None:
    created: dict[str, dict[str, Any]] = {}
    lost = [True]

    def service(request: httpx.Request) -> httpx.Response:
        if request.method == "GET":
            return httpx.Response(200, json={"profile": PROFILE, "operations": [item_for()] if created else []})
        body = json.loads(request.content)
        created.setdefault(body["request_id"], body)
        if lost.pop() if lost else False:
            raise httpx.ReadTimeout("lost", request=request)
        return httpx.Response(200, json={"operation_id": A})

    with browser_for(service) as browser:
        token = csrf_token(browser, PATH)
        found = re.search(r'name="request_id" value="([^"]+)"', browser.get(PATH).text)
        assert found is not None
        form = {"csrf_token": token, "action": "PREPARE", "target": "A", "request_id": found[1]}
        assert browser.post(PATH, data=form).status_code == 409
        assert browser.post(PATH, data=form).status_code == 200
    assert list(created) == [found[1]]


def test_page_says_that_an_unsent_request_changed_nothing() -> None:
    def service(request: httpx.Request) -> httpx.Response:
        if request.method == "GET":
            return httpx.Response(200, json={"profile": PROFILE, "operations": []})
        raise httpx.ConnectError("offline", request=request)

    with browser_for(service) as browser:
        token = csrf_token(browser, PATH)
        page = browser.post(PATH, data={"csrf_token": token, "action": "PREPARE", "target": "A"})
    assert page.status_code == 503
    assert "Not sent</h1>" in page.text
    assert "Nothing was changed" in page.text


def test_page_shows_why_the_owner_refused() -> None:
    def service(request: httpx.Request) -> httpx.Response:
        if request.method == "GET":
            return httpx.Response(200, json={"profile": PROFILE, "operations": []})
        return httpx.Response(409, json={"detail": "Review pending or insufficient mandate"})

    with browser_for(service) as browser:
        token = csrf_token(browser, PATH)
        page = browser.post(PATH, data={"csrf_token": token, "action": "PREPARE", "target": "A"})
    assert page.status_code == 409
    assert "The owner refused: Review pending or insufficient mandate." in page.text


def _receipt_change(member: str, value: Any) -> Callable[[dict[str, Any]], None]:
    def change(item: dict[str, Any]) -> None:
        item["history"][-1]["receipts"][2][member] = value

    return change


def _duplicate_owner_operation(item: dict[str, Any]) -> None:
    receipts = item["history"][-1]["receipts"]
    receipts[1]["owner_operation_id"] = receipts[0]["owner_operation_id"]


@pytest.mark.parametrize(
    ("disposition", "change", "words"),
    [
        ("FENCED_UNUSED", _receipt_change("child_refs", ["child-1"]), "Child operations"),
        ("FENCED_UNUSED", _receipt_change("quote_digest", "another"), "different quote"),
        ("FENCED_UNUSED", _receipt_change("term_cid", "another"), "different terms"),
        ("FENCED_UNUSED", _receipt_change("evidence_digests", []), "without evidence"),
        ("FENCED_UNUSED", _receipt_change("effect_refs", ["PAYMENT:1"]), "Effect references"),
        ("EFFECT_FINAL", _receipt_change("effect_refs", []), "Effect references"),
        ("EFFECT_REVERSED", _receipt_change("effect_refs", []), "Effect references"),
        ("FENCED_UNUSED", _duplicate_owner_operation, "operation identifiers"),
    ],
)
def test_inconsistent_owner_record_is_refused(
    disposition: str, change: Callable[[dict[str, Any]], None], words: str
) -> None:
    item = item_for(disposition)
    closure = _client(lambda request: httpx.Response(200, json=item))
    assert closure.status(A)["disposition"] == disposition
    change(item)
    with pytest.raises(ValueError, match=words):
        closure.status(A)
    closure.close()


def test_replacement_price_comes_from_the_owner() -> None:
    item = dict(item_for("FENCED_UNUSED"), replacement_price=11)
    closure = _client(lambda request: httpx.Response(200, json=item))
    with pytest.raises(ValueError, match="Inconsistent booking state"):
        closure.status(A)
    item["replacement_funded"] = False
    assert closure.status(A)["replacement_price"] == 11
    closure.close()

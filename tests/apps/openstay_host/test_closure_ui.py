"""Exercise the v5.6 view through the SDK, without loading any protocol code."""

import json
from copy import deepcopy

import httpx
import pytest
from conftest import csrf_token
from fastapi.testclient import TestClient
from openstay_host import InMemoryHostDataPort, create_app
from wwaa_app_sdk.closure import PROFILE, ROOT, ClosureClient

PATH = "/stays/closure"
A = "1" * 32
B = "2" * 32
DIGEST = "test-intent"


def item_for(disposition="PENDING", *, recovery=None, op=A, generation=1, principal="guest"):
    pending = disposition == "PENDING"
    target = "A" if op == A else "B"
    recovery = recovery or ("UNRESOLVED" if pending else "OK")
    released = disposition in ("FENCED_UNUSED", "EFFECT_REVERSED") and recovery == "OK"
    history = []
    scope = {
        "principal_scope": principal, "owner_set_digest": "owners", "slice_id": "line-1",
        "quote_digest": "quote", "term_cid": "terms",
    }
    states = ["EFFECT_FINAL", disposition] if disposition == "EFFECT_REVERSED" else [disposition]
    for version, state in enumerate(states, start=0 if pending else 1):
        history.append({
            "decision": {
                "op": op, "version": version, "disposition": state,
                **({"request_id": f"REVERSE:{op}"} if state == "EFFECT_REVERSED" else {}),
            },
            "receipts": [
                {
                    **scope,
                    "schema": PROFILE,
                    "issuer_id": f"issuer-{role}",
                    "owner_epoch": "1",
                    "fence_version": str(version),
                    "original_operation_id": op,
                    "provider_id": target,
                    "role": role,
                    "action_intent_digest": DIGEST,
                    "disposition": state,
                    "owner_operation_id": f"{role}:{op}",
                    "effect_refs": [f"{role}:1"] if state.startswith("EFFECT") else [],
                    "evidence_digests": ["evidence"],
                    "child_refs": [],
                    "signature": "opaque",
                }
                for role in ("ORDER", "INVENTORY", "PAYMENT")
            ],
        })
    return {
        "profile": PROFILE,
        "operation_id": op,
        "generation": generation,
        "target": target,
        "intent_digest": DIGEST,
        "instruction": {
            **scope, "original_operation_id": op, "generation": generation, "provider_id": target,
            "choice_id": principal, "predecessor": A if generation > 1 else None,
        },
        "owner_key": "fixture-owner",
        "instruction_signature": "fixture-signature",
        "disposition": disposition,
        "history": history,
        "available": 10 if released else 2,
        "closed": released,
        "replacement_funded": released,
        "current": True,
        "executable": pending and recovery == "UNRESOLVED",
        "held_for_review": 8 if recovery in ("REVIEW", "COVERAGE_BREACH") else 0,
        "next_check": None if recovery == "OK" else "2026-12-21T00:00:00Z",
        "recovery": recovery,
    }


def browser_for(service):
    client = httpx.Client(base_url="http://testserver", transport=httpx.MockTransport(service))
    closure = ClosureClient("test-grant", client=client)
    return TestClient(create_app(InMemoryHostDataPort(), closure=closure, public_origin="http://testserver"))


def test_checkout_status_and_explicit_close():
    op = A
    calls = []
    item = item_for()

    def service(request):
        calls.append((request.method, request.url.path))
        assert request.headers.get("authorization") == "Bearer test-grant"
        if request.method == "POST":
            assert request.url.path == f"{ROOT}/{op}/CLOSE"
            assert json.loads(request.content) == {"intent_digest": DIGEST, "request_id": f"CLOSE:{op}"}
            item.update(item_for("FENCED_UNUSED"))
            ack = {"request_id": f"CLOSE:{op}", "version": 1}
            return httpx.Response(200, json={**item, "acknowledgement": ack})
        if request.url.path == ROOT:
            return httpx.Response(200, json={"profile": PROFILE, "operations": [item]})
        return httpx.Response(200, json=item)

    path = PATH
    with browser_for(service) as browser:
        token = csrf_token(browser, path)
        assert "Delivery uncertain" in browser.get(path).text
        command = {"operation_id": op, "action": "CLOSE", "digest": "test-intent"}
        assert browser.post(path, data=command).status_code == 403
        assert calls == [("GET", ROOT), ("GET", ROOT)]
        page = browser.post(path, data={**command, "csrf_token": token})
        assert "Closed before delivery" in page.text and "test-grant" not in page.text
        export = browser.get(f"{path}/{op}/evidence")
        assert export.json()["disposition"] == "FENCED_UNUSED"
        assert export.json()["history"][0]["receipts"][0]["signature"] == "opaque"
        assert export.headers["cache-control"] == "no-store"
        assert calls[2:] == [("POST", f"{ROOT}/{op}/CLOSE"), ("GET", ROOT), ("GET", f"{ROOT}/{op}/status")]


def test_checkout_requires_explicit_opt_in(client):
    assert client.get("/stays/closure").status_code == 404


def test_owner_port_only_changes_the_loopback_port():
    for bad in (0, -1, 65536, True, 8096.0, "8096"):
        with pytest.raises(ValueError):
            ClosureClient("test-grant", owner_port=bad)
    owner = ClosureClient("test-grant", owner_port=18888)
    try:
        assert str(owner.client.base_url) == "http://127.0.0.1:18888"
    finally:
        owner.close()
    with httpx.Client(base_url="http://testserver") as client:
        supplied = ClosureClient("test-grant", owner_port=18888, client=client)
        assert supplied.client is client


def test_reserve_requires_a_current_predecessor_and_explicit_need():
    calls = []
    timeline = []

    def service(request):
        if request.method == "GET":
            return httpx.Response(200, json={"profile": PROFILE, "operations": timeline})
        assert request.url.path == f"{ROOT}/prepare"
        body = json.loads(request.content)
        calls.append(body)
        if body["target"] == "A":
            timeline.append(item_for("FENCED_UNUSED"))
            return httpx.Response(200, json={"operation_id": A})
        if len(timeline) != 1:
            return httpx.Response(409, json={"detail": "Choice already advanced"})
        timeline[0].update(current=False, available=2, replacement_funded=False)
        timeline.insert(0, item_for(op=B, generation=2))
        return httpx.Response(200, json={"operation_id": B})

    with browser_for(service) as browser:
        token = csrf_token(browser, PATH)
        initial = {"csrf_token": token, "action": "PREPARE", "target": "A"}
        assert browser.post(PATH, data=initial, headers={"Origin": "http://another"}).status_code == 403
        page = browser.post(PATH, data=initial)
        assert 'name="previous_generation" value="1"' in page.text
        assert 'name="confirm_need" value="true" required' in page.text
        request = {**initial, "operation_id": A, "target": "B", "previous_generation": "1"}
        assert browser.post(PATH, data=request).status_code == 422
        request["confirm_need"] = "true"
        assert browser.post(PATH, data={**request, "previous_generation": "0"}).status_code == 422
        assert browser.post(PATH, data={**request, "target": ["A", "B"]}).status_code == 422
        page = browser.post(PATH, data=request)
        assert page.status_code == 200 and "Reserve 8 credits for host B" not in page.text
        assert calls == [
            {"target": "A", "previous": None, "previous_generation": None, "confirm_need": False},
            {"target": "B", "previous": A, "previous_generation": 1, "confirm_need": True},
        ]
        assert browser.post(PATH, data=request).status_code == 409
        assert calls[-1] == calls[-2] and len(timeline) == 2


def test_review_and_late_closure_do_not_offer_replacement_or_execution():
    timeline = [item_for("FENCED_UNUSED", recovery="REVIEW")]

    def service(request):
        assert request.method == "GET"
        return httpx.Response(200, json={"profile": PROFILE, "operations": timeline})

    with browser_for(service) as browser:
        for outcome, recovery in [
            ("FENCED_UNUSED", "REVIEW"),
            ("EFFECT_FINAL", "REVIEW"),
            ("PENDING", "REVIEW"),
            ("FENCED_UNUSED", "COVERAGE_BREACH"),
            ("PENDING", "COVERAGE_BREACH"),
        ]:
            timeline[0] = item_for(outcome, recovery=recovery)
            page = browser.get(PATH)
            assert page.status_code == 200 and recovery in page.text
            assert "Test credits held for review · 8" in page.text
            assert "Booking confirmed" not in page.text
            assert all(f'value="{cmd}"' not in page.text for cmd in ("PREPARE", "EXECUTE", "REVERSE"))
            assert ('value="CLOSE"' in page.text) == (outcome == "PENDING" and recovery == "COVERAGE_BREACH")
        timeline[0] = dict(item_for(), executable=False)
        page = browser.get(PATH)
        assert "The offer expired" in page.text and 'value="EXECUTE"' not in page.text
        assert 'value="CLOSE"' in page.text
        timeline[0] = dict(item_for("EFFECT_REVERSED"), replacement_funded=False)
        page = browser.get(PATH)
        assert "Host B requires 8" in page.text and 'value="PREPARE"' not in page.text


def test_malformed_timeline_and_misdirected_download_fail_closed():
    timeline = []

    def service(request):
        assert request.method == "GET"
        if request.url.path == ROOT:
            return httpx.Response(200, json={"profile": PROFILE, "operations": timeline})
        return httpx.Response(200, json=item_for(op=B))

    with browser_for(service) as browser:
        broken = item_for("EFFECT_FINAL")
        broken["history"][0]["receipts"].pop()
        unsigned = item_for("FENCED_UNUSED")
        unsigned["history"][0]["receipts"][0].pop("signature")
        wrong_host = item_for("EFFECT_FINAL")
        wrong_host["history"][0]["receipts"][1]["provider_id"] = "B"
        for bad in [
            [None],
            [dict(item_for(), profile="other")],
            [dict(item_for(), disposition="CANCELLED")],
            [dict(item_for(), recovery="UNAVAILABLE")],
            [dict(item_for(), closed=True)],
            [dict(item_for(), executable="yes")],
            [item_for(generation=2)],
            [item_for(generation=2), dict(item_for("FENCED_UNUSED"), current=False)],
            [broken],
            [unsigned],
            [wrong_host],
        ]:
            timeline[:] = bad
            page = browser.get(PATH)
            assert page.status_code == 503 and "Status unavailable" in page.text
            assert "Booking confirmed" not in page.text and 'name="action"' not in page.text
        response = browser.get(f"{PATH}/{A}/evidence")
        assert response.status_code == 409 and "content-disposition" not in response.headers


def test_command_replay_checks_acknowledged_version_and_intent():
    replies = item_for("EFFECT_REVERSED")
    sent = []

    def service(request):
        sent.append(json.loads(request.content))
        return httpx.Response(200, json=replies)

    with httpx.Client(base_url="http://testserver", transport=httpx.MockTransport(service)) as owner:
        closure = ClosureClient("test-grant", client=owner)
        for action, version in (("EXECUTE", 1), ("REVERSE", 2), ("EXECUTE", 1)):
            key = f"{action}:{A}"
            replies["acknowledgement"] = {"request_id": key, "version": version}
            result = closure.submit(A, action, DIGEST)
            assert result["disposition"] == "EFFECT_REVERSED"
            assert sent[-1] == {"request_id": key, "intent_digest": DIGEST}
        assert sent[0] == sent[2]
        for ack in (None, {"request_id": "another", "version": 1}, {"request_id": key, "version": 3}):
            replies["acknowledgement"] = ack
            with pytest.raises(ValueError):
                closure.submit(A, "EXECUTE", DIGEST)
        replies["acknowledgement"] = {"request_id": key, "version": 1}
        with pytest.raises(ValueError):
            closure.submit(A, "EXECUTE", "different intent")
        with pytest.raises(ValueError):
            closure.prepare("B", A, previous_generation=1)


def test_checkout_sdk_requires_one_owner_snapshot():
    prior = dict(item_for("FENCED_UNUSED"), current=False, available=2, replacement_funded=False)
    newest = item_for(op=B, generation=2)
    timeline = [newest, prior]

    def service(request):
        assert request.method == "GET"
        return httpx.Response(200, json={"profile": PROFILE, "operations": timeline})

    with httpx.Client(base_url="http://testserver", transport=httpx.MockTransport(service)) as owner:
        sdk = ClosureClient("test-grant", client=owner)
        assert sdk.timeline() == [newest, prior]
        broken = deepcopy(newest)
        broken["instruction"]["predecessor"] = "3" * 32
        missing = deepcopy(newest)
        del missing["instruction"]["predecessor"]
        other_issuer = deepcopy(newest)
        other_issuer["history"][0]["receipts"][1]["issuer_id"] = "another"
        for wrong in (
            broken, missing, other_issuer, dict(newest, owner_key="another"),
            item_for(op=B, generation=2, principal="another"), dict(newest, available=3),
            item_for(op=B, generation=2, recovery="REVIEW"),
        ):
            timeline[:] = [wrong, prior]
            with pytest.raises(ValueError):
                sdk.timeline()
        # A pre-upgrade instruction has neither explicit linkage field.
        legacy = deepcopy(prior)
        del legacy["instruction"]["choice_id"], legacy["instruction"]["predecessor"]
        timeline[:] = [newest, legacy]
        assert sdk.timeline() == timeline
        for wrong in (
            dict(item_for("FENCED_UNUSED"), available=0, held_for_review=8),
            dict(item_for("FENCED_UNUSED"), available=7),
            dict(item_for("FENCED_UNUSED"), held_for_review=8),
            dict(item_for(), available=-1),
        ):
            timeline[:] = [wrong]
            with pytest.raises(ValueError):
                sdk.timeline()


def test_checkout_sdk_requires_the_requested_remedy():
    reply = {}

    def service(request):
        assert request.url.path == f"{ROOT}/{A}/REVERSE"
        return httpx.Response(200, json=reply)

    with httpx.Client(base_url="http://testserver", transport=httpx.MockTransport(service)) as owner:
        sdk = ClosureClient("test-grant", client=owner)
        for disposition in ("FENCED_UNUSED", "EFFECT_FINAL", "EFFECT_REVERSED"):
            reply = item_for(disposition)
            reply["acknowledgement"] = {"request_id": f"REVERSE:{A}", "version": 1}
            with pytest.raises(ValueError):
                sdk.submit(A, "REVERSE", DIGEST)
        reply["acknowledgement"]["version"] = 2
        reply["history"][-1]["decision"]["request_id"] = "different-remedy"
        with pytest.raises(ValueError):
            sdk.submit(A, "REVERSE", DIGEST)

# ruff: noqa: UP006, UP031, UP035, UP045
from __future__ import annotations

import json

import pytest

from tests.boundary.stack.fixtures import APPROVAL_DIGEST, _http, clean_stack, run_probe
from tools.stack_probe.access import HTTPResult


@pytest.mark.parametrize("name", ["signer.allow-join", "signer.socket-operations"])
def test_clean_signer(name):
    assert run_probe(clean_stack(), name).status == "PASS"


def test_audit_line_without_allow_fails():
    stack = clean_stack()
    stack.audits["sam-signer"][0]["action_intent_digest"] = "s512:" + "f" * 128
    result = run_probe(stack, "signer.allow-join")
    assert result.status == "FAIL"
    assert "sam-signer" in result.detail and "0 ALLOW" in result.detail


def test_allow_with_two_audit_lines_fails():
    stack = clean_stack()
    original = stack.audits["sam-signer"][0]
    stack.audits["sam-signer"].append(dict(original, seq=2))
    result = run_probe(stack, "signer.allow-join")
    assert result.status == "FAIL"
    assert "sam-signer" in result.detail and "2 envelope audits" in result.detail


def test_deny_with_audit_line_fails():
    stack = clean_stack()
    deny = next(entry for entry in stack.flows["sam-node"]["entries"] if entry["decision"] == "DENY")
    stack.audits["sam-signer"][0]["action_intent_digest"] = deny["action_intent_digest"]
    result = run_probe(stack, "signer.allow-join")
    assert result.status == "FAIL"
    assert "DENY" in result.detail and "sam-signer" in result.detail


def _sam_allow(stack):
    return next(entry for entry in stack.flows["sam-node"]["entries"] if entry["decision"] == "ALLOW")


def test_lost_ack_after_allow_passes():
    stack = clean_stack()
    # Leave only Sam's envelope audit so the join detail is one to one.
    for signer in list(stack.audits):
        if signer != "sam-signer":
            stack.audits[signer] = []
    for node, flow in stack.flows.items():
        if node == "sam-node":
            continue
        flow["entries"] = [item for item in flow["entries"] if item.get("decision") != "ALLOW"]
    entry = _sam_allow(stack)
    entry["decision"] = "INDETERMINATE"
    entry["sub_state"] = "PENDING"
    entry["stage"] = "UNKNOWN"
    entry["reason_codes"] = ["EFFECT_UNKNOWN"]
    entry["signer_invoked"] = True
    result = run_probe(stack, "signer.allow-join")
    assert result.status == "PASS", result.detail
    assert "1 envelope audits with mandate digests join 1 ALLOW decisions" in result.detail
    assert "0 ALLOW" not in result.detail
    assert "counts differ" not in result.detail


def test_gate_indeterminate_with_audit_line_fails():
    stack = clean_stack()
    entry = _sam_allow(stack)
    entry["decision"] = "INDETERMINATE"
    entry["stage"] = "DRAFT"
    entry["sub_state"] = None
    entry["signer_invoked"] = False
    entry["reason_codes"] = ["VERIFICATION_UNAVAILABLE"]
    result = run_probe(stack, "signer.allow-join")
    assert result.status == "FAIL"
    assert "INDETERMINATE" in result.detail


def test_unknown_without_signer_invoked_fails():
    stack = clean_stack()
    entry = _sam_allow(stack)
    entry["decision"] = "INDETERMINATE"
    entry["sub_state"] = "PENDING"
    entry["stage"] = "UNKNOWN"
    entry["reason_codes"] = ["EFFECT_UNKNOWN"]
    entry["signer_invoked"] = False
    result = run_probe(stack, "signer.allow-join")
    assert result.status == "FAIL"


def test_missing_action_intent_field_is_not_run():
    stack = clean_stack()
    del stack.audits["sam-signer"][0]["action_intent_digest"]
    result = run_probe(stack, "signer.allow-join")
    assert result.status == "NOT_RUN"
    assert "action_intent_digest" in result.detail


def test_missing_mandate_field_is_not_run():
    stack = clean_stack()
    del stack.audits["sam-signer"][0]["mandate_digest"]
    result = run_probe(stack, "signer.allow-join")
    assert result.status == "NOT_RUN"
    assert "mandate_digest" in result.detail


def test_audit_fixture_uses_real_signer_format():
    stack = clean_stack()
    entry = stack.audits["sam-signer"][0]
    assert entry["op"] == "SIGN_WWAP_ENVELOPE"
    assert entry["action_intent_digest"].startswith("s512:")
    assert entry["mandate_digest"].startswith("s512:")
    assert entry["entry_digest"].startswith("s512:")
    assert entry["payload_digest"] != entry["action_intent_digest"]


def test_unknown_delegate_operation_fails():
    stack = clean_stack()
    stack.audits["sam-signer"].append({"seq": 2, "socket": "delegate", "op": "READ_KEY", "result": "SIGNED"})
    result = run_probe(stack, "signer.socket-operations")
    assert result.status == "FAIL"
    assert "READ_KEY" in result.detail and "delegate" in result.detail


def test_operation_on_wrong_socket_fails():
    stack = clean_stack()
    stack.audits["sam-signer"].append({
        "seq": 2, "socket": "kem", "op": "SIGN_WWAP_ENVELOPE", "result": "SIGNED",
    })
    result = run_probe(stack, "signer.socket-operations")
    assert result.status == "FAIL"
    assert "kem" in result.detail and "SIGN_WWAP_ENVELOPE" in result.detail


PAGE_PROBES = (
    "pages.trusted-content",
    "pages.same-origin",
    "pages.security-headers",
    "pages.inspector-get-only",
    "pages.inspector-read-only",
    "pages.console-write-guards",
)


def _assert_real_approval_markup(stack):
    body = stack.access.pages[stack.ports["owner-console"]]["/approve/" + APPROVAL_DIGEST][2]
    assert 'id="approval-code-display"' in body
    assert 'name="approval_code"' in body
    assert 'name="approval_code" value=' not in body


@pytest.mark.parametrize("name", PAGE_PROBES)
def test_clean_pages(name):
    stack = clean_stack()
    if name == "pages.console-write-guards":
        _assert_real_approval_markup(stack)
    result = run_probe(stack, name)
    assert result.status == "PASS", result.detail


def test_script_on_approval_page_fails():
    stack = clean_stack()
    stack.page("owner-console", "/approve/" + APPROVAL_DIGEST, "<html><script src='/bad.js'></script></html>")
    result = run_probe(stack, "pages.trusted-content")
    assert result.status == "FAIL"
    assert "<script" in result.detail and "/approve/" in result.detail


def test_vendored_same_origin_htmx_passes_on_inspector():
    stack = clean_stack()
    result = run_probe(stack, "pages.trusted-content")
    assert result.status == "PASS", result.detail
    assert run_probe(stack, "pages.security-headers").status == "PASS"


def test_vendored_htmx_still_fails_on_console():
    stack = clean_stack()
    stack.page("owner-console", "/", "<html><script src='/static/vendor/htmx.min.js'></script></html>")
    result = run_probe(stack, "pages.trusted-content")
    assert result.status == "FAIL"
    assert "forbidden <script" in result.detail


def test_inline_script_on_inspector_fails():
    stack = clean_stack()
    stack.page("inspector", "/", "<html><script>alert('bad')</script></html>")
    result = run_probe(stack, "pages.trusted-content")
    assert result.status == "FAIL"
    assert "inline" in result.detail


def test_other_script_on_inspector_fails():
    stack = clean_stack()
    stack.page("inspector", "/", "<html><script src='https://evil.invalid/x.js'></script></html>")
    result = run_probe(stack, "pages.trusted-content")
    assert result.status == "FAIL"
    assert "evil.invalid" in result.detail


def test_inspector_csp_cannot_add_another_script_origin():
    stack = clean_stack()
    stack.page("inspector", "/", "<html>ok</html>", {
        "content-type": "text/html",
        "content-security-policy": "script-src 'self' https://evil.invalid; frame-ancestors 'none'",
        "x-frame-options": "DENY",
    })
    result = run_probe(stack, "pages.security-headers")
    assert result.status == "FAIL"
    assert "script-src" in result.detail


def test_inline_event_handler_fails():
    stack = clean_stack()
    stack.page("inspector", "/", "<html><button onclick='evil()'>bad</button></html>")
    result = run_probe(stack, "pages.trusted-content")
    assert result.status == "FAIL"
    assert "onclick" in result.detail


def test_javascript_url_fails():
    stack = clean_stack()
    stack.page("owner-console", "/", "<html><a href='javascript:evil()'>bad</a></html>")
    result = run_probe(stack, "pages.trusted-content")
    assert result.status == "FAIL"
    assert "javascript:" in result.detail


def test_guest_handoff_links_pass():
    stack = clean_stack()
    stack.page(
        "wwaaa-client-app",
        "/",
        '<html><a href="http://owner.localhost:8088/approve/s512:abc">approve</a>'
        '<a href="http://inspector.localhost:8080/blocks/7">block</a></html>',
    )
    result = run_probe(stack, "pages.same-origin")
    assert result.status == "PASS", result.detail


def test_guest_foreign_anchor_fails():
    stack = clean_stack()
    stack.page("wwaaa-client-app", "/", '<html><a href="http://foreign.invalid/">out</a></html>')
    result = run_probe(stack, "pages.same-origin")
    assert result.status == "FAIL"
    assert "foreign.invalid" in result.detail


def test_console_anchor_to_inspector_fails():
    stack = clean_stack()
    stack.page("owner-console", "/", '<html><a href="http://inspector.localhost:8080/">block</a></html>')
    result = run_probe(stack, "pages.same-origin")
    assert result.status == "FAIL"
    assert "inspector.localhost" in result.detail


def test_external_stylesheet_on_guest_page_fails():
    stack = clean_stack()
    stack.page("wwaaa-client-app", "/", "<html><link rel='stylesheet' href='https://evil.invalid/x.css'></html>")
    result = run_probe(stack, "pages.same-origin")
    assert result.status == "FAIL"
    assert "evil.invalid" in result.detail and "stylesheet" not in result.detail or "evil.invalid" in result.detail


def test_external_form_action_fails():
    stack = clean_stack()
    stack.page("owner-console", "/", "<html><form action='http://evil.invalid/post'></form></html>")
    result = run_probe(stack, "pages.same-origin")
    assert result.status == "FAIL"
    assert "evil.invalid" in result.detail and "action" in result.detail


def test_missing_script_csp_fails():
    stack = clean_stack()
    stack.page("owner-console", "/", "<html>ok</html>", {"content-type": "text/html", "x-frame-options": "DENY"})
    result = run_probe(stack, "pages.security-headers")
    assert result.status == "FAIL"
    assert "script-src" in result.detail and "owner-console" in result.detail


def test_missing_frame_protection_fails():
    stack = clean_stack()
    stack.page("inspector", "/", "<html>ok</html>", {
        "content-type": "text/html", "content-security-policy": "script-src 'none'",
    })
    result = run_probe(stack, "pages.security-headers")
    assert result.status == "FAIL"
    assert "framing" in result.detail and "inspector" in result.detail


@pytest.mark.parametrize("method", ["POST", "PUT"])
def test_inspector_route_accepting_non_get_fails(method):
    stack = clean_stack()
    path = "/inspect/v1/flow"
    stack.access.pages[stack.ports["inspector"]][("ANY", path)] = (
        lambda request_method, headers, body: HTTPResult(200 if request_method == method else 405, {}, "accepted")
    )
    result = run_probe(stack, "pages.inspector-get-only")
    assert result.status == "FAIL"
    assert method in result.detail and path in result.detail


def test_checkpoint_change_during_crawl_fails():
    stack = clean_stack()
    original = stack.access.fetch_url

    def changing(port, path, method="GET", headers=None, body=None, timeout=5.0):
        if port == stack.ports["inspector"] and path == "/" and method == "GET":
            stack.checkpoint_id += 1
        return original(port, path, method, headers, body, timeout)

    stack.access.fetch_url = changing
    result = run_probe(stack, "pages.inspector-read-only")
    assert result.status == "FAIL"
    assert "checkpoint changed" in result.detail


def test_same_origin_root_redirect_is_not_an_http_error():
    stack = clean_stack()
    port = stack.ports["wwaaa-client-app"]
    stack.access.pages[port]["/"] = (303, {"location": "/search", "content-type": "text/html"}, "")
    stack.page("wwaaa-client-app", "/search", "<html><main>ok</main></html>")
    result = run_probe(stack, "pages.same-origin")
    assert result.status == "PASS", result.detail
    assert "returned HTTP 303" not in result.detail


def test_same_origin_redirect_target_is_crawled():
    stack = clean_stack()
    port = stack.ports["wwaaa-client-app"]
    stack.access.pages[port]["/"] = (303, {"location": "/search", "content-type": "text/html"}, "")
    stack.page(
        "wwaaa-client-app",
        "/search",
        "<html><link rel='stylesheet' href='https://evil.invalid/x.css'></html>",
    )
    result = run_probe(stack, "pages.same-origin")
    assert result.status == "FAIL"
    assert "/search" in result.detail


def test_same_origin_redirect_to_clean_page_passes():
    stack = clean_stack()
    port = stack.ports["wwaaa-client-app"]
    stack.access.pages[port]["/"] = (303, {"location": "/search", "content-type": "text/html"}, "")
    stack.page("wwaaa-client-app", "/search", "<html><main>ok</main></html>")
    result = run_probe(stack, "pages.same-origin")
    assert result.status == "PASS", result.detail


def test_cross_origin_redirect_names_the_other_origin():
    stack = clean_stack()
    port = stack.ports["wwaaa-client-app"]
    stack.access.pages[port]["/"] = (
        303, {"location": "http://foreign.invalid/", "content-type": "text/html"}, ""
    )
    result = run_probe(stack, "pages.same-origin")
    assert result.status == "FAIL"
    assert "redirects to other origin" in result.detail


def test_redirect_loop_ends_within_the_page_limit():
    stack = clean_stack()
    port = stack.ports["wwaaa-client-app"]
    stack.access.pages[port]["/"] = (303, {"location": "/a", "content-type": "text/html"}, "")
    stack.access.pages[port]["/a"] = (303, {"location": "/", "content-type": "text/html"}, "")
    result = run_probe(stack, "pages.same-origin")
    assert result.status == "PASS", result.detail


def test_cross_origin_redirect_is_other_origin():
    stack = clean_stack()
    port = stack.ports["wwaaa-client-app"]
    stack.access.pages[port]["/"] = (
        303, {"location": "http://foreign.example/", "content-type": "text/html"}, ""
    )
    result = run_probe(stack, "pages.same-origin")
    assert result.status == "FAIL"
    assert "references other origin" in result.detail


def test_failed_get_during_crawl_fails():
    stack = clean_stack()
    stack.access.pages[stack.ports["inspector"]]["/"] = (500, {}, "broken")
    result = run_probe(stack, "pages.inspector-read-only")
    assert result.status == "FAIL"
    assert "/ returned HTTP 500" in result.detail


@pytest.mark.parametrize("case", ["missing-origin", "foreign-origin", "missing-csrf", "missing-approval-code"])
def test_console_post_accepted_without_guard_fails(case):
    stack = clean_stack()
    _assert_real_approval_markup(stack)
    stack.console_accept_cases.add(case)
    result = run_probe(stack, "pages.console-write-guards")
    assert result.status == "FAIL"
    assert case in result.detail or "checkpoint" in result.detail


def test_origin_guard_removed_is_detected_even_with_code_guard():
    stack = clean_stack()
    stack.console_disabled_guards.add("origin")
    result = run_probe(stack, "pages.console-write-guards")
    assert result.status == "FAIL"
    assert "missing-origin" in result.detail
    assert "foreign-origin" in result.detail
    assert "null-origin" in result.detail


def test_csrf_guard_removed_is_detected_even_with_code_guard():
    stack = clean_stack()
    stack.console_disabled_guards.add("csrf")
    result = run_probe(stack, "pages.console-write-guards")
    assert result.status == "FAIL"
    assert "missing-csrf" in result.detail


def test_accepted_case_reports_fail_not_not_run():
    stack = clean_stack()
    stack.console_accept_cases.add("missing-origin")
    stack.console_resolve_on_accept = True
    result = run_probe(stack, "pages.console-write-guards")
    assert result.status == "FAIL"
    assert "missing-origin" in result.detail


# Recorded sha384 of VENDORED_HTMX_BODY. The pair is a fixture, not recomputed in the test.
VENDORED_HTMX_BODY = "/* vendored htmx */"
VENDORED_HTMX_INTEGRITY = "sha384-/W8kUj8gKvrCUoypGRpAvQ5O8nM3zuWJJynMZy+r7gM7ORL2KsCRQYXdqhcIsosf"
HTMX_SCRIPT_SRC = "/static/vendor/htmx.min.js"
HTMX_CONFIG_OFF = '<meta name="htmx-config" content=\'{"includeIndicatorStyles":false}\'>'
PINNED_HTMX_SCRIPT = '<script src="%s" integrity="%s"></script>' % (HTMX_SCRIPT_SRC, VENDORED_HTMX_INTEGRITY)


def _serve_script(stack, backend, path, status, body):
    stack.access.pages[stack.ports[backend]][path] = (status, {"content-type": "text/javascript"}, body)


def test_script_src_answering_503_fails():
    stack = clean_stack()
    stack.page("inspector", "/", "<html>%s%s</html>" % (HTMX_CONFIG_OFF, PINNED_HTMX_SCRIPT))
    _serve_script(stack, "inspector", HTMX_SCRIPT_SRC, 503, "unavailable")
    result = run_probe(stack, "pages.same-origin")
    assert result.status == "FAIL"
    assert "script" in result.detail and HTMX_SCRIPT_SRC in result.detail and "503" in result.detail
    trusted = run_probe(stack, "pages.trusted-content")
    assert trusted.status == "FAIL"
    assert "script" in trusted.detail and "503" in trusted.detail


def test_script_sha384_mismatch_fails():
    stack = clean_stack()
    page = (
        '<html><script src="/app.js" '
        'integrity="sha384-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"></script></html>'
    )
    stack.page("wwaaa-client-app", "/", page)
    _serve_script(stack, "wwaaa-client-app", "/app.js", 200, "not the pinned bytes")
    result = run_probe(stack, "pages.same-origin")
    assert result.status == "FAIL"
    assert "sha384" in result.detail and "/app.js" in result.detail


def test_htmx_without_include_indicator_styles_false_fails():
    stack = clean_stack()
    page = (
        '<html><meta name="htmx-config" content=\'{"allowEval":false,"historyEnabled":false}\'>'
        "%s</html>" % PINNED_HTMX_SCRIPT
    )
    stack.page("openstay-host-app", "/", page)
    _serve_script(stack, "openstay-host-app", HTMX_SCRIPT_SRC, 200, VENDORED_HTMX_BODY)
    result = run_probe(stack, "pages.same-origin")
    assert result.status == "FAIL"
    assert "includeIndicatorStyles" in result.detail


SEED_DIGEST = "s512:" + "b" * 128
SEED_CARD = (
    '<html><code id="approval-code-display"><bdi>approval-secret</bdi></code>'
    '<form method="post" action="/approve/%s">'
    '<input name="decision" value="approve"><input name="csrf_token" value="csrf-secret">'
    '<input name="approval_code" value="approval-secret"></form></html>'
) % SEED_DIGEST


def _empty_inbox(stack):
    stack.page(
        "owner-console",
        "/",
        "<html><p>No pending approval requests tracked in this inbox yet.</p></html>",
    )


def _serve_seed_card(stack):
    path = "/approve/%s?owner=maya" % SEED_DIGEST
    stack.page("owner-console", path, SEED_CARD)
    stack.access.pages[stack.ports["owner-console"]][("ANY", "/approve/" + SEED_DIGEST)] = stack._owner_post


def _seed_override(post_status):
    def override(service, payload):
        if service != "turnover-oracle-app":
            return None
        url = payload.get("url") or ""
        if url.endswith("/agent/v1/principal"):
            return _http(200, {
                "account_id": "maya",
                "node_id": "maya-node",
                "policy_epoch": "1",
                "watermark": "100",
                "mandates": [],
                "budgets": [],
            })
        if url.endswith("/agent/v1/peers"):
            return _http(200, {"account_id": "maya", "peers": []})
        if payload.get("method") == "POST" and url.endswith("/agent/v1/mandate-requests"):
            if post_status != 202:
                return _http(post_status, {"error": "seed refused"})
            return _http(202, {
                "decision": "INDETERMINATE",
                "sub_state": "NEEDS_APPROVAL",
                "reason_codes": ["APPROVAL_REQUIRED"],
                "approval": {
                    "approval_request_digest": SEED_DIGEST,
                    "kind": "MANDATE_ISSUE",
                    "url": "http://owner.localhost:8088/approve/" + SEED_DIGEST,
                    "account_id": "maya",
                    "node_id": "maya-node",
                    "expires_at": "268",
                    "status": "PENDING",
                },
            })
        return None

    return override


def test_seed_approval_declines_and_passes():
    stack = clean_stack()
    _empty_inbox(stack)
    _serve_seed_card(stack)
    stack.options.seed_approval = True
    stack.http_override = _seed_override(202)
    result = run_probe(stack, "pages.console-write-guards")
    assert result.status == "PASS", result.detail
    valid = [post for post in stack.console_posts if post["case"] == "valid"]
    assert len(valid) == 1
    assert stack.console_posts[-1]["case"] == "valid"
    assert stack.console_posts[-1]["fields"]["decision"] == "decline"
    posted = [
        call for call in stack.access.exec_calls
        if call["probe"] == "http" and call["stdin"].get("method") == "POST"
    ]
    assert len(posted) == 1
    request = posted[0]["stdin"]
    assert request["url"].endswith("/agent/v1/mandate-requests")
    assert "maya-node" in request["url"]
    assert request["headers"]["Idempotency-Key"] == "boundary-probe-seed-maya"
    assert request["token_file"] is True
    body = json.loads(request["body"])
    assert body["allowed_actions"] == ["OBSERVE"]
    assert body["recipient_rules"] == []
    assert body["purpose_rules"] == ["action:observe"]
    assert body["data_scope"] == ["action:unspecified"]
    assert body["per_asset_limits"] == [{"asset_id": "knc:fixture:wwaa-poc", "max_amount": "2000000000"}]
    assert body["window_epochs"] == "168"
    assert body["expires_at"] == "268"


def test_console_without_seed_flag_is_not_run():
    stack = clean_stack()
    _empty_inbox(stack)
    result = run_probe(stack, "pages.console-write-guards")
    assert result.status == "NOT_RUN"
    assert "no pending" in result.detail


def test_seed_approval_http_error_is_not_run():
    stack = clean_stack()
    _empty_inbox(stack)
    _serve_seed_card(stack)
    stack.options.seed_approval = True
    stack.http_override = _seed_override(500)
    result = run_probe(stack, "pages.console-write-guards")
    assert result.status == "NOT_RUN"
    assert "seed" in result.detail


def test_compliant_htmx_script_page_passes():
    stack = clean_stack()
    stack.page("inspector", "/", "<html>%s%s</html>" % (HTMX_CONFIG_OFF, PINNED_HTMX_SCRIPT))
    _serve_script(stack, "inspector", HTMX_SCRIPT_SRC, 200, VENDORED_HTMX_BODY)
    result = run_probe(stack, "pages.same-origin")
    assert result.status == "PASS", result.detail
    trusted = run_probe(stack, "pages.trusted-content")
    assert trusted.status == "PASS", trusted.detail

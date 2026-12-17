"""Security, anti-forgery, hostile-text, header, and no-script tests for owner-console."""

from __future__ import annotations

import base64
import copy
import json
import re
from dataclasses import replace
from html.parser import HTMLParser
from pathlib import Path

import httpx
import pytest
from jinja2 import Environment, nodes
from wwaa_core.canonical import dumps
from wwaa_core.dst import digest_text
from wwaa_core.errors import ReasonCode
from wwaa_core.types import record_digest
from wwaa_services.agent_node.api_contract import PROBLEM_MEDIA_TYPE
from wwaa_services.agent_node.border_contract import SyncASGITransport
from wwaa_services.owner_console import (
    APPROVAL_CSP,
    AmountView,
    KeyFingerprintView,
    build_templates,
    sanitize_display_text,
    verify_and_build_card,
)

from .conftest import (
    NODE_PRIMARY,
    OWNER_PRIMARY,
    PUBLIC_ORIGIN,
    ConsoleHarness,
    ElementTreeExtractor,
    extract_csrf_and_code,
    make_mandate_card_response,
)

CONSOLE_ROOT = Path("protocol/wwaa_services/owner_console")


class SecurityHtmlInspector(HTMLParser):
    """Inspect HTML for script tags, event handlers, inline styles, and external URLs."""

    def __init__(self) -> None:
        super().__init__()
        self.scripts: list[str] = []
        self.event_handlers: list[tuple[str, str]] = []
        self.inline_styles: list[str] = []
        self.urls: list[tuple[str, str, str]] = []
        self.manifests: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        lower_tag = tag.lower()
        if lower_tag == "script":
            self.scripts.append(tag)
        attr_map = dict(attrs)
        if lower_tag == "link" and (attr_map.get("rel") or "").lower() == "manifest":
            self.manifests.append(str(attr_map.get("href")))
        for name, value in attrs:
            lname = name.lower()
            if lname.startswith("on"):
                self.event_handlers.append((tag, name))
            if lname == "style":
                self.inline_styles.append(tag)
            if lname in {"src", "href", "action", "formaction"} and value is not None:
                self.urls.append((tag, name, value))


def _client(harness: ConsoleHarness) -> httpx.Client:
    return httpx.Client(
        base_url=PUBLIC_ORIGIN,
        transport=SyncASGITransport(harness.app),
    )


def _assert_security_headers(resp: httpx.Response) -> None:
    assert resp.headers.get("content-security-policy") == APPROVAL_CSP
    assert "script-src 'none'" in resp.headers["content-security-policy"]
    assert "frame-ancestors 'none'" in resp.headers["content-security-policy"]
    assert resp.headers.get("referrer-policy") == "same-origin"
    assert resp.headers.get("referrer-policy") != "no-referrer"
    assert resp.headers.get("x-content-type-options") == "nosniff"
    assert resp.headers.get("x-frame-options") == "DENY"
    assert resp.headers.get("cache-control") == "no-store"


def _cold_count(harness: ConsoleHarness) -> int:
    stats = harness.cold_device.client.get_stats(account_id=OWNER_PRIMARY)
    assert stats.ok and stats.stats is not None
    return int(stats.stats["signatures_by_owner"].get(OWNER_PRIMARY, 0))


@pytest.mark.unit
def test_digest_mismatch_and_noncanonical_bytes_refused(console_harness: ConsoleHarness) -> None:
    """Tampered canonical bytes, lying digest, lying card summary, and non-canonical JSON are refused."""
    good_resp, canonical_mandate = make_mandate_card_response(
        cold_key_id=console_harness.cold_device.owner1_key_id,
        request_seed="tamper-1",
    )

    # 1. Tamper canonical bytes without updating canonical_payload_digest.
    altered_mandate = copy.deepcopy(canonical_mandate)
    altered_mandate["per_asset_limits"][0]["max_amount"] = "999000000"
    bad_bytes_resp = good_resp.model_copy(
        update={
            "canonical_payload_b64": base64.b64encode(dumps(altered_mandate)).decode("ascii"),
        }
    )
    console_harness.node1_backend.add_card(bad_bytes_resp)

    # 2. Non-canonical pretty-printed JSON bytes (distinct mandate digest).
    noncanon_base, noncanon_mandate = make_mandate_card_response(
        cold_key_id=console_harness.cold_device.owner1_key_id,
        mandate_id="mandate-noncanon-2",
        request_seed="tamper-2",
    )
    pretty_bytes = json.dumps(noncanon_mandate, indent=2).encode("utf-8")
    noncanon_digest = noncanon_base.approval_request_digest
    noncanon_resp = noncanon_base.model_copy(
        update={
            "canonical_payload_b64": base64.b64encode(pretty_bytes).decode("ascii"),
        }
    )
    console_harness.node1_backend.add_card(noncanon_resp)

    # 3. Valid canonical bytes & digest, but lying mandate_card summary.
    lying_base, _lying_mandate = make_mandate_card_response(
        cold_key_id=console_harness.cold_device.owner1_key_id,
        mandate_id="mandate-lying-3",
        request_seed="tamper-3",
    )
    lying_digest = lying_base.approval_request_digest
    assert lying_base.mandate_card is not None
    lying_card = lying_base.mandate_card.model_copy(update={"mandate_id": "mandate-other"})
    lying_resp = lying_base.model_copy(
        update={
            "mandate_card": lying_card,
        }
    )
    console_harness.node1_backend.add_card(lying_resp)

    before = _cold_count(console_harness)
    with _client(console_harness) as client:
        r1 = client.get(f"/approve/{bad_bytes_resp.approval_request_digest}")
        assert r1.status_code == 422
        assert r1.headers["content-type"].startswith(PROBLEM_MEDIA_TYPE)
        assert ReasonCode.PAYLOAD_DIGEST_MISMATCH.value in r1.json()["reason_codes"]
        _assert_security_headers(r1)

        r2 = client.get(f"/approve/{noncanon_digest}")
        assert r2.status_code == 422
        assert r2.headers["content-type"].startswith(PROBLEM_MEDIA_TYPE)
        assert ReasonCode.UNTYPED_PROPOSAL.value in r2.json()["reason_codes"]
        _assert_security_headers(r2)

        r3 = client.get(f"/approve/{lying_digest}")
        assert r3.status_code == 422
        assert r3.headers["content-type"].startswith(PROBLEM_MEDIA_TYPE)
        assert ReasonCode.PAYLOAD_DIGEST_MISMATCH.value in r3.json()["reason_codes"]
        _assert_security_headers(r3)

    assert _cold_count(console_harness) == before


@pytest.mark.crypto
def test_wrong_missing_and_reused_approval_code_refused(console_harness: ConsoleHarness) -> None:
    """Missing, wrong, and reused per-approval codes are refused and never invoke cold device."""
    resp1, _ = make_mandate_card_response(
        cold_key_id=console_harness.cold_device.owner1_key_id,
        mandate_id="mandate-code-1",
        request_seed="code-test-1",
    )
    resp2, _ = make_mandate_card_response(
        cold_key_id=console_harness.cold_device.owner1_key_id,
        mandate_id="mandate-code-2",
        request_seed="code-test-2",
    )
    console_harness.node1_backend.add_card(resp1)
    console_harness.node1_backend.add_card(resp2)
    before = _cold_count(console_harness)

    with _client(console_harness) as client:
        p1 = client.get(f"/approve/{resp1.approval_request_digest}")
        assert p1.status_code == 200
        csrf_token, code1 = extract_csrf_and_code(p1.text)

        # Missing code -> 403.
        r_missing = client.post(
            f"/approve/{resp1.approval_request_digest}",
            headers={"Origin": PUBLIC_ORIGIN},
            data={"csrf_token": csrf_token, "decision": "approve"},
        )
        assert r_missing.status_code == 403
        assert ReasonCode.APPROVAL_REQUIRED.value in r_missing.json()["reason_codes"]
        _assert_security_headers(r_missing)
        assert _cold_count(console_harness) == before

        # Wrong code -> 403.
        r_wrong = client.post(
            f"/approve/{resp1.approval_request_digest}",
            headers={"Origin": PUBLIC_ORIGIN},
            data={"csrf_token": csrf_token, "decision": "approve", "approval_code": "WRONG-9999"},
        )
        assert r_wrong.status_code == 403
        assert ReasonCode.APPROVAL_REQUIRED.value in r_wrong.json()["reason_codes"]
        assert _cold_count(console_harness) == before

        # Wrong CSRF token -> 403.
        r_bad_csrf = client.post(
            f"/approve/{resp1.approval_request_digest}",
            headers={"Origin": PUBLIC_ORIGIN},
            data={"csrf_token": "forged-csrf-token", "decision": "approve", "approval_code": code1},
        )
        assert r_bad_csrf.status_code == 403
        assert _cold_count(console_harness) == before

        # Valid code succeeds once on resp1.
        r_ok = client.post(
            f"/approve/{resp1.approval_request_digest}",
            headers={"Origin": PUBLIC_ORIGIN},
            data={"csrf_token": csrf_token, "decision": "approve", "approval_code": code1},
        )
        assert r_ok.status_code == 200
        assert _cold_count(console_harness) == before + 1

        # Reusing code1 on a second pending request resp2 -> refused 403, cold device NOT called.
        p2 = client.get(f"/approve/{resp2.approval_request_digest}")
        assert p2.status_code == 200
        csrf2, _code2 = extract_csrf_and_code(p2.text)

        r_reused = client.post(
            f"/approve/{resp2.approval_request_digest}",
            headers={"Origin": PUBLIC_ORIGIN},
            data={"csrf_token": csrf2, "decision": "approve", "approval_code": code1},
        )
        assert r_reused.status_code == 403
        assert ReasonCode.APPROVAL_REQUIRED.value in r_reused.json()["reason_codes"]
        assert "already been used" in r_reused.json()["detail"]
        assert _cold_count(console_harness) == before + 1


@pytest.mark.unit
def test_origin_null_missing_and_foreign_refused_same_origin_accepted(
    console_harness: ConsoleHarness,
) -> None:
    """Ruling 6: Origin: null, missing Origin, and foreign origins are refused; same-origin accepted."""
    card_resp, _ = make_mandate_card_response(
        cold_key_id=console_harness.cold_device.owner1_key_id,
        request_seed="origin-test-1",
    )
    console_harness.node1_backend.add_card(card_resp)

    with _client(console_harness) as client:
        page = client.get(f"/approve/{card_resp.approval_request_digest}")
        assert page.status_code == 200
        _assert_security_headers(page)
        csrf_token, _code = extract_csrf_and_code(page.text)

        for bad_headers in (
            {"Origin": "null"},
            {"Origin": "http://guest.localhost:8081"},
            {"Origin": "http://host.localhost:8082"},
            {"Origin": "https://evil.example"},
            {},  # missing Origin
        ):
            r = client.post(
                f"/approve/{card_resp.approval_request_digest}",
                headers=bad_headers,
                data={"csrf_token": csrf_token, "decision": "decline"},
            )
            assert r.status_code == 403, f"expected 403 for headers={bad_headers}"
            assert r.headers["content-type"].startswith(PROBLEM_MEDIA_TYPE)
            _assert_security_headers(r)

        assert not console_harness.node1_backend.submissions

        # Same-origin POST succeeds.
        r_same = client.post(
            f"/approve/{card_resp.approval_request_digest}",
            headers={"Origin": PUBLIC_ORIGIN},
            data={"csrf_token": csrf_token, "decision": "decline"},
        )
        assert r_same.status_code == 200
        _assert_security_headers(r_same)
        assert len(console_harness.node1_backend.submissions) == 1


@pytest.mark.unit
def test_hostile_text_fixture_leaves_card_structure_byte_identical_and_excludes_unreturned_data(
    console_harness: ConsoleHarness,
) -> None:
    """Hostile markup, script, bidi controls, very long strings, and query params never alter DOM structure."""
    hostile_label = (
        '<script>alert("xss")</script>'
        '<img src="https://evil.example/x" onerror="alert(1)">'
        "\u202eAPPROVED 0.00 KNC\u202c"
        "<b>UNTRUSTED_APP_CANARY_9999</b>" + ("A" * 120)
    )[:256]

    clean_resp, _ = make_mandate_card_response(
        cold_key_id=console_harness.cold_device.owner1_key_id,
        mandate_id="mandate-clean-1",
        budget_authority_id="budget-clean-1",
        recipient_rules=("acct-peer-1",),
        purpose_rules=("demo:reserve",),
        data_scope=("demo:region_coarse",),
        untrusted_app_label=None,
        request_seed="hostile-clean",
    )
    hostile_resp, _ = make_mandate_card_response(
        cold_key_id=console_harness.cold_device.owner1_key_id,
        mandate_id="m" + ("a" * 127),  # max 128-char ID
        budget_authority_id="b" + ("z" * 127),
        recipient_rules=("r" + ("9" * 127),),
        purpose_rules=("ns" + ("p" * 30) + ":" + ("q" * 64),),
        data_scope=("ns" + ("d" * 30) + ":" + ("s" * 64),),
        untrusted_app_label=hostile_label,
        request_seed="hostile-dirty",
    )
    console_harness.node1_backend.add_card(clean_resp)
    console_harness.node1_backend.add_card(hostile_resp)

    with _client(console_harness) as client:
        r_clean = client.get(f"/approve/{clean_resp.approval_request_digest}")
        r_hostile = client.get(
            f"/approve/{hostile_resp.approval_request_digest}",
            params={
                "label": "<script>alert(2)</script>QUERY_CANARY_7777",
                "return_to": "https://evil.example/phish",
                "amount": "0",
            },
        )
        assert r_clean.status_code == 200
        assert r_hostile.status_code == 200

        # Neither untrusted_app_label nor query params appear anywhere on the page.
        assert "UNTRUSTED_APP_CANARY_9999" not in r_hostile.text
        assert "QUERY_CANARY_7777" not in r_hostile.text
        assert "evil.example" not in r_hostile.text
        assert "<script" not in r_hostile.text.lower()
        assert "\u202e" not in r_hostile.text

        # Card element structure is byte-identical apart from escaped text nodes.
        clean_tree = ElementTreeExtractor(target_id="approval-card")
        clean_tree.feed(r_clean.text)
        hostile_tree = ElementTreeExtractor(target_id="approval-card")
        hostile_tree.feed(r_hostile.text)
        assert clean_tree.tokens == hostile_tree.tokens

    # Defense-in-depth: even if raw hostile strings reached the template renderer directly,
    # Jinja2 autoescaping leaves #approval-card's element structure byte-identical.
    templates = build_templates()
    clean_card = verify_and_build_card(
        clean_resp,
        expected_request_digest=clean_resp.approval_request_digest,
        directory=console_harness.directory,
        current_epoch=10,
        cold_root_key_id=console_harness.cold_device.owner1_key_id,
        answering_node_id=NODE_PRIMARY,
    )
    raw_hostile = '<script>alert(1)</script><div onclick="x=1">\u202eEVIL\u2066</div>' + ("X" * 400)
    sanitized_hostile, had_escaped = sanitize_display_text(raw_hostile)
    assert had_escaped is True
    assert "\u202e" not in sanitized_hostile
    assert "\\u202e" in sanitized_hostile

    injected_card = replace(
        clean_card,
        mandate_id=raw_hostile,
        delegate_id=raw_hostile,
        budget_authority_id=raw_hostile,
        recipient_rules=(raw_hostile,),
        purpose_rules=(raw_hostile,),
        data_scope=(raw_hostile,),
        amounts=(
            AmountView(
                category="Budget cap",
                asset_id=raw_hostile,
                exponent=6,
                raw_units=raw_hostile,
                exact_decimal=raw_hostile,
            ),
            clean_card.amounts[1],
        ),
        key_fingerprints=(
            KeyFingerprintView(role=raw_hostile, full_digest=raw_hostile, fingerprint=raw_hostile),
            *clean_card.key_fingerprints[1:],
        ),
    )

    clean_rendered = templates.env.get_template("approve.html").render(
        card=clean_card,
        approval_code="ABCD-1234",
        csrf_token="tok-1",
        public_origin=PUBLIC_ORIGIN,
    )
    injected_rendered = templates.env.get_template("approve.html").render(
        card=injected_card,
        approval_code="ABCD-1234",
        csrf_token="tok-1",
        public_origin=PUBLIC_ORIGIN,
    )

    t1 = ElementTreeExtractor(target_id="approval-card")
    t1.feed(clean_rendered)
    t2 = ElementTreeExtractor(target_id="approval-card")
    t2.feed(injected_rendered)
    assert t1.tokens == t2.tokens

    inspector = SecurityHtmlInspector()
    inspector.feed(injected_rendered)
    assert inspector.scripts == []
    assert inspector.event_handlers == []
    assert inspector.inline_styles == []


@pytest.mark.unit
def test_no_scripts_no_event_handlers_no_external_urls_and_all_headers_everywhere(
    console_harness: ConsoleHarness,
) -> None:
    """Every page and error carries strict headers, zero script/event handlers, and zero external URLs."""
    card_resp, _ = make_mandate_card_response(
        cold_key_id=console_harness.cold_device.owner1_key_id,
        request_seed="headers-check-1",
    )
    console_harness.node1_backend.add_card(card_resp)
    console_harness.service.register_pending_digest(card_resp.approval_request_digest, "node-owner-1")

    with _client(console_harness) as client:
        html_pages = [
            client.get("/"),
            client.get("/inbox"),
            client.get(f"/approve/{card_resp.approval_request_digest}"),
        ]
        csrf_token, _ = extract_csrf_and_code(html_pages[2].text)
        result_page = client.post(
            f"/approve/{card_resp.approval_request_digest}",
            headers={"Origin": PUBLIC_ORIGIN},
            data={"csrf_token": csrf_token, "decision": "decline"},
        )
        html_pages.append(result_page)

        for resp in html_pages:
            assert resp.status_code == 200
            _assert_security_headers(resp)
            inspector = SecurityHtmlInspector()
            inspector.feed(resp.text)
            assert inspector.scripts == []
            assert inspector.event_handlers == []
            assert inspector.inline_styles == []
            assert inspector.manifests == []
            for tag, attr, url in inspector.urls:
                assert url.startswith(("/", "#")), f"external URL in {tag}[{attr}]={url!r}"

        # Static CSS, /healthz, disabled docs, and error responses all carry security headers.
        css_resp = client.get("/static/console.css")
        assert css_resp.status_code == 200
        _assert_security_headers(css_resp)
        assert not re.search(r"https?://|//cdn|url\(", css_resp.text)
        assert "min-height: 44px" in css_resp.text
        assert "width: min(100%, 430px)" in css_resp.text
        assert "focus-visible" in css_resp.text

        health_resp = client.get("/healthz")
        assert health_resp.status_code == 200
        _assert_security_headers(health_resp)

        for err_path, expected_status in (
            ("/docs", 404),
            ("/redoc", 404),
            ("/openapi.json", 404),
            ("/approve/not-a-digest", 400),
        ):
            err_resp = client.get(err_path)
            assert err_resp.status_code == expected_status
            assert err_resp.headers["content-type"].startswith(PROBLEM_MEDIA_TYPE)
            _assert_security_headers(err_resp)

        # Deep-link GET /approve/{unknown_digest} renders a plain 404 HTML page with zero reflected input.
        unknown_digest = digest_text(
            record_digest(
                "auth.mandate",
                copy.deepcopy(
                    make_mandate_card_response(
                        cold_key_id=console_harness.cold_device.owner1_key_id,
                        mandate_id="mandate-unknown-404",
                    )[1]
                ),
            )
        )
        nf_html = client.get(
            f"/approve/{unknown_digest}",
            params={"ref": "<script>REFLECT_CANARY_8888</script>"},
        )
        assert nf_html.status_code == 404
        assert nf_html.headers["content-type"].startswith("text/html")
        _assert_security_headers(nf_html)
        assert "Approval Request Not Found" in nf_html.text
        assert unknown_digest not in nf_html.text
        assert unknown_digest[5:21] not in nf_html.text
        assert "REFLECT_CANARY_8888" not in nf_html.text
        nf_inspector = SecurityHtmlInspector()
        nf_inspector.feed(nf_html.text)
        assert nf_inspector.scripts == []
        assert nf_inspector.event_handlers == []
        assert nf_inspector.inline_styles == []

        # Explicit JSON Accept receives 404 problem+json, also without reflecting the unknown digest.
        nf_json = client.get(
            f"/approve/{unknown_digest}",
            headers={"Accept": PROBLEM_MEDIA_TYPE},
        )
        assert nf_json.status_code == 404
        assert nf_json.headers["content-type"].startswith(PROBLEM_MEDIA_TYPE)
        _assert_security_headers(nf_json)
        assert unknown_digest not in nf_json.text

    # Templates must have autoescape enabled for every type and zero |safe filters.
    env = build_templates().env
    assert callable(env.autoescape)
    for filename in ("a.html", "a.xml", "a.txt", "a.j2", None):
        assert env.autoescape(filename) is True
    parse_env = Environment(autoescape=True)
    for tpl in (CONSOLE_ROOT / "templates").glob("*.html"):
        parsed = parse_env.parse(tpl.read_text(encoding="utf-8"))
        assert not any(n.name == "safe" for n in parsed.find_all(nodes.Filter)), tpl.name

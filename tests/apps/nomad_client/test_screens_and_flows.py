"""Screen rendering, form-to-port wiring, Act 3 exit drill, and plain booking tests."""

from __future__ import annotations

import html

import pytest
from nomad_client import InMemoryNomadPort, NomadNodePort, SdkNomadPort, SdkNotWiredError
from nomad_client.app import DEFAULT_PUBLIC_ORIGIN
from nomad_client.fixture_port import TERM_CID_ACT1, TERM_CID_ACT3, FixtureScenario

from tests.apps.nomad_client.conftest import (
    ALL_GET_ROUTES,
    ALL_SCENARIOS,
    extract_csrf_and_op_key,
    make_client,
)

pytestmark = pytest.mark.apps


@pytest.mark.parametrize("scenario", ALL_SCENARIOS)
@pytest.mark.parametrize("route", ALL_GET_ROUTES)
def test_every_screen_renders_at_every_fixture_state(
    scenario: FixtureScenario, route: str
) -> None:
    """Every screen must return 200 across every fixture state with footer and headers."""
    client, _ = make_client(scenario)
    resp = client.get(route)
    expected_status = 286 if (route == "/stay/events" and scenario == "resolved") else 200
    assert resp.status_code == expected_status, f"{route} failed in {scenario}: {resp.status_code}"
    assert resp.headers["x-content-type-options"] == "nosniff"
    assert resp.headers["x-frame-options"] == "DENY"
    assert resp.headers["referrer-policy"] == "same-origin"
    assert "default-src 'none'" in resp.headers["content-security-policy"]

    if route != "/stay/events":
        body = resp.text
        assert "Unofficial proof of concept" in body
        assert "valueless test credit" in body
        assert 'class="nm-bottom-nav"' in body


def test_healthz_and_disabled_fastapi_docs() -> None:
    """Health endpoint works; FastAPI CDN-backed docs endpoints are switched off."""
    client, _ = make_client("imported")
    health = client.get("/healthz")
    assert health.status_code == 200
    assert health.json()["status"] == "ok"
    assert health.json()["app"] == "nomad-client"

    for disabled in ("/docs", "/redoc", "/openapi.json"):
        resp = client.get(disabled)
        assert resp.status_code == 404, f"{disabled} must be switched off"


def test_welcome_screen_has_bring_my_stay_cta() -> None:
    """Welcome screen shows the 'bring my stay from another app' call to action."""
    client, _ = make_client("pre_import")
    resp = client.get("/")
    assert resp.status_code == 200
    assert "bring my stay from another app" in resp.text.lower()
    assert 'href="/import"' in resp.text
    assert 'href="/search"' in resp.text


def test_import_screen_shows_dual_verification_reports_and_carried_state() -> None:
    """Import screen renders both reports, byte-identical status, fence, budget, holds, liabilities."""
    client, _ = make_client("imported")
    resp = client.get("/import")
    assert resp.status_code == 200
    body = resp.text
    assert "nomad-node (wwaa_core + liboqs)" in body
    assert "nomad-verify2 (stdlib verify-only)" in body
    assert "BYTE-IDENTICAL: YES" in body
    assert "wwaaa-client-app" in body
    assert "FENCED AT BLOCK #7" in body
    assert "600.000000 KNC" in body
    assert "400.313278 KNC" in body
    assert "350.000000 KNC" in body
    assert "50.000000 KNC" in body
    assert "0.313524 KNC" in body
    assert "op-3e" in body


def test_import_mismatch_refused_and_read_only() -> None:
    """A mismatch between primary and verify2 reports refuses import and shows read-only."""
    client, port = make_client("pre_import")
    get_resp = client.get("/import")
    csrf, op_key = extract_csrf_and_op_key(get_resp.text)

    post_resp = client.post(
        "/import",
        data={
            "csrf_token": csrf,
            "operation_key": op_key,
            "bundle_text": '{"bundle_id":"bad","trigger":"MISMATCH"}',
        },
    )
    assert post_resp.status_code == 409
    assert "BYTE-IDENTICAL: NO" in post_resp.text
    assert "READ-ONLY MODE" in post_resp.text
    assert port.recorded_calls[-1].method == "submit_bundle_import"
    assert port.recorded_calls[-1].idempotency_key == op_key


def test_access_code_view_headers_label_and_reveal_flow() -> None:
    """Access view sets no-store, hx-history=false, and 'static, not person-bound'."""
    client, port = make_client("imported")
    resp = client.get("/stay/access")
    assert resp.status_code == 200
    assert "no-store" in resp.headers.get("cache-control", "")
    assert 'hx-history="false"' in resp.text
    assert "static, not person-bound" in resp.text
    assert "UNREADABLE UNDER NOMAD KEY" in resp.text

    # Step 1: submit unsigned reseal draft
    csrf, op_key = extract_csrf_and_op_key(resp.text)
    reseal_resp = client.post(
        "/stay/access/reseal",
        data={"csrf_token": csrf, "operation_key": op_key},
    )
    assert reseal_resp.status_code == 200
    assert "no-store" in reseal_resp.headers.get("cache-control", "")
    assert "READABLE" in reseal_resp.text
    call = port.recorded_calls[-1]
    assert call.method == "submit_draft"
    assert call.idempotency_key == op_key
    assert call.payload["suggested_action"] == "SEALED_DELIVER"
    assert call.payload["purpose"] == "openstay:access.reseal"

    # Step 2: tap to reveal sealed code
    csrf2, op_key2 = extract_csrf_and_op_key(reseal_resp.text)
    reveal_resp = client.post(
        "/stay/access/reveal",
        data={"csrf_token": csrf2, "operation_key": op_key2, "sealed_id": "sealed-nomad-e2"},
    )
    assert reveal_resp.status_code == 200
    assert "no-store" in reveal_resp.headers.get("cache-control", "")
    assert "482917#" in reveal_resp.text
    assert "static, not person-bound" in reveal_resp.text
    reveal_call = port.recorded_calls[-1]
    assert reveal_call.method == "open_sealed"
    assert reveal_call.payload["sealed_id"] == "sealed-nomad-e2"


def test_full_act3_exit_drill_walkthrough_via_forms() -> None:
    """Walk the complete Act 3 exit drill from pre_import through dispute resolution and BOM."""
    client, port = make_client("pre_import")

    # 1. Import bundle
    page = client.get("/import")
    csrf, op_key = extract_csrf_and_op_key(page.text)
    imp = client.post(
        "/import",
        data={
            "csrf_token": csrf,
            "operation_key": op_key,
            "bundle_text": '{"bundle_id":"bundle-act3-w6","watermark_seq":6}',
        },
    )
    assert imp.status_code == 200
    assert "BYTE-IDENTICAL: YES" in imp.text
    assert port.recorded_calls[-1].method == "submit_bundle_import"

    # 2. Reconcile UNKNOWN op-3e from trip timeline (never re-dispatches)
    stay_page = client.get("/stay")
    assert "op-3e" in stay_page.text
    assert "UNKNOWN" in stay_page.text
    csrf, op_key = extract_csrf_and_op_key(stay_page.text)
    rec = client.post(
        "/operations/op-3e/reconcile",
        data={"csrf_token": csrf, "operation_key": op_key},
    )
    assert rec.status_code == 200
    assert "CONFIRMED" in rec.text
    assert port.recorded_calls[-1].method == "reconcile_operation"
    assert port.recorded_calls[-1].payload["operation_id"] == "op-3e"

    # 3. Checkout of the undisputed 350 KNC part
    co_page = client.get("/stay/checkout")
    assert "350.000000 KNC" in co_page.text
    assert "50.000000 KNC" in co_page.text
    csrf, op_key = extract_csrf_and_op_key(co_page.text)
    co_resp = client.post(
        "/stay/checkout",
        data={"csrf_token": csrf, "operation_key": op_key},
    )
    assert co_resp.status_code == 200
    assert "50.178986 KNC" in co_resp.text
    assert "0.134292 KNC" in co_resp.text
    co_call = port.recorded_calls[-1]
    assert co_call.method == "submit_draft"
    assert co_call.payload["suggested_action"] == "OBSERVE"
    assert co_call.payload["purpose"] == "openstay:checkout.observe"
    assert co_call.payload["proposed_params"]["settle_undisputed_only"] is True

    # 4. Open partial dispute (50 KNC of 400, heating) + accept unsigned draft
    disp_page = client.get("/stay/dispute")
    assert "heating" in disp_page.text.lower()
    assert "50.000000 KNC" in disp_page.text
    assert "400.000000 KNC" in disp_page.text
    assert "Within pinned terms limits" in disp_page.text
    assert "from host, unverified" in disp_page.text
    csrf, op_key = extract_csrf_and_op_key(disp_page.text)
    acc_resp = client.post(
        "/stay/dispute/accept",
        data={
            "csrf_token": csrf,
            "operation_key": op_key,
            "dispute_id": "disp-heating-3",
            "term_cid": TERM_CID_ACT3,
            "hold_id": "H4-booking-3",
        },
    )
    assert acc_resp.status_code == 200
    assert "RESOLVED (Block #8)" in acc_resp.text
    assert "ALLOW" in acc_resp.text
    disp_call = port.recorded_calls[-1]
    assert disp_call.method == "submit_draft"
    assert disp_call.idempotency_key == op_key
    assert disp_call.payload["suggested_action"] == "DISPUTE_SUBMIT"
    assert disp_call.payload["purpose"] == "openstay:dispute.resolve"
    assert disp_call.payload["proposed_params"]["term_cid"] == TERM_CID_ACT3
    assert disp_call.payload["proposed_params"]["dispute_id"] == "disp-heating-3"

    # 5. Final receipt with amounts and SPINE-BOM
    rcpt = client.get("/stay/receipt")
    assert rcpt.status_code == 200
    assert "350.000000 KNC" in rcpt.text
    assert "50.177115 KNC" in rcpt.text
    assert "0.136163 KNC" in rcpt.text
    assert "350.136163 KNC" in rcpt.text
    assert "SPINE-BOM (Bill of Materials)" in rcpt.text
    assert "COMPLETE_FOR_DECLARED_CLOSURE" in rcpt.text


def test_standalone_search_quote_book_path() -> None:
    """Nomad can complete a plain booking on its own via Search -> Quote -> Book."""
    client, port = make_client("pre_import")

    # Search with coarse region only
    search_page = client.get("/search")
    assert "shared: region only" in search_page.text
    csrf, op_key = extract_csrf_and_op_key(search_page.text)
    search_resp = client.post(
        "/search",
        data={
            "csrf_token": csrf,
            "operation_key": op_key,
            "region_coarse": "chicago-north",
            "check_in": "2026-12-18",
            "check_out": "2026-12-20",
        },
    )
    assert search_resp.status_code == 200
    assert "Historic Timber &amp; Brick Two-Flat \u2014 2 nights, 400 KNC" in search_resp.text
    assert "from host, unverified" in search_resp.text
    search_call = port.recorded_calls[-1]
    assert search_call.method == "search_offers"
    assert search_call.payload["region_coarse"] == "chicago-north"
    assert search_call.payload["data_scope"] == ["openstay:region.coarse"]

    # Quote screen
    quote_page = client.get("/quote/offer-alex-flat-1")
    assert quote_page.status_code == 200
    assert "500.391598 KNC" in quote_page.text
    assert "400.000000 KNC" in quote_page.text
    assert "100.000000 KNC" in quote_page.text
    assert "0.391598 KNC" in quote_page.text

    # Book via unsigned draft
    csrf, op_key = extract_csrf_and_op_key(quote_page.text)
    book_resp = client.post(
        "/book/offer-alex-flat-1",
        data={"csrf_token": csrf, "operation_key": op_key, "term_cid": TERM_CID_ACT1},
    )
    assert book_resp.status_code == 200
    assert "ALLOW" in book_resp.text
    book_call = port.recorded_calls[-1]
    assert book_call.method == "submit_draft"
    assert book_call.payload["suggested_action"] == "PAY_HOLD"
    assert book_call.payload["proposed_params"]["term_cid"] == TERM_CID_ACT1


def test_mandate_request_returns_link_only_handoff_to_owner_console() -> None:
    """Mandate request returns an owner console link (port 8088) and never renders an approval."""
    client, port = make_client("imported")
    page = client.get("/mandate")
    assert page.status_code == 200
    assert "M3-sam-nomad" in page.text
    csrf, op_key = extract_csrf_and_op_key(page.text)

    resp = client.post(
        "/mandate/request",
        data={
            "csrf_token": csrf,
            "operation_key": op_key,
            "max_budget_micro": "600000000",
            "duration_days": "7",
        },
    )
    assert resp.status_code == 200
    assert "http://owner.localhost:8088/approve/s512:" in resp.text
    assert "Nomad never renders an approval card" in resp.text
    call = port.recorded_calls[-1]
    assert call.method == "request_mandate"
    assert call.payload["max_budget_micro"] == "600000000"
    assert call.payload["duration_days"] == 7
    assert call.payload["deny_ai_training"] is True


def test_htmx_event_polling_status_codes() -> None:
    """Event polling returns 200 initially, 204 when idle, and 286 when stay is settled."""
    client, _ = make_client("imported")
    initial = client.get("/stay/events")
    assert initial.status_code == 200
    assert 'hx-trigger="every 2s"' in initial.text

    idle = client.get("/stay/events?cursor=999")
    assert idle.status_code == 204

    resolved_client, _ = make_client("resolved")
    done = resolved_client.get("/stay/events?cursor=999")
    assert done.status_code == 286


def test_csrf_token_required() -> None:
    """A state-changing form without its anti-forgery token is rejected."""
    client, _ = make_client("imported")
    no_csrf = client.post("/stay/checkout", data={})
    assert no_csrf.status_code == 403
    assert no_csrf.headers["referrer-policy"] == "same-origin"


@pytest.mark.parametrize(
    "scenario, form_page, submit_path, fields",
    [
        pytest.param(
            "pre_import",
            "/import",
            "/import",
            {"bundle_text": '{"bundle_id":"bundle-act3-w6","watermark_seq":6}'},
            id="import",
        ),
        pytest.param(
            "imported",
            "/stay",
            "/operations/op-3e/reconcile",
            {},
            id="operation-reconcile",
        ),
        pytest.param(
            "imported", "/stay/access", "/stay/access/reseal", {}, id="access-reseal"
        ),
        pytest.param("imported", "/stay/checkout", "/stay/checkout", {}, id="checkout"),
        pytest.param(
            "imported",
            "/stay/dispute",
            "/stay/dispute/accept",
            {
                "dispute_id": "disp-heating-3",
                "term_cid": TERM_CID_ACT3,
                "hold_id": "H4-booking-3",
            },
            id="dispute-accept",
        ),
        pytest.param(
            "imported",
            "/mandate",
            "/mandate/request",
            {"max_budget_micro": "600000000", "duration_days": "7"},
            id="mandate-request",
        ),
        pytest.param(
            "pre_import",
            "/search",
            "/search",
            {
                "region_coarse": "chicago-north",
                "check_in": "2026-12-18",
                "check_out": "2026-12-20",
            },
            id="search",
        ),
    ],
)
@pytest.mark.parametrize(
    "origin, expected_status",
    [
        pytest.param(DEFAULT_PUBLIC_ORIGIN, 200, id="configured-public-origin"),
        pytest.param("null", 403, id="null-origin"),
        pytest.param("http://testserver", 403, id="other-origin"),
    ],
)
def test_state_changing_forms_enforce_origin_and_csrf(
    scenario: FixtureScenario,
    form_page: str,
    submit_path: str,
    fields: dict[str, str],
    origin: str,
    expected_status: int,
) -> None:
    """Each form group accepts only the configured Origin with a valid token."""
    client, _ = make_client(scenario)
    page = client.get(form_page)
    csrf, op_key = extract_csrf_and_op_key(page.text)

    response = client.post(
        submit_path,
        data={"csrf_token": csrf, "operation_key": op_key, **fields},
        headers={"Origin": origin},
    )

    assert response.status_code == expected_status
    assert response.headers["referrer-policy"] == "same-origin"


def test_import_file_upload_calls_port() -> None:
    """Uploading a JSON bundle file via multipart form submits bytes to the port."""
    client, port = make_client("pre_import")
    page = client.get("/import")
    csrf, op_key = extract_csrf_and_op_key(page.text)

    resp = client.post(
        "/import",
        data={"csrf_token": csrf, "operation_key": op_key},
        files={
            "bundle_file": (
                "act3-bundle.json",
                b'{"bundle_id":"bundle-act3-w6","watermark_seq":6}',
                "application/json",
            )
        },
    )
    assert resp.status_code == 200
    assert "BYTE-IDENTICAL: YES" in resp.text
    assert port.recorded_calls[-1].method == "submit_bundle_import"
    assert port.recorded_calls[-1].idempotency_key == op_key


def test_brief_listing_title_exact_em_dash_on_all_listing_pages() -> None:
    """Brief scenario listing title must appear byte-for-byte with U+2014 EM DASH."""
    expected_title = "Historic Timber & Brick Two-Flat \u2014 2 nights, 400 KNC"
    expected_html = "Historic Timber &amp; Brick Two-Flat \u2014 2 nights, 400 KNC"

    for scenario in ("imported", "plain_booked"):
        client, _ = make_client(scenario)
        for route in ("/", "/stay", "/quote/offer-alex-flat-1"):
            resp = client.get(route)
            assert resp.status_code == 200
            assert expected_html in resp.text, f"Missing exact em-dash title on {route} ({scenario})"
            assert expected_title in html.unescape(resp.text)

    search_client, _ = make_client("pre_import")
    search_get = search_client.get("/search")
    csrf, op_key = extract_csrf_and_op_key(search_get.text)
    search_post = search_client.post(
        "/search",
        data={
            "csrf_token": csrf,
            "operation_key": op_key,
            "region_coarse": "chicago-north",
            "check_in": "2026-12-18",
            "check_out": "2026-12-20",
        },
    )
    assert search_post.status_code == 200
    assert expected_html in search_post.text
    assert expected_title in html.unescape(search_post.text)


def test_port_protocol_conformance_and_sdk_stub() -> None:
    """Both InMemoryNomadPort and SdkNomadPort conform to NomadNodePort."""
    mem_port = InMemoryNomadPort()
    sdk_port = SdkNomadPort(node_url="http://nomad-node:7100/agent/v1", app_token="tok-demo")
    assert isinstance(mem_port, NomadNodePort)
    assert isinstance(sdk_port, NomadNodePort)
    with pytest.raises(SdkNotWiredError):
        sdk_port.get_principal()

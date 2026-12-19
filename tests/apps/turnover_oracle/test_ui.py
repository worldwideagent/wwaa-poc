"""UI and HTTP integration tests for Maya's one-screen publisher app (standalone mode)."""

from __future__ import annotations

import re
from html.parser import HTMLParser

import pytest
from fastapi.testclient import TestClient
from turnover_oracle.app import CSRF_COOKIE_NAME, HTMX_INTEGRITY, create_app
from turnover_oracle.config import AppSettings
from turnover_oracle.fixtures import (
    BRIEF_INJECTION_SENTENCE,
    FixtureStateName,
    InMemoryPublisherPort,
)

ALL_FIXTURE_STATES: tuple[FixtureStateName, ...] = (
    "unpublished",
    "published_idle",
    "pending_consultation",
    "settled_act2",
    "hostile_input",
    "failed_invariant",
    "lost_ack_unknown",
)


def _extract_csrf(page_html: str) -> str:
    match = re.search(r'name="_csrf"\s+value="([^"]+)"', page_html)
    assert match is not None, "CSRF hidden input missing from rendered page"
    return match.group(1)


class _TagInspector(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.scripts: list[dict[str, str | None]] = []
        self.imgs: list[dict[str, str | None]] = []
        self.injected_attrs: list[tuple[str, str, str | None]] = []
        self.bdi_texts: list[str] = []
        self._in_bdi = False

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr_map = dict(attrs)
        if tag == "script":
            self.scripts.append(attr_map)
        elif tag == "img":
            self.imgs.append(attr_map)
        elif tag == "bdi":
            self._in_bdi = True
        for name, value in attrs:
            if name.startswith("on") or (name == "hx-get" and value == "/actions/publish"):
                self.injected_attrs.append((tag, name, value))

    def handle_endtag(self, tag: str) -> None:
        if tag == "bdi":
            self._in_bdi = False

    def handle_data(self, data: str) -> None:
        if self._in_bdi:
            self.bdi_texts.append(data)


@pytest.mark.apps
@pytest.mark.parametrize("state", ALL_FIXTURE_STATES)
def test_every_screen_renders_at_each_fixture_state(state: FixtureStateName) -> None:
    port = InMemoryPublisherPort.for_fixture_state(state)
    app = create_app(port)
    client = TestClient(app)

    resp = client.get("/")
    assert resp.status_code == 200
    body = resp.text

    # Standalone mode keeps its visible standalone banner.
    assert "Standalone mode:" in body
    assert 'class="standalone-banner"' in body

    # Exact module identity, fee, stated invariants (formatted as decimals), and licence terms on every state.
    assert "SmartTurnover &amp; Acoustic/HVAC Invariant Verifier v1" in body
    assert "wwap://maya/turnover-verifier-v1" in body
    assert "10.000000 KNC" in body
    assert "75.00 dB" in body
    assert "55.00 dB" in body
    assert "16.00" in body
    assert "26.00" in body
    assert "5.00" in body
    assert "0.35 ACH" in body
    assert "65.00 %" in body
    assert "CONSULT_EXECUTE" in body
    assert "AI_TRAINING" in body
    assert "REDISTRIBUTE" in body

    # Both upstream BOM contributors with their shares.
    assert "Upstream_Acoustic_Rubric_Lab" in body
    assert "60%" in body
    assert "Upstream_ColdClimate_HVAC_Coop" in body
    assert "40%" in body

    # Mobile-first viewport (without disabling zoom), bottom nav, htmx SRI, footer disclaimer.
    assert '<meta name="viewport" content="width=device-width, initial-scale=1">' in body
    assert "maximum-scale" not in body
    assert "user-scalable=no" not in body
    assert 'class="bottom-nav"' in body
    assert f'src="/static/vendor/htmx.min.js" integrity="{HTMX_INTEGRITY}"' in body
    assert 'hx-get="/partials/live"' in body
    assert "Working concept of the WWAA v5.3 protocol" in body
    assert "valueless KNC test credit" in body

    # Security headers including Ruling 6 Referrer-Policy: same-origin.
    assert "default-src 'none'" in resp.headers["content-security-policy"]
    assert resp.headers["referrer-policy"] == "same-origin"
    assert resp.headers["x-frame-options"] == "DENY"
    assert resp.headers["x-content-type-options"] == "nosniff"

    # Polled partial also renders cleanly with Referrer-Policy: same-origin.
    partial = client.get("/partials/live")
    assert partial.status_code == 200
    assert partial.headers["referrer-policy"] == "same-origin"
    assert "SmartTurnover &amp; Acoustic/HVAC Invariant Verifier v1" in partial.text


@pytest.mark.apps
def test_settled_act2_displays_exact_node_reported_amounts() -> None:
    port = InMemoryPublisherPort.for_fixture_state("settled_act2")
    client = TestClient(create_app(port))

    body = client.get("/").text
    assert "7.000000 KNC" in body
    assert "1.680000 KNC" in body
    assert "1.120000 KNC" in body
    assert "0.062350 KNC" in body
    assert "0.137650 KNC" in body
    assert "Block B4" in body
    assert "PASS" in body
    assert "SETTLED" in body


@pytest.mark.apps
def test_hostile_counterparty_text_renders_escaped_and_inert() -> None:
    port = InMemoryPublisherPort.for_fixture_state("hostile_input")
    client = TestClient(create_app(port))

    body = client.get("/").text

    # No unescaped script tag, image tag, bidi override, or injected hx-get attribute in rendered HTML.
    assert '<script>alert("xss")</script>' not in body
    assert "<script>window.pwned=true</script>" not in body
    assert "<img src=x onerror=alert(1)>" not in body
    assert '<div hx-get="/actions/publish"' not in body
    assert "\u202e" not in body
    assert "&lt;script&gt;" in body

    # Parse DOM to prove zero injected tags/handlers exist and hostile text is inert inside <bdi hx-disable>.
    inspector = _TagInspector()
    inspector.feed(body)
    assert len(inspector.scripts) == 1
    assert inspector.scripts[0].get("src") == "/static/vendor/htmx.min.js"
    assert inspector.scripts[0].get("integrity") == HTMX_INTEGRITY
    assert inspector.imgs == []
    assert inspector.injected_attrs == []

    combined_bdi = " ".join(inspector.bdi_texts)
    assert '<script>alert("xss")</script>' in combined_bdi
    assert BRIEF_INJECTION_SENTENCE in combined_bdi
    assert "From counterparty, unverified" in body
    assert "<bdi hx-disable>" in body


@pytest.mark.apps
def test_publish_form_calls_port_with_expected_unsigned_drafts() -> None:
    port = InMemoryPublisherPort.for_fixture_state("unpublished")
    settings = AppSettings(public_origin="http://publisher.localhost:8085")
    client = TestClient(create_app(port, settings=settings))

    initial = client.get("/")
    assert initial.status_code == 200
    assert "UNPUBLISHED" in initial.text
    csrf = _extract_csrf(initial.text)

    post_resp = client.post(
        "/actions/publish",
        data={"_csrf": csrf, "operation_key": "ui-op-pub-1"},
        headers={
            "HX-Request": "true",
            "Origin": "http://publisher.localhost:8085",
        },
    )
    assert post_resp.status_code == 200
    assert "PUBLISHED" in post_resp.text
    assert len(port.submitted_bom_drafts) == 1
    assert len(port.submitted_terms_drafts) == 1
    assert len(port.submitted_drafts) == 1
    assert port.submitted_bom_drafts[0][0] == "ui-op-pub-1:bom"
    assert port.submitted_terms_drafts[0][0] == "ui-op-pub-1:terms"
    assert port.submitted_drafts[0][0] == "ui-op-pub-1:publish"
    assert port.submitted_drafts[0][1].suggested_action == "PUBLISH"


@pytest.mark.apps
def test_poll_once_form_invokes_handler_and_updates_uses() -> None:
    port = InMemoryPublisherPort.for_fixture_state("pending_consultation")
    client = TestClient(create_app(port))

    initial = client.get("/")
    assert "1 queued" in initial.text
    csrf = _extract_csrf(initial.text)

    resp = client.post(
        "/actions/poll-once",
        data={"_csrf": csrf},
        headers={"Origin": "http://publisher.localhost:8085"},
        follow_redirects=True,
    )
    assert resp.status_code == 200
    assert "0 queued" in resp.text
    assert "1 recorded" in resp.text
    assert len(port.submitted_drafts) == 1
    assert port.submitted_drafts[0][1].suggested_action == "ATTEST"


@pytest.mark.apps
def test_reconcile_form_in_standalone_lost_ack_unknown_state() -> None:
    port = InMemoryPublisherPort.for_fixture_state("lost_ack_unknown")
    client = TestClient(create_app(port))

    initial = client.get("/")
    assert "UNKNOWN" in initial.text
    assert "EFFECT_UNKNOWN" in initial.text
    csrf = _extract_csrf(initial.text)

    resp = client.post(
        "/actions/reconcile",
        data={
            "_csrf": csrf,
            "operation_id": "op-attest-unknown-001",
            "operation_key": "rec-ui-1",
        },
        headers={
            "HX-Request": "true",
            "Origin": "http://publisher.localhost:8085",
        },
    )
    assert resp.status_code == 200
    assert "Reconciled" in resp.text
    assert "CONFIRMED" in resp.text
    assert port.submitted_drafts == []
    assert port.reconciled_operations == [("rec-ui-1", "op-attest-unknown-001")]


@pytest.mark.apps
def test_csrf_and_origin_ruling6_in_standalone_mode() -> None:
    port = InMemoryPublisherPort.for_fixture_state("unpublished")
    settings = AppSettings(public_origin="http://publisher.localhost:8085")
    client = TestClient(create_app(port, settings=settings))

    initial = client.get("/")
    assert initial.headers["referrer-policy"] == "same-origin"
    csrf = _extract_csrf(initial.text)

    # Missing CSRF rejected.
    no_csrf = client.post("/actions/publish", data={"operation_key": "bad-1"})
    assert no_csrf.status_code == 403

    # Wrong CSRF rejected.
    bad_csrf = client.post(
        "/actions/publish",
        data={"_csrf": "wrong-token", "operation_key": "bad-2"},
    )
    assert bad_csrf.status_code == 403

    # Ruling 6 case 1: Origin: null MUST be refused even with valid CSRF.
    null_origin = client.post(
        "/actions/publish",
        data={"_csrf": csrf, "operation_key": "bad-null"},
        headers={"Origin": "null"},
    )
    assert null_origin.status_code == 403

    # Ruling 6 case 2: foreign origin MUST be refused even with valid CSRF.
    cross_origin = client.post(
        "/actions/publish",
        data={"_csrf": csrf, "operation_key": "bad-3"},
        headers={"Origin": "http://evil.localhost:9999"},
    )
    assert cross_origin.status_code == 403
    assert port.submitted_drafts == []

    # Ruling 6 case 3: matching public_origin + matching CSRF is accepted.
    good_origin = client.post(
        "/actions/publish",
        data={"_csrf": csrf, "operation_key": "good-origin-1"},
        headers={"Origin": "http://publisher.localhost:8085", "HX-Request": "true"},
    )
    assert good_origin.status_code == 200
    assert len(port.submitted_drafts) == 1
    assert client.cookies.get(CSRF_COOKIE_NAME) == csrf


@pytest.mark.apps
def test_live_partial_returns_204_when_cursor_unchanged() -> None:
    port = InMemoryPublisherPort.for_fixture_state("published_idle")
    client = TestClient(create_app(port))

    cursor = port.get_module_snapshot().feed_cursor
    unchanged = client.get("/partials/live", params={"cursor": cursor})
    assert unchanged.status_code == 204
    assert unchanged.text == ""

    changed = client.get("/partials/live", params={"cursor": "stale-cursor"})
    assert changed.status_code == 200


@pytest.mark.apps
def test_fastapi_docs_switched_off_and_healthz_ok() -> None:
    port = InMemoryPublisherPort.for_fixture_state("unpublished")
    client = TestClient(create_app(port))

    assert client.get("/docs").status_code == 404
    assert client.get("/redoc").status_code == 404
    assert client.get("/openapi.json").status_code == 404

    health = client.get("/healthz")
    assert health.status_code == 200
    assert health.json() == {"status": "ok", "service": "turnover-oracle-app"}


@pytest.mark.apps
def test_static_css_contains_44px_touch_target_rule_and_htmx_is_served() -> None:
    port = InMemoryPublisherPort.for_fixture_state("unpublished")
    client = TestClient(create_app(port))

    css = client.get("/static/app.css")
    assert css.status_code == 200
    assert "min-height: 44px" in css.text
    assert "min-width: 44px" in css.text
    assert "max-width: 430px" in css.text

    htmx = client.get("/static/vendor/htmx.min.js")
    assert htmx.status_code == 200
    assert len(htmx.content) == 52182

    manifest = client.get("/static/manifest.webmanifest")
    assert manifest.status_code == 200

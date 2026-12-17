"""Security and boundary tests for scenarios/control (WP CTRL).

Verifies:
- Origin and CSRF enforcement on EVERY state-changing POST route.
- Hostile HTML/JS/htmx text returned by the ControlPort renders escaped and inert.
- Zero external URLs in any rendered page or static asset.
- Vendored htmx matches third_party/htmx/htmx.min.js byte-for-byte with SRI hash.
- Jinja2 autoescape enabled on every template and zero |safe filters.
- Strict import allowlist: only itself, stdlib, fastapi, starlette, jinja2,
  httpx, and pydantic (plus uvicorn in __main__.py only); nothing from
  protocol/, apps/, or sdk/.
"""

from __future__ import annotations

import ast
import re
import sys
from html.parser import HTMLParser
from pathlib import Path

import pytest
from jinja2 import Environment, nodes

from scenarios.control.app import HTMX_INTEGRITY, PACKAGE_DIR, STATIC_DIR, TEMPLATES_DIR, create_app
from scenarios.control.catalog import ATTACK_ORDER
from scenarios.control.fixture_port import (
    HOSTILE_PAYLOAD_HTMX,
    HOSTILE_PAYLOAD_IMG,
    HOSTILE_PAYLOAD_SCRIPT,
    FixtureStateName,
    InMemoryControlPort,
)
from tests.scenarios.control.conftest import auth_headers, fetch_csrf_token, make_client

pytestmark = [pytest.mark.boundary]

EXTERNAL_URL_RE = re.compile(
    r"(?:https?://|(?<![:\w])//[A-Za-z0-9.-]+\.[A-Za-z]{2,})",
    re.IGNORECASE,
)

ALLOWED_THIRD_PARTY = frozenset(
    {
        "scenarios",
        "fastapi",
        "starlette",
        "jinja2",
        "httpx",
        "pydantic",
    }
)

FORBIDDEN_TOP_LEVEL = frozenset(
    {
        "protocol",
        "wwaa_core",
        "wwaa_ledger",
        "wwaa_services",
        "wwaa_verify2",
        "apps",
        "openstay_host",
        "wwaaa_client",
        "nomad_client",
        "turnover_oracle",
        "sdk",
        "wwaa_app_sdk",
        "oqs",
        "cryptography",
        "rfc8785",
    }
)

ALL_FIXTURE_STATES: tuple[FixtureStateName, ...] = (
    "on",
    "off",
    "drill_done",
    "all_passed",
    "mixed_attacks",
    "hostile_text",
)


class _AssetAndLinkCollector(HTMLParser):
    """Collect URL-bearing attributes from rendered HTML."""

    def __init__(self) -> None:
        super().__init__()
        self.urls: list[tuple[str, str, str]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        for name, value in attrs:
            if name in {"src", "href", "action", "hx-get", "hx-post"} and value is not None:
                self.urls.append((tag, name, value))


FORM_GROUP_CASES: list[tuple[str, dict[str, str]]] = [
    ("/v1/clock/advance", {"step": "plus_1h"}),
    ("/v1/faults", {"fault": "drop_ack_once", "target_node": "sam-node"}),
    ("/v1/drills/exit", {}),
    ("/v1/redteam/rt1", {}),
]

POST_CASES: list[tuple[str, dict[str, str]]] = [
    *FORM_GROUP_CASES,
    *[(f"/v1/redteam/{aid}", {}) for aid in ATTACK_ORDER if aid != "rt1"],
]


@pytest.mark.parametrize(("path", "payload"), FORM_GROUP_CASES)
def test_form_groups_accept_public_origin_and_refuse_null_or_foreign_origins(
    path: str, payload: dict[str, str]
) -> None:
    """Each route group accepts its public Origin and refuses opaque or foreign Origins."""
    port = InMemoryControlPort(controls_enabled=True)
    client, _ = make_client(port=port)
    csrf = fetch_csrf_token(client)
    public_origin = client.app.state.settings.public_origin

    accepted = client.post(
        path,
        data={**payload, "_csrf": csrf},
        headers=auth_headers(origin=public_origin),
        follow_redirects=False,
    )
    assert accepted.status_code == 303
    assert len(port.recorded_calls) == 1

    for refused_origin in ("null", "https://evil.example"):
        refused = client.post(
            path,
            data={**payload, "_csrf": csrf},
            headers=auth_headers(origin=refused_origin),
        )
        assert refused.status_code == 403

    assert len(port.recorded_calls) == 1


def test_all_responses_use_same_origin_referrer_policy() -> None:
    """HTML in every state, form fragments, errors, and static files carry the browser-safe policy."""
    html_responses = []
    for state in ALL_FIXTURE_STATES:
        client, _ = make_client(state)
        html_responses.extend(client.get(path) for path in ("/", "/partials/board"))

    client, _ = make_client("on")
    csrf = fetch_csrf_token(client)
    html_responses.extend(
        client.post(
            path,
            data={**payload, "_csrf": csrf},
            headers=auth_headers(hx_request=True),
        )
        for path, payload in FORM_GROUP_CASES
    )
    other_responses = [
        client.get("/static/control.css"),
        client.get("/static/vendor/htmx.min.js"),
        client.get("/does-not-exist"),
        client.post(
            "/v1/faults",
            data={"_csrf": csrf},
            headers=auth_headers(origin="null"),
        ),
    ]

    for response in html_responses:
        assert response.status_code == 200
        assert response.headers["content-type"].startswith("text/html")
    for response in [*html_responses, *other_responses]:
        request = response.request
        assert response.headers["Referrer-Policy"] == "same-origin", (
            f"Wrong Referrer-Policy for {request.method} {request.url.path}"
        )


@pytest.mark.parametrize(("path", "payload"), POST_CASES)
def test_posts_without_valid_origin_or_csrf_are_refused(path: str, payload: dict[str, str]) -> None:
    """Every POST route refuses missing/wrong Origin and missing/wrong CSRF with 403."""
    port = InMemoryControlPort(controls_enabled=True)
    client, _ = make_client(port=port)
    csrf = fetch_csrf_token(client)

    # 1. Missing Origin header (even with valid CSRF) -> 403
    r_no_origin = client.post(path, data={**payload, "_csrf": csrf})
    assert r_no_origin.status_code == 403

    # 2. Wrong Origin header (cross-origin from guest app or external site) -> 403
    for bad_origin in (
        "http://guest.localhost:8081",
        "http://owner.localhost:8088",
        "https://evil.example",
        "null",
    ):
        r_bad_origin = client.post(
            path,
            data={**payload, "_csrf": csrf},
            headers={"Origin": bad_origin},
        )
        assert r_bad_origin.status_code == 403, f"Expected 403 for Origin={bad_origin!r} on {path}"

    # 3. Valid Origin, missing CSRF token -> 403
    r_no_csrf = client.post(path, data=payload, headers=auth_headers())
    assert r_no_csrf.status_code == 403

    # 4. Valid Origin, wrong CSRF token -> 403
    r_bad_csrf = client.post(
        path,
        data={**payload, "_csrf": "wrong-csrf-token-value"},
        headers=auth_headers(),
    )
    assert r_bad_csrf.status_code == 403

    # 5. Valid Origin + token without session cookie -> 403
    fresh_client, _ = make_client(port=port)
    r_no_cookie = fresh_client.post(
        path,
        data={**payload, "_csrf": csrf},
        headers=auth_headers(),
    )
    assert r_no_cookie.status_code == 403

    # None of the refused requests may have reached the port.
    assert port.recorded_calls == []


def test_hostile_text_from_port_renders_escaped_and_inert() -> None:
    """Script tags, img onerror, and hx-get payloads from the port render escaped inside <bdi hx-disable>."""
    client, _ = make_client("hostile_text")
    for route in ("/", "/partials/board"):
        resp = client.get(route)
        assert resp.status_code == 200
        body = resp.text

        # Raw dangerous tags/attributes MUST NOT appear unescaped.
        assert HOSTILE_PAYLOAD_SCRIPT not in body
        assert HOSTILE_PAYLOAD_IMG not in body
        assert HOSTILE_PAYLOAD_HTMX not in body
        assert "<script>window.__ctrlPwned" not in body
        assert 'onerror="alert(1)"' not in body
        assert 'hx-get="/evil-steal"' not in body

        # Escaped text MUST appear inertly inside <bdi hx-disable>.
        assert "&lt;script&gt;window.__ctrlPwned=1&lt;/script&gt;" in body
        assert "&lt;img src=&#34;x&#34; onerror=&#34;alert(1)&#34;&gt;" in body
        assert "&lt;div hx-get=&#34;/evil-steal&#34;" in body
        assert "<bdi hx-disable>" in body


def test_no_external_urls_in_any_page_or_static_file() -> None:
    """No rendered page (across all states) and no static file may reference an external URL."""
    for state in ALL_FIXTURE_STATES:
        client, _ = make_client(state)
        for path in ("/", "/partials/board"):
            resp = client.get(path)
            assert resp.status_code == 200
            matches = EXTERNAL_URL_RE.findall(resp.text)
            assert matches == [], f"External URL found on {path} ({state}): {matches}"
            collector = _AssetAndLinkCollector()
            collector.feed(resp.text)
            for tag, attr, url in collector.urls:
                assert url.startswith(("/", "#")), (
                    f"Non-local URL {url!r} on <{tag} {attr}=...> ({state})"
                )

    for static_file in sorted(STATIC_DIR.rglob("*")):
        if static_file.is_file():
            text = static_file.read_text(encoding="utf-8")
            matches = EXTERNAL_URL_RE.findall(text)
            assert matches == [], f"External URL found in {static_file}: {matches}"


def test_vendored_htmx_is_byte_exact_and_integrity_pinned() -> None:
    """Vendored htmx matches third_party/htmx/htmx.min.js byte-for-byte and loads with SRI."""
    repo_root = PACKAGE_DIR.parent.parent
    source = repo_root / "third_party" / "htmx" / "htmx.min.js"
    vendored = STATIC_DIR / "vendor" / "htmx.min.js"

    assert source.is_file(), f"Missing canonical htmx at {source}"
    assert vendored.is_file(), f"Missing vendored htmx at {vendored}"
    assert vendored.read_bytes() == source.read_bytes()

    client, _ = make_client("on")
    served = client.get("/static/vendor/htmx.min.js")
    assert served.status_code == 200
    assert served.content == source.read_bytes()

    page = client.get("/")
    assert page.status_code == 200
    assert 'src="/static/vendor/htmx.min.js"' in page.text
    assert f'integrity="{HTMX_INTEGRITY}"' in page.text
    assert '"allowEval":false' in page.text
    assert "default-src 'none'" in page.headers["content-security-policy"]
    assert page.headers["x-frame-options"] == "DENY"
    assert page.headers["x-content-type-options"] == "nosniff"


def test_templates_have_autoescape_enabled_and_no_safe_filter() -> None:
    """Every Jinja2 template has autoescape=True and never uses |safe."""
    app = create_app(InMemoryControlPort.for_state("on"))
    jinja_env = app.state.jinja_env

    template_files = sorted(TEMPLATES_DIR.rglob("*.html"))
    assert template_files, "Expected Jinja2 templates under scenarios/control/templates"

    parse_env = Environment(autoescape=True)
    for tpl_path in template_files:
        rel_name = tpl_path.relative_to(TEMPLATES_DIR).as_posix()
        assert jinja_env.autoescape(rel_name) is True, f"Autoescape disabled on {rel_name}"

        parsed = parse_env.parse(tpl_path.read_text(encoding="utf-8"))
        for filt in parsed.find_all(nodes.Filter):
            assert filt.name != "safe", f"Forbidden |safe filter in {rel_name}"


def test_package_imports_strictly_obey_control_allowlist() -> None:
    """scenarios/control imports only itself, stdlib, fastapi, starlette, jinja2, httpx, pydantic."""
    py_files = sorted(PACKAGE_DIR.rglob("*.py"))
    assert py_files, "Expected Python modules under scenarios/control/"

    for py_file in py_files:
        entrypoint_extra = {"uvicorn"} if py_file.name == "__main__.py" else set()
        allowed_roots = sys.stdlib_module_names | ALLOWED_THIRD_PARTY | entrypoint_extra

        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    _assert_allowed_import(alias.name, allowed_roots, py_file)
            elif isinstance(node, ast.ImportFrom):
                if node.level > 0:
                    continue
                if node.module:
                    _assert_allowed_import(node.module, allowed_roots, py_file)
            elif isinstance(node, ast.Name):
                assert node.id != "Markup", f"Forbidden Markup usage in {py_file}"


def _assert_allowed_import(module_name: str, allowed_roots: set[str], py_file: Path) -> None:
    top = module_name.split(".", 1)[0]
    assert top not in FORBIDDEN_TOP_LEVEL, f"Forbidden import {module_name!r} in {py_file}"
    assert top in allowed_roots, f"Disallowed import {module_name!r} in {py_file}"
    if top == "scenarios":
        assert module_name == "scenarios.control" or module_name.startswith("scenarios.control."), (
            f"scenarios/control must not import sibling harness package {module_name!r} ({py_file})"
        )

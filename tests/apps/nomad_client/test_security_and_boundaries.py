"""Security, XSS, mobile layout, zero-external-URL, and boundary lint tests for Nomad."""

from __future__ import annotations

import ast
import json
import re
import sys
from html.parser import HTMLParser
from pathlib import Path

import pytest
from jinja2 import Environment, nodes
from nomad_client import HOSTILE_INJECTION_SENTENCE, HTMX_SRI_HASH
from nomad_client.__main__ import parse_bind

from tests.apps.nomad_client.conftest import (
    ALL_GET_ROUTES,
    ALL_SCENARIOS,
    extract_csrf_and_op_key,
    make_client,
)

pytestmark = [pytest.mark.apps, pytest.mark.boundary]

PKG_DIR = Path(__file__).resolve().parents[3] / "apps" / "nomad_client" / "nomad_client"
TEMPLATES_DIR = PKG_DIR / "templates"
STATIC_DIR = PKG_DIR / "static"
THIRD_PARTY_HTMX = Path(__file__).resolve().parents[3] / "third_party" / "htmx" / "htmx.min.js"

ALLOWED_THIRD_PARTY_IMPORTS = frozenset(
    {
        "nomad_client",
        "fastapi",
        "starlette",
        "jinja2",
        "httpx",
        "pydantic",
        "wwaa_app_sdk",
    }
)
FORBIDDEN_MODULES = frozenset(
    {
        "wwaa_core",
        "wwaa_ledger",
        "wwaa_services",
        "wwaa_verify2",
        "wwaaa_client",
        "openstay_host",
        "turnover_oracle",
        "oqs",
        "cryptography",
        "rfc8785",
        "hashlib",
        "hmac",
        "zlib",
        "importlib",
    }
)
FORBIDDEN_NAMES = frozenset({"uuid5", "crc32", "AF_UNIX", "__import__", "Markup"})
URL_PATTERN = re.compile(r"""(?:https?:)?//[A-Za-z0-9._:-]+(?:/[^\s"'<>)]*)?""", re.IGNORECASE)


class _HtmxConfigMetaParser(HTMLParser):
    """Read the JSON object from a `<meta name="htmx-config">` tag."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.content: str | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag != "meta":
            return
        attr_map = {name: value for name, value in attrs}
        if attr_map.get("name") == "htmx-config":
            self.content = attr_map.get("content")


def _htmx_config_from_template(source: str) -> dict[str, object]:
    """Parse the htmx-config meta in a template source into a JSON object."""
    parser = _HtmxConfigMetaParser()
    parser.feed(source)
    assert parser.content is not None, "template has no htmx-config meta"
    parsed = json.loads(parser.content)
    assert isinstance(parsed, dict)
    return parsed


def test_hostile_text_and_injection_sentence_render_escaped_and_inert() -> None:
    """Script tags, HTML attributes, and the brief's injection sentence render escaped and labelled."""
    client, _ = make_client("hostile_text")

    # Check GET pages carrying counterparty text
    for route in ("/", "/stay", "/stay/events", "/stay/dispute", "/quote/offer-alex-flat-1"):
        resp = client.get(route)
        assert resp.status_code == 200
        body = resp.text
        assert "<script>window.__pwned" not in body, f"Unescaped script tag on {route}"
        assert '<img src="x" onerror=' not in body, f"Unescaped img tag on {route}"
        assert "&lt;script&gt;window.__pwned" in body, f"Missing escaped script text on {route}"
        assert HOSTILE_INJECTION_SENTENCE in body, f"Missing injection sentence on {route}"
        assert "from host, unverified" in body, f"Missing unverified label on {route}"
        assert "<bdi hx-disable>" in body, f"Missing <bdi hx-disable> wrapper on {route}"

    # Also check POST /search results carrying hostile offer text
    search_get = client.get("/search")
    csrf, op_key = extract_csrf_and_op_key(search_get.text)
    search_post = client.post(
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
    assert "<script>window.__pwned" not in search_post.text
    assert "&lt;script&gt;window.__pwned" in search_post.text
    assert HOSTILE_INJECTION_SENTENCE in search_post.text
    assert "from host, unverified" in search_post.text


def test_no_rendered_page_or_static_file_references_external_url() -> None:
    """No rendered HTML or static file may contain any external URL (only local owner.localhost handoff)."""
    # 1. Static files: zero URLs at all
    for static_file in sorted(STATIC_DIR.rglob("*")):
        if not static_file.is_file():
            continue
        text = static_file.read_text(encoding="utf-8", errors="ignore")
        matches = URL_PATTERN.findall(text)
        assert matches == [], f"External URL found in static file {static_file}: {matches}"

    # 2. Rendered pages across all scenarios and routes
    for scenario in ALL_SCENARIOS:
        client, _ = make_client(scenario)
        for route in ALL_GET_ROUTES:
            resp = client.get(route)
            expected_status = 286 if (route == "/stay/events" and scenario == "resolved") else 200
            assert resp.status_code == expected_status
            for url in URL_PATTERN.findall(resp.text):
                assert url.startswith("http://owner.localhost:8088/approve/"), (
                    f"Unexpected external URL {url!r} on {route} ({scenario})"
                )


def test_viewport_meta_tag_htmx_sri_and_44px_touch_rule() -> None:
    """Viewport meta tag, vendored htmx SRI hash, and 44 px CSS touch targets must be present."""
    client, _ = make_client("imported")
    for route in ALL_GET_ROUTES:
        if route == "/stay/events":
            continue
        body = client.get(route).text
        assert '<meta name="viewport" content="width=device-width, initial-scale=1">' in body
        assert "user-scalable=no" not in body.lower()
        assert "maximum-scale=1" not in body.lower()
        assert f'src="/static/vendor/htmx.min.js" integrity="{HTMX_SRI_HASH}"' in body

    css_text = (STATIC_DIR / "css" / "nomad.css").read_text(encoding="utf-8")
    assert "min-height: 44px" in css_text
    assert "min-width: 44px" in css_text
    assert "max-width: 430px" in css_text

    # Vendored htmx must match third_party/htmx/htmx.min.js byte-for-byte
    vendored = (STATIC_DIR / "vendor" / "htmx.min.js").read_bytes()
    assert vendored == THIRD_PARTY_HTMX.read_bytes()
    served = client.get("/static/vendor/htmx.min.js")
    assert served.status_code == 200
    assert served.content == vendored
    assert served.headers["referrer-policy"] == "same-origin"


def test_base_template_htmx_config_disables_indicator_styles() -> None:
    """The base template's htmx-config sets includeIndicatorStyles false.

    htmx 2.0.11 inserts a style block for .htmx-indicator on DOMContentLoaded
    unless that flag is false. The page CSP stays style-src 'self' (Appendix G.6),
    so the injected block would be a violation. allowEval stays false and
    selfRequestsOnly stays true.
    """
    source = (TEMPLATES_DIR / "base.html").read_text(encoding="utf-8")
    config = _htmx_config_from_template(source)
    assert config.get("includeIndicatorStyles") is False
    assert config.get("allowEval") is False
    assert config.get("selfRequestsOnly") is True


def test_templates_have_autoescape_no_safe_filter_and_no_arithmetic() -> None:
    """Jinja2 templates must use autoescape, never |safe, and perform zero arithmetic."""
    client, _ = make_client("imported")
    jinja_env: Environment = client.app.state.jinja
    assert jinja_env.autoescape is not False

    arithmetic_node_types = (
        nodes.Add,
        nodes.Sub,
        nodes.Mul,
        nodes.Div,
        nodes.FloorDiv,
        nodes.Mod,
        nodes.Pow,
    )
    forbidden_filters = {"safe", "int", "float"}

    template_files = sorted(TEMPLATES_DIR.rglob("*.html"))
    assert len(template_files) >= 10

    for tpl_path in template_files:
        source = tpl_path.read_text(encoding="utf-8")
        tree = jinja_env.parse(source)
        for node in tree.find_all(arithmetic_node_types):
            pytest.fail(f"Arithmetic operator {type(node).__name__} forbidden in template {tpl_path.name}")
        for flt in tree.find_all(nodes.Filter):
            assert flt.name not in forbidden_filters, (
                f"Forbidden filter |{flt.name} in template {tpl_path.name}"
            )


def test_python_imports_and_ast_boundary_rules() -> None:
    """nomad_client imports only allowed libraries and contains no hashing/signing/crypto calls."""
    stdlib_names = sys.stdlib_module_names
    py_files = sorted(PKG_DIR.rglob("*.py"))
    assert len(py_files) >= 6

    for py_file in py_files:
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        allowed_here = set(ALLOWED_THIRD_PARTY_IMPORTS)
        if py_file.name == "__main__.py":
            allowed_here.add("uvicorn")

        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    root = alias.name.split(".", 1)[0]
                    assert root not in FORBIDDEN_MODULES, f"Forbidden import {root} in {py_file.name}"
                    assert root in stdlib_names or root in allowed_here, (
                        f"Disallowed third-party import {root!r} in {py_file.name}"
                    )
            elif isinstance(node, ast.ImportFrom):
                if node.level > 0 or not node.module:
                    continue
                root = node.module.split(".", 1)[0]
                assert root not in FORBIDDEN_MODULES, f"Forbidden import {root} in {py_file.name}"
                assert root in stdlib_names or root in allowed_here, (
                    f"Disallowed third-party import {root!r} in {py_file.name}"
                )
            elif isinstance(node, ast.Name):
                assert node.id not in FORBIDDEN_NAMES, f"Forbidden identifier {node.id} in {py_file.name}"
            elif isinstance(node, ast.Attribute):
                assert node.attr not in FORBIDDEN_NAMES, f"Forbidden attribute {node.attr} in {py_file.name}"


def test_parse_bind_env_helper() -> None:
    """WWAA_UI_BIND parser accepts valid host:port and rejects malformed inputs."""
    assert parse_bind("127.0.0.1:8083") == ("127.0.0.1", 8083)
    with pytest.raises(ValueError):
        parse_bind("8083")
    with pytest.raises(ValueError):
        parse_bind("127.0.0.1:99999")

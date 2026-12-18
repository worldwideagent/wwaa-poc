"""Static and runtime boundary enforcement tests for turnover_oracle (WP A4).

Verifies:
- No external URLs in any rendered page or static asset.
- Vendored htmx.min.js matches third_party/htmx/htmx.min.js byte-for-byte.
- The base template htmx-config sets includeIndicatorStyles false (CSP stays style-src 'self').
- Strictly allowed imports only (stdlib minus banned crypto/hash/AF_UNIX/dynamic
  import, fastapi, starlette, jinja2, httpx, pydantic, uvicorn, wwaa_app_sdk).
- Ruling 3: `secrets` usage restricted to token_urlsafe, token_hex, token_bytes, compare_digest.
- Zero arithmetic operators in Jinja2 templates; autoescape enabled; no |safe.
- Environment configuration parsing for WWAA_UI_BIND, WWAA_NODE_URL,
  WWAA_APP_TOKEN, WWAA_APP_TOKEN_FILE, and WWAA_PUBLIC_ORIGIN.
"""

from __future__ import annotations

import ast
import json
import re
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from turnover_oracle.app import CSP_HEADER, PACKAGE_DIR, STATIC_DIR, TEMPLATES_DIR, create_app
from turnover_oracle.config import AppSettings
from turnover_oracle.fixtures import FixtureStateName, InMemoryPublisherPort

EXTERNAL_URL_RE = re.compile(r"(?:https?://|(?<![:\w])//[A-Za-z0-9.-]+\.[A-Za-z]{2,})", re.IGNORECASE)

ALLOWED_THIRD_PARTY_TOP_LEVEL = frozenset(
    {
        "turnover_oracle",
        "fastapi",
        "starlette",
        "jinja2",
        "httpx",
        "pydantic",
        "uvicorn",
        "wwaa_app_sdk",
    }
)

FORBIDDEN_MODULES = frozenset(
    {
        "hashlib",
        "hmac",
        "zlib",
        "binascii",
        "importlib",
        "oqs",
        "cryptography",
        "rfc8785",
        "wwaa_core",
        "wwaa_ledger",
        "wwaa_services",
        "wwaa_verify2",
        "protocol",
        "openstay_host",
        "wwaaa_client",
        "nomad_client",
        "scenarios",
    }
)

FORBIDDEN_ATTRS_OR_NAMES = frozenset(
    {
        "uuid5",
        "crc32",
        "adler32",
        "AF_UNIX",
        "__import__",
        "eval",
        "exec",
        "Markup",
    }
)

ALLOWED_SECRETS_ATTRS = frozenset({"token_urlsafe", "token_hex", "token_bytes", "compare_digest"})

ALL_FIXTURE_STATES: tuple[FixtureStateName, ...] = (
    "unpublished",
    "published_idle",
    "pending_consultation",
    "settled_act2",
    "hostile_input",
    "failed_invariant",
    "lost_ack_unknown",
)


@pytest.mark.boundary
@pytest.mark.apps
def test_no_external_urls_in_rendered_pages_or_static_files() -> None:
    for state in ALL_FIXTURE_STATES:
        client = TestClient(create_app(InMemoryPublisherPort.for_fixture_state(state)))
        for path in ("/", "/partials/live"):
            resp = client.get(path)
            assert resp.status_code == 200
            matches = EXTERNAL_URL_RE.findall(resp.text)
            assert matches == [], f"External URL found in {path} ({state}): {matches}"

    for static_file in sorted(STATIC_DIR.rglob("*")):
        if static_file.is_file():
            content = static_file.read_text(encoding="utf-8")
            matches = EXTERNAL_URL_RE.findall(content)
            assert matches == [], f"External URL found in {static_file.name}: {matches}"


@pytest.mark.boundary
@pytest.mark.apps
def test_vendored_htmx_is_byte_for_byte_identical_to_third_party() -> None:
    repo_root = PACKAGE_DIR.parent.parent.parent
    source = repo_root / "third_party" / "htmx" / "htmx.min.js"
    vendored = STATIC_DIR / "vendor" / "htmx.min.js"
    assert vendored.is_file()
    assert source.is_file(), f"Expected third_party htmx at {source}"
    assert vendored.read_bytes() == source.read_bytes()


_HTMX_CONFIG_META = re.compile(
    r"""<meta\s+name=["']htmx-config["']\s+content=(?P<quote>["'])(?P<body>.*?)(?P=quote)""",
    re.DOTALL,
)


def _htmx_config(markup: str) -> dict[str, object]:
    """Parse the htmx-config meta. htmx reads this JSON before it injects styles."""
    match = _HTMX_CONFIG_META.search(markup)
    assert match is not None, "htmx-config meta is missing"
    parsed = json.loads(match.group("body"))
    assert isinstance(parsed, dict)
    return parsed


@pytest.mark.boundary
@pytest.mark.apps
def test_base_template_htmx_config_disables_indicator_styles() -> None:
    """htmx must not inject an inline indicator style under style-src 'self'.

    htmx 2 inserts a <style> for .htmx-indicator on DOMContentLoaded unless
    includeIndicatorStyles is false. Appendix G.6 keeps the CSP; the meta is
    the switch (ruling 22). No template uses the indicator class.
    """
    template = (TEMPLATES_DIR / "base.html").read_text(encoding="utf-8")
    config = _htmx_config(template)
    assert config.get("includeIndicatorStyles") is False
    # The existing switches stay. This flag is added, not a replacement config.
    assert config.get("allowEval") is False
    assert config.get("selfRequestsOnly") is True

    page = TestClient(create_app(InMemoryPublisherPort.for_fixture_state("unpublished"))).get("/")
    assert page.status_code == 200
    assert _htmx_config(page.text).get("includeIndicatorStyles") is False
    policy = page.headers["content-security-policy"]
    assert policy == CSP_HEADER
    assert "style-src 'self'" in policy
    assert "unsafe-inline" not in policy


@pytest.mark.boundary
@pytest.mark.apps
def test_app_imports_and_ast_obey_boundary_rules() -> None:
    allowed_top_level = sys.stdlib_module_names | ALLOWED_THIRD_PARTY_TOP_LEVEL

    py_files = sorted(PACKAGE_DIR.rglob("*.py"))
    assert py_files, "Expected Python source files in turnover_oracle"

    for py_file in py_files:
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".", 1)[0]
                    assert top not in FORBIDDEN_MODULES, f"Forbidden import {alias.name} in {py_file}"
                    assert top in allowed_top_level, f"Disallowed import {alias.name} in {py_file}"
            elif isinstance(node, ast.ImportFrom):
                if node.module:
                    top = node.module.split(".", 1)[0]
                    assert top not in FORBIDDEN_MODULES, f"Forbidden import {node.module} in {py_file}"
                    assert top in allowed_top_level, f"Disallowed import {node.module} in {py_file}"
                    if top == "secrets":
                        for alias in node.names:
                            assert alias.name in ALLOWED_SECRETS_ATTRS, (
                                f"Disallowed secrets import {alias.name!r} in {py_file}"
                            )
            elif isinstance(node, ast.Attribute):
                assert node.attr not in FORBIDDEN_ATTRS_OR_NAMES, (
                    f"Forbidden attribute {node.attr!r} in {py_file}"
                )
                if isinstance(node.value, ast.Name) and node.value.id == "secrets":
                    assert node.attr in ALLOWED_SECRETS_ATTRS, (
                        f"Disallowed secrets.{node.attr} call in {py_file} (Ruling 3)"
                    )
            elif isinstance(node, ast.Name):
                assert node.id not in FORBIDDEN_ATTRS_OR_NAMES, (
                    f"Forbidden name {node.id!r} in {py_file}"
                )


@pytest.mark.boundary
@pytest.mark.apps
def test_templates_have_autoescape_no_safe_and_no_arithmetic_on_amounts() -> None:
    app = create_app(InMemoryPublisherPort.for_fixture_state("settled_act2"))
    jinja_env = app.state.jinja_env

    template_files = sorted(TEMPLATES_DIR.rglob("*.html"))
    assert template_files, "Expected Jinja2 templates"

    expr_re = re.compile(r"\{\{(.*?)\}\}", re.DOTALL)
    arith_re = re.compile(r"(?<![A-Za-z0-9_])(?:\*\*|//|[+\-*/%])(?![A-Za-z0-9_])")
    safe_re = re.compile(r"\|\s*safe\b")

    for tpl_path in template_files:
        rel_name = tpl_path.relative_to(TEMPLATES_DIR).as_posix()
        assert jinja_env.autoescape(rel_name) is True, f"Autoescape disabled on {rel_name}"

        text = tpl_path.read_text(encoding="utf-8")
        assert not safe_re.search(text), f"Forbidden |safe filter found in {rel_name}"
        for expr in expr_re.findall(text):
            assert not arith_re.search(expr), (
                f"Arithmetic operator found in template expression {{{{{expr}}}}} in {rel_name}"
            )


@pytest.mark.boundary
@pytest.mark.apps
def test_formatting_module_never_converts_amounts_to_int_or_float() -> None:
    formatting_path = PACKAGE_DIR / "formatting.py"
    tree = ast.parse(formatting_path.read_text(encoding="utf-8"), filename=str(formatting_path))
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            assert node.func.id not in {"int", "float"}, (
                f"formatting.py must not call {node.func.id}() on amount strings"
            )


@pytest.mark.unit
@pytest.mark.apps
def test_settings_from_env_and_token_file(tmp_path: Path) -> None:
    token_file = tmp_path / "maya.token"
    token_file.write_text("tok-from-file-999\n", encoding="utf-8")

    settings = AppSettings.from_env(
        {
            "WWAA_UI_BIND": "127.0.0.1:8085",
            "WWAA_NODE_URL": "http://maya-node:7100/agent/v1",
            "WWAA_APP_TOKEN_FILE": str(token_file),
            "WWAA_PUBLIC_ORIGIN": "http://publisher.localhost:8085",
        }
    )
    assert settings.bind_host == "127.0.0.1"
    assert settings.bind_port == 8085
    assert settings.is_node_mode is True
    assert settings.normalized_node_base_url == "http://maya-node:7100"
    assert settings.node_display_label == "maya-node:7100"
    assert settings.resolve_app_token() == "tok-from-file-999"
    assert settings.public_origin == "http://publisher.localhost:8085"

    # Node URL without token fails closed (never falls back silently).
    with pytest.raises(ValueError, match="WWAA_APP_TOKEN"):
        AppSettings.from_env({"WWAA_NODE_URL": "http://maya-node:7100"})

    # Missing token file fails closed on resolve.
    bad_file_settings = AppSettings.from_env(
        {
            "WWAA_NODE_URL": "http://maya-node:7100",
            "WWAA_APP_TOKEN_FILE": str(tmp_path / "does-not-exist.token"),
        }
    )
    with pytest.raises(ValueError, match="Cannot read WWAA_APP_TOKEN_FILE"):
        bad_file_settings.resolve_app_token()

    with pytest.raises(ValueError):
        AppSettings.from_env({"WWAA_UI_BIND": "invalid-bind"})

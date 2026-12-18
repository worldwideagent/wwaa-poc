"""The guest package imports only its allow-list, and static files stay local."""

from __future__ import annotations

import ast
import sys
from pathlib import Path

import wwaaa_client
from wwaaa_client.app import create_app

_ALLOWED = {"wwaaa_client", "fastapi", "starlette", "jinja2", "httpx", "pydantic", "wwaa_app_sdk"}
_BANNED = {
    "hashlib",
    "hmac",
    "cryptography",
    "oqs",
    "socket",
    "importlib",
    "wwaa_core",
    "wwaa_ledger",
    "wwaa_services",
    "wwaa_verify2",
    "protocol",
}
_STDLIB = set(sys.stdlib_module_names)


def _roots(node: ast.AST) -> list[str]:
    if isinstance(node, ast.Import):
        return [alias.name.split(".")[0] for alias in node.names]
    if isinstance(node, ast.ImportFrom):
        if node.level:
            return ["wwaaa_client"]
        if node.module is None:
            return []
        return [node.module.split(".")[0]]
    return []


def test_app_imports_stay_on_the_allow_list() -> None:
    package = Path(wwaaa_client.__file__).resolve().parent
    violations: list[str] = []
    for path in sorted(package.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            for root in _roots(node):
                if root in _BANNED:
                    violations.append(path.name + " imports " + root)
                    continue
                if root == "uvicorn" and path.name == "__main__.py":
                    continue
                if root in _ALLOWED or root in _STDLIB:
                    continue
                violations.append(path.name + " imports " + root)
    assert violations == []


def test_docs_are_switched_off() -> None:
    from conftest import client_at

    client, _port = client_at("ready")
    app = client.app if hasattr(client, "app") else create_app(_port)
    assert app.docs_url is None
    assert app.redoc_url is None
    assert app.openapi_url is None


def test_vendored_htmx_matches_the_third_party_file() -> None:
    source = _mounted("third_party/htmx/htmx.min.js")
    readme = source.parent / "README.md"
    copied = Path(wwaaa_client.__file__).resolve().parent / "static" / "vendor" / "htmx.min.js"
    assert source.read_bytes() == copied.read_bytes()
    token = _integrity(readme.read_text(encoding="utf-8"))
    from conftest import client_at

    client, _port = client_at("ready")
    html = client.get("/search").text
    assert "integrity=\"sha384-" + token + "\"" in html
    assert 'src="/static/vendor/htmx.min.js"' in html
    assert 'src="/static/htmx-config.js"' in html
    assert (
        '<meta name="htmx-config" content=\'{"allowEval":false,"includeIndicatorStyles":false}\'>' in html
    )


def test_same_origin_htmx_config_script_carries_matching_integrity() -> None:
    """Rule 11: the same-origin config script carries a sha384 of its served bytes."""
    import base64
    import hashlib

    from conftest import client_at

    script = Path(wwaaa_client.__file__).resolve().parent / "static" / "htmx-config.js"
    digest = base64.b64encode(hashlib.sha384(script.read_bytes()).digest()).decode("ascii")
    token = "sha384-" + digest
    client, _port = client_at("ready")
    html = client.get("/search").text
    assert f'src="/static/htmx-config.js" integrity="{token}"' in html


def test_static_files_have_no_external_url() -> None:
    from conftest import client_at

    client, _port = client_at("ready")
    css = client.get("/static/app.css")
    script = client.get("/static/htmx-config.js")
    htmx = client.get("/static/vendor/htmx.min.js")
    assert css.status_code == 200
    assert "min-height: 44px" in css.text
    assert "min-width: 44px" in css.text
    assert 'input:not([type="hidden"])' in css.text
    assert "max-width: 430px" in css.text
    assert "font-size: 16px" in css.text
    assert "allowEval = false" in script.text
    assert "htmx.config.includeIndicatorStyles = false" in script.text
    for response in (css, script, htmx):
        assert "http://" not in response.text
        assert "https://" not in response.text
        assert "url(" not in response.text


def _mounted(relative: str) -> Path:
    here = Path(__file__).resolve()
    for parent in here.parents:
        candidate = parent / relative
        if candidate.is_file():
            return candidate
    raise AssertionError("missing mounted file " + relative)


def _integrity(readme: str) -> str:
    marker = "Subresource Integrity): `"
    start = readme.index(marker) + len(marker)
    end = readme.index("`", start)
    return readme[start:end]

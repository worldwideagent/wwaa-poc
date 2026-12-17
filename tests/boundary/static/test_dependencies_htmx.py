"""Rule 1 manifest and vendored-browser-file negative controls."""

from pathlib import Path

from tools.boundary_static import check_distribution_dependencies, check_htmx, project_dependencies

CANARIES = Path(__file__).parents[1] / "canaries"


def test_clean_distribution_manifests_pass() -> None:
    assert check_distribution_dependencies(CANARIES / "dependencies/clean") == []


def test_application_protocol_dependency_canary_fails() -> None:
    findings = check_distribution_dependencies(CANARIES / "dependencies/violation")
    assert len(findings) == 1
    assert "R1-DEPENDENCY" in findings[0]
    assert "wwaa-protocol" in findings[0]


def test_manifest_parser_reads_multiline_and_optional_dependencies() -> None:
    path = CANARIES / "dependencies/clean/apps/openstay_host/pyproject.toml"
    assert project_dependencies(path) == ["wwaa-app-sdk", "fastapi", "jinja2", "httpx"]


def test_malformed_manifest_fails_loudly(tmp_path: Path) -> None:
    path = tmp_path / "protocol/pyproject.toml"
    path.parent.mkdir()
    path.write_text('[project]\ndependencies = ["rfc8785"\n', encoding="utf-8")
    assert "R1-MANIFEST" in check_distribution_dependencies(tmp_path)[0]


def _write_htmx_pair(root: Path) -> None:
    canonical = root / "third_party/htmx/htmx.min.js"
    canonical.parent.mkdir(parents=True)
    canonical.write_bytes(b"canonical browser bytes\n")
    copy = root / "apps/openstay_host/openstay_host/static/htmx.min.js"
    copy.parent.mkdir(parents=True)
    copy.write_bytes(canonical.read_bytes())


def test_identical_htmx_copies_pass(tmp_path: Path) -> None:
    _write_htmx_pair(tmp_path)
    assert check_htmx(tmp_path) == []


def test_htmx_drift_canary_fails(tmp_path: Path) -> None:
    _write_htmx_pair(tmp_path)
    copy = tmp_path / "apps/openstay_host/openstay_host/static/htmx.min.js"
    copy.write_bytes((CANARIES / "htmx/htmx.min.js.fixture").read_bytes())
    findings = check_htmx(tmp_path)
    assert len(findings) == 1
    assert "HTMX002" in findings[0]


def test_missing_htmx_original_fails(tmp_path: Path) -> None:
    assert "HTMX001" in check_htmx(tmp_path)[0]

"""Generated import-contract tests; Docker execution belongs to boundaries-static."""

import configparser
from pathlib import Path

import pytest

from tools.boundary_static import IMPORT_CANARIES, generate_importlinter
from tools.plane_map import existing_import_roots

CANARIES = Path(__file__).parents[1] / "canaries"
IMPORTS = CANARIES / "imports"
REPOSITORY = Path(__file__).parents[3]


def parse(root: Path) -> configparser.ConfigParser:
    parser = configparser.ConfigParser()
    parser.read_string(generate_importlinter(root))
    return parser


def test_effective_current_config_contains_only_existing_roots() -> None:
    parser = parse(REPOSITORY)
    assert parser.get("importlinter", "root_packages").split() == sorted(existing_import_roots(REPOSITORY))
    assert "wwaa_app_sdk" not in parser.get("importlinter", "root_packages").split()
    assert parser.getboolean("importlinter", "include_external_packages")


def test_new_declared_root_tightens_generated_configuration(tmp_path: Path) -> None:
    core = tmp_path / "protocol/wwaa_core"
    core.mkdir(parents=True)
    (core / "__init__.py").write_text("", encoding="utf-8")
    assert "rule2-app-openstay_host" not in generate_importlinter(tmp_path)
    app = tmp_path / "apps/openstay_host/openstay_host"
    app.mkdir(parents=True)
    (app / "__init__.py").write_text("", encoding="utf-8")
    parser = parse(tmp_path)
    assert parser.has_section("importlinter:contract:rule2-app-openstay_host")
    forbidden = parser.get("importlinter:contract:rule2-app-openstay_host", "forbidden_modules")
    assert "wwaa_core" in forbidden.split()


def test_apps_without_scenarios_omit_every_absent_project_root(tmp_path: Path) -> None:
    app = tmp_path / "apps/openstay_host/openstay_host"
    app.mkdir(parents=True)
    (app / "__init__.py").write_text("", encoding="utf-8")
    config = generate_importlinter(tmp_path)
    parser = parse(tmp_path)
    assert parser.get("importlinter", "root_packages").split() == ["openstay_host"]
    assert "scenarios" not in config
    assert "wwaa_core" not in config

    narrative = tmp_path / "scenarios/narrative"
    narrative.mkdir(parents=True)
    (tmp_path / "scenarios/__init__.py").write_text("", encoding="utf-8")
    (narrative / "__init__.py").write_text("", encoding="utf-8")
    tightened = generate_importlinter(tmp_path)
    assert "scenarios" in tightened
    assert "rule2-harness-narrative" not in tightened
    app_forbidden = parse(tmp_path).get(
        "importlinter:contract:rule2-app-openstay_host", "forbidden_modules"
    )
    assert "scenarios" in app_forbidden.split()

    core = tmp_path / "protocol/wwaa_core"
    core.mkdir(parents=True)
    (core / "__init__.py").write_text("", encoding="utf-8")
    assert "rule2-harness-narrative" in generate_importlinter(tmp_path)


def test_clean_full_tree_generates_every_contract_family() -> None:
    config = generate_importlinter(IMPORTS / "clean")
    for contract in (
        "rule2-app-independence",
        "rule2-sdk-isolation",
        "rule2-protocol-isolation",
        "rule2-verify2-project-isolation",
        "rule2-verify2-standard-library",
        "rule2-oqs-crypto-pq-only",
        "rule2-no-secret-agent_node",
        "rule2-no-secret-inspector",
        "rule2-core-no-web-stack",
        "rule2-harness-narrative",
        "rule2-harness-control",
        "rule2-protocol-layers",
    ):
        assert f"[importlinter:contract:{contract}]" in config


def test_oqs_exemptions_are_limited_to_crypto_pq() -> None:
    parser = parse(IMPORTS / "clean")
    allowed = parser.get("importlinter:contract:rule2-oqs-crypto-pq-only", "allowed_imports")
    assert allowed.strip().splitlines() == [
        "wwaa_core.crypto_pq -> oqs",
        "wwaa_core.crypto_pq.* -> oqs",
    ]


def test_canary_manifest_matches_required_coverage() -> None:
    entries = {
        tuple(line.split())
        for line in (IMPORTS / "canaries.txt").read_text(encoding="utf-8").splitlines()
        if line and not line.startswith("#")
    }
    assert entries == set(IMPORT_CANARIES.items())


@pytest.mark.parametrize(("fixture", "contract"), list(IMPORT_CANARIES.items()))
def test_each_import_canary_has_its_selected_contract(fixture: str, contract: str) -> None:
    parser = parse(IMPORTS / fixture)
    section = f"importlinter:contract:{contract}"
    assert parser.has_section(section)
    assert parser.get(section, "name") == contract

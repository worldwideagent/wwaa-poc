"""Planted-violation tests for the host-side documentation checker."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from tools import docs_check

NO_AFFILIATION = (
    "It is not a reference implementation, and it "
    "has no affiliation with Airbnb, Mozilla or NIST."
)


def entry(entry_id: str = "POC-DEC-01") -> dict[str, str]:
    """Return one minimal register entry with no real repository references."""
    return {
        "id": entry_id,
        "title": "Fixture decision",
        "brief": "A small requested behaviour.",
        "specification": "A fixture citation (v5.3 p.1).",
        "poc": "A small decision.",
        "why": "To exercise the register format.",
        "status": "decided",
        "evidence": "A fixture description.",
    }


def write_register(root: Path, entries: list[dict[str, str]]) -> None:
    """Write matching JSON and generated Markdown for a fixture repository."""
    register = {"schema_version": "poc-dec.v1", "entries": entries}
    json_path = root / docs_check.REGISTER_JSON
    json_path.write_text(json.dumps(register), encoding="utf-8")
    markdown_path = root / docs_check.REGISTER_MARKDOWN
    markdown_path.write_text(docs_check.render_register(register), encoding="utf-8")


@pytest.fixture
def document_repo(tmp_path: Path) -> Path:
    """Create a clean miniature repository using only temporary documents."""
    (tmp_path / "docs/register").mkdir(parents=True)
    (tmp_path / "mk").mkdir()
    (tmp_path / "tests/docs").mkdir(parents=True)
    (tmp_path / "README.md").write_text(
        f"# Fixture\n\nAn independent fixture. {NO_AFFILIATION}\n\nRun `make docs-check`.\n",
        encoding="utf-8",
    )
    (tmp_path / "ARCHITECTURE.md").write_text("# Architecture\n\nSee `README.md`.\n", encoding="utf-8")
    (tmp_path / "LIMITATIONS_AND_RECONCILIATION.md").write_text(
        "# Limitations\n\nPOC-DEC-01 is recorded.\n", encoding="utf-8"
    )
    (tmp_path / "SECURITY.md").write_text("# Security\n\nNo current claims.\n", encoding="utf-8")
    (tmp_path / "Makefile").write_text(
        "docs-check:\n\tpython3 tools/docs_check.py\n"
        "docs-register:\n\tpython3 tools/docs_check.py --write-register\n",
        encoding="utf-8",
    )
    write_register(tmp_path, [entry()])
    assert docs_check.check_repository(tmp_path).ok
    return tmp_path


def append(document: Path, text: str) -> None:
    """Append fixture text without depending on the repository documents."""
    document.write_text(document.read_text(encoding="utf-8") + text, encoding="utf-8")


def test_clean_fixture_passes(document_repo: Path) -> None:
    report = docs_check.check_repository(document_repo)

    assert report.ok
    assert report.errors == ()
    assert report.planned_exemptions == 0
    assert report.not_in_repository_exemptions == 0


def test_checkout_references_are_pinned_independently_of_historical_register(document_repo: Path) -> None:
    service = document_repo / "protocol/wwaa_services/agent_node/commerce_close.py"
    service.parent.mkdir(parents=True)
    service.touch()
    migration = document_repo / docs_check.MIGRATION
    migration.parent.mkdir(parents=True)
    register = document_repo / docs_check.REGISTER_MARKDOWN
    original = register.read_text(encoding="utf-8")
    assert "v5.3 p.1" in original

    report = docs_check.check_repository(document_repo)
    assert any("required checkout document is missing" in error for error in report.errors)
    assert any("README.md: missing link" in error for error in report.errors)

    append(document_repo / "README.md", f"[Sources]({docs_check.MIGRATION}) [Try it]({docs_check.CHECKOUT})\n")
    repository = "https://github.com/worldwideagent"
    spec = f"{repository}/wwaa-spec/tree/{docs_check.SOURCE_PINS['wwaa-spec']}/docs/v5.6"
    sdk = f"{repository}/wwaa/tree/{docs_check.SOURCE_PINS['wwaa']}"
    migration.write_text(f"[Draft]({spec})\n", encoding="utf-8")
    walkthrough = document_repo / docs_check.CHECKOUT
    walkthrough.write_text(f"[Chapter]({repository}/wwaa-spec/blob/main/docs/v5.6/chapter.md)\n", encoding="utf-8")
    report = docs_check.check_repository(document_repo)
    assert any("missing pinned wwaa source link" in error for error in report.errors)
    assert any("expected wwaa-spec revision" in error and "found main" in error for error in report.errors)

    append(migration, f"[SDK]({sdk})\n")
    walkthrough.write_text(f"[Draft]({spec})\n", encoding="utf-8")
    assert docs_check.check_repository(document_repo).ok
    assert register.read_text(encoding="utf-8") == original


def test_missing_backtick_path_is_caught(document_repo: Path) -> None:
    append(document_repo / "README.md", "See `apps/missing/module.py`.\n")

    report = docs_check.check_repository(document_repo)

    assert not report.ok
    assert any("repository path does not exist: apps/missing/module.py" in error for error in report.errors)


def test_planned_missing_path_is_a_counted_exemption(document_repo: Path) -> None:
    append(document_repo / "README.md", "See `apps/missing/module.py` (planned).\n")

    report = docs_check.check_repository(document_repo)

    assert report.ok
    assert report.planned_exemptions == 1


def test_angle_placeholder_pattern_is_ignored(document_repo: Path) -> None:
    append(document_repo / "ARCHITECTURE.md", "Pattern: `apps/<app>/pyproject.toml`.\n")

    report = docs_check.check_repository(document_repo)

    assert report.ok
    assert not any("absolute local path" in error for error in report.errors)


def test_real_missing_path_beside_placeholder_is_caught(document_repo: Path) -> None:
    append(
        document_repo / "ARCHITECTURE.md",
        "Compare `apps/<app>/pyproject.toml` with `apps/missing/pyproject.toml`.\n",
    )

    report = docs_check.check_repository(document_repo)

    assert any("apps/missing/pyproject.toml" in error for error in report.errors)
    assert not any("apps/<app>/pyproject.toml" in error for error in report.errors)


def test_dotted_python_names_and_calls_are_not_paths(document_repo: Path) -> None:
    append(
        document_repo / "ARCHITECTURE.md",
        "Forbidden calls: `uuid.uuid3/uuid5`, `hashlib.sha256`, and `hashlib.sha256()`.\n",
    )

    assert docs_check.check_repository(document_repo).ok


def test_not_in_repository_paths_are_counted(document_repo: Path) -> None:
    append(
        document_repo / "ARCHITECTURE.md",
        "Ignored: `.venv/`, `dist/`, `docker-compose.override.yml` (not in repository).\n",
    )

    report = docs_check.check_repository(document_repo)

    assert report.ok
    assert report.planned_exemptions == 0
    assert report.not_in_repository_exemptions == 3


def test_unmarked_not_in_repository_path_is_caught(document_repo: Path) -> None:
    append(document_repo / "ARCHITECTURE.md", "Optional environment: `.venv/`.\n")

    report = docs_check.check_repository(document_repo)

    assert any("repository path does not exist: .venv/" in error for error in report.errors)


def test_planned_root_level_file_is_a_counted_exemption(document_repo: Path) -> None:
    append(document_repo / "README.md", "Future document: `FUTURE.md` (planned).\n")

    report = docs_check.check_repository(document_repo)

    assert report.ok
    assert report.planned_exemptions == 1


def test_unknown_make_target_is_caught(document_repo: Path) -> None:
    append(document_repo / "README.md", "Run `make not-a-target`.\n")

    report = docs_check.check_repository(document_repo)

    assert any("unknown make target: not-a-target" in error for error in report.errors)


def test_planned_make_target_is_a_counted_exemption(document_repo: Path) -> None:
    append(document_repo / "README.md", "Run `make not-a-target` (planned).\n")

    report = docs_check.check_repository(document_repo)

    assert report.ok
    assert report.planned_exemptions == 1


def test_still_planned_make_targets_are_counted_exemptions(document_repo: Path) -> None:
    """`(still planned)` is the same exemption as `(planned)`."""
    append(
        document_repo / "README.md",
        "Run `make demo`, `make test-stack` and `make audit` (still planned).\n",
    )

    report = docs_check.check_repository(document_repo)

    assert report.ok
    assert report.planned_exemptions == 3


def test_planned_milestone_note_exempts_a_missing_path(document_repo: Path) -> None:
    """`(planned; M1)` is the marker BOUNDARIES.md already uses."""
    append(document_repo / "ARCHITECTURE.md", "Future shim: `scripts/` (planned; M1).\n")

    report = docs_check.check_repository(document_repo)

    assert report.ok
    assert report.planned_exemptions == 1


def test_prose_containing_make_is_not_a_command(document_repo: Path) -> None:
    append(document_repo / "ARCHITECTURE.md", "Explicit names make object domains clear.\n")

    assert docs_check.check_repository(document_repo).ok


def test_unknown_register_citation_is_caught(document_repo: Path) -> None:
    append(document_repo / "LIMITATIONS_AND_RECONCILIATION.md", "POC-DEC-99\n")

    report = docs_check.check_repository(document_repo)

    assert any("unknown register citation: POC-DEC-99" in error for error in report.errors)


def test_uncited_register_entry_is_caught(document_repo: Path) -> None:
    write_register(document_repo, [entry(), entry("POC-DEC-02")])

    report = docs_check.check_repository(document_repo)

    assert any("entry is not cited" in error and "POC-DEC-02" in error for error in report.errors)


@pytest.mark.parametrize("word", docs_check.OVERCLAIMING_WORDS)
def test_overclaiming_word_is_caught(document_repo: Path, word: str) -> None:
    append(document_repo / "SECURITY.md", f"This is {word}.\n")

    report = docs_check.check_repository(document_repo)

    assert any("overclaiming word" in error for error in report.errors)


def test_negated_and_quoted_requirements_pass(document_repo: Path) -> None:
    append(
        document_repo / "SECURITY.md",
        "This is not secure.\n"
        "> \"A quoted requirement says conformant\" (v5.3 p.1).\n"
        "Another quoted requirement says \"certified\".\n",
    )

    assert docs_check.check_repository(document_repo).ok


def test_negation_does_not_exempt_another_clause(document_repo: Path) -> None:
    append(document_repo / "SECURITY.md", "This is not secure, but it is production-ready.\n")

    report = docs_check.check_repository(document_repo)

    assert any("production-ready" in error for error in report.errors)


def test_missing_affiliation_statement_is_caught(document_repo: Path) -> None:
    readme = document_repo / "README.md"
    readme.write_text(readme.read_text(encoding="utf-8").replace("Airbnb, Mozilla or NIST", "others"))

    report = docs_check.check_repository(document_repo)

    assert any("missing no-affiliation statement" in error for error in report.errors)


def test_email_address_is_caught(document_repo: Path) -> None:
    append(document_repo / "SECURITY.md", "Contact person@example.com.\n")

    report = docs_check.check_repository(document_repo)

    assert any("e-mail address is not allowed" in error for error in report.errors)


@pytest.mark.parametrize("local_path", ["/Users/example/project", "/tmp", "C:\\Users\\example\\project"])
def test_absolute_local_path_is_caught(document_repo: Path, local_path: str) -> None:
    append(document_repo / "README.md", f"Local checkout: {local_path}\n")

    report = docs_check.check_repository(document_repo)

    assert any("absolute local path is not allowed" in error for error in report.errors)


def test_external_url_is_not_a_local_path(document_repo: Path) -> None:
    append(document_repo / "README.md", "Source: https://example.com/a/b\n")

    assert docs_check.check_repository(document_repo).ok


def test_tmpfs_name_is_not_a_tmp_local_path(document_repo: Path) -> None:
    append(document_repo / "ARCHITECTURE.md", "The mount name /tmpfs is not a host checkout.\n")

    assert docs_check.check_repository(document_repo).ok


def test_stale_generated_register_is_caught(document_repo: Path) -> None:
    append(document_repo / docs_check.REGISTER_MARKDOWN, "Hand edit.\n")

    report = docs_check.check_repository(document_repo)

    assert any("register is stale" in error or "POC-DEC.md is stale" in error for error in report.errors)


def test_register_rendering_is_deterministic(document_repo: Path) -> None:
    register = docs_check.load_register(document_repo)

    assert docs_check.render_register(register) == docs_check.render_register(register)
    assert (document_repo / docs_check.REGISTER_MARKDOWN).read_text(encoding="utf-8") == docs_check.render_register(register)


def test_invalid_register_status_is_caught(document_repo: Path) -> None:
    bad_entry = entry()
    bad_entry["status"] = "done"
    register = {"schema_version": "poc-dec.v1", "entries": [bad_entry]}
    (document_repo / docs_check.REGISTER_JSON).write_text(json.dumps(register), encoding="utf-8")

    report = docs_check.check_repository(document_repo)

    assert any("cannot load or render register" in error for error in report.errors)


def test_ruling22_recipient_limitation_required_in_limitations(document_repo: Path) -> None:
    rulings = document_repo / "docs/design/RULINGS.md"
    rulings.parent.mkdir(parents=True, exist_ok=True)
    rulings.write_text(
        "22. Looser than the design's per-deal recipient rules and recorded in LIMITATIONS.\n",
        encoding="utf-8",
    )

    limitations = document_repo / "LIMITATIONS_AND_RECONCILIATION.md"
    original = limitations.read_text(encoding="utf-8")
    missing_report = docs_check.check_repository(document_repo)
    assert not missing_report.ok
    assert any("per-deal" in error and "DISCOVER" in error for error in missing_report.errors)

    append(
        limitations,
        "- Both apps' mandate requests name every genesis peer; there is no per-deal or user-chosen "
        "recipient rule, and a guest search sends DISCOVER (with the region) to every peer (ruling 22).\n",
    )
    assert not docs_check.check_repository(document_repo).ok
    limitations.write_text(original, encoding="utf-8")
    append(
        limitations,
        "- Per-deal DISCOVER sends the region to one directory recipient. "
        "The verifier needs separate approval with zero spending authority.\n",
    )
    assert docs_check.check_repository(document_repo).ok


def test_ruling22_unissued_content_ids_limitation_required(document_repo: Path) -> None:
    rulings = document_repo / "docs/design/RULINGS.md"
    rulings.parent.mkdir(parents=True, exist_ok=True)
    rulings.write_text(
        "22. Refusing ids the node did not issue is left for a later round and recorded.\n",
        encoding="utf-8",
    )

    limitations = document_repo / "LIMITATIONS_AND_RECONCILIATION.md"
    original = limitations.read_text(encoding="utf-8")
    missing_report = docs_check.check_repository(document_repo)
    assert not missing_report.ok
    assert any("node-issued" in error for error in missing_report.errors)

    append(
        limitations,
        "- Terms drafts do not yet reject `release_rule_digest`, `completion_predicate_digest`, "
        "or `dispute_policy_digest` values that are not node-issued through `POST /app-schemas` (ruling 22).\n",
    )
    assert not docs_check.check_repository(document_repo).ok
    limitations.write_text(original, encoding="utf-8")
    append(
        limitations,
        "- Check node-issued `release_rule_digest`, `completion_predicate_digest` and "
        "`dispute_policy_digest` against registered roles or the signed catalogue.\n",
    )
    assert docs_check.check_repository(document_repo).ok


def test_limitations_stale_stack_claims_caught(document_repo: Path) -> None:
    (document_repo / "protocol/wwaa_services/agent_node/runtime").mkdir(parents=True)
    (document_repo / "protocol/wwaa_services/agent_node/runtime/gate_runner.py").write_text("", encoding="utf-8")
    (document_repo / "protocol/wwaa_services/isolated_signer").mkdir(parents=True)
    (document_repo / "deploy").mkdir(parents=True)
    (document_repo / "deploy/compose.apps.yml").write_text("{}", encoding="utf-8")

    limitations = document_repo / "LIMITATIONS_AND_RECONCILIATION.md"
    limitations.write_text(
        "# Limitations\n\nPOC-DEC-01.\n"
        "The applications are not connected to a node; no gate or signer daemon exists.\n",
        encoding="utf-8",
    )

    report = docs_check.check_repository(document_repo)
    assert not report.ok
    assert any("not connected to a node" in error for error in report.errors)
    assert any("no gate or signer daemon exists" in error for error in report.errors)

    limitations.write_text(
        "# Limitations\n\nPOC-DEC-01.\n"
        "The compose stack connects apps to real nodes with a deterministic gate and isolated signers. "
        "Act 1 runs end to end on the stack, and the M1 gate remains open. Acts 2-4 remain planned.\n",
        encoding="utf-8",
    )
    assert docs_check.check_repository(document_repo).ok


def test_limitations_ruling22_23_and_web_disclosures_required(document_repo: Path) -> None:
    (document_repo / "mk/0D.mk").write_text("web:\n\t@true\ndown:\n\t@true\n", encoding="utf-8")
    rulings = document_repo / "docs/design/RULINGS.md"
    rulings.parent.mkdir(parents=True, exist_ok=True)
    rulings.write_text(
        "22. The story's budget of nine blocks is a target, not an acceptance gate.\n"
        "23. Who releases the refundable hold: the payee only.\n",
        encoding="utf-8",
    )

    missing_report = docs_check.check_repository(document_repo)
    assert not missing_report.ok
    assert any("docker inspect" in error for error in missing_report.errors)
    assert any("make down VOLUMES=1" in error for error in missing_report.errors)
    assert any("nine-block" in error for error in missing_report.errors)
    assert any("payee alone" in error for error in missing_report.errors)

    append(
        document_repo / "SECURITY.md",
        "Under `make web`, the demo control page holds a live bearer token visible to `docker inspect` "
        "that can advance ledger time and drop acknowledgements.\n",
    )
    append(
        document_repo / "LIMITATIONS_AND_RECONCILIATION.md",
        "- `make web` passes a random per-run hooks token as container environment, visible to `docker inspect`.\n"
        "- Resetting the demo needs `make down VOLUMES=1` because genesis records the hooks switch.\n"
        "- The nine-block budget is a target, not an acceptance gate; blocks are counted (ruling 22).\n"
        "- Before the refundable hold's time limit, the payee alone releases it via `HOLD_RELEASE` (ruling 23).\n",
    )
    assert docs_check.check_repository(document_repo).ok


def test_readme_requires_stack_targets_and_rejects_stale_standalone_claims(document_repo: Path) -> None:
    (document_repo / "mk/0D.mk").write_text(
        "images:\n\t@true\nup:\n\t@true\nweb:\n\t@true\ndown:\n\t@true\n",
        encoding="utf-8",
    )
    (document_repo / "deploy").mkdir(parents=True)
    (document_repo / "deploy/compose.apps.yml").write_text("{}", encoding="utf-8")
    append(
        document_repo / "LIMITATIONS_AND_RECONCILIATION.md",
        "- `make web` passes a per-run token visible to `docker inspect`.\n"
        "- Resetting needs `make down VOLUMES=1` because genesis records it.\n",
    )
    append(
        document_repo / "SECURITY.md",
        "Under `make web`, the demo control page holds a live bearer token visible to `docker inspect` "
        "that can advance ledger time and drop acknowledgements.\n",
    )
    append(
        document_repo / "README.md",
        "There is no node-connected application or ledger stack. Apps are not yet connected to a node "
        "using `sdk/wwaa_app_sdk` (planned).\n",
    )

    bad_report = docs_check.check_repository(document_repo)
    assert not bad_report.ok
    assert any("make images" in error for error in bad_report.errors)
    assert any("make up" in error for error in bad_report.errors)
    assert any("make web" in error for error in bad_report.errors)
    assert any("There is no node-connected".lower() in error.lower() for error in bad_report.errors)

    (document_repo / "README.md").write_text(
        f"# Fixture\n\nAn independent fixture. {NO_AFFILIATION}\n\n"
        "Run `make docs-check`, `make images`, `make up`, and `make down VOLUMES=1` then `make web`.\n",
        encoding="utf-8",
    )
    assert docs_check.check_repository(document_repo).ok


def test_architecture_rejects_stale_missing_service_claims(document_repo: Path) -> None:
    (document_repo / "protocol/wwaa_services/agent_node/runtime").mkdir(parents=True)
    (document_repo / "protocol/wwaa_services/agent_node/runtime/gate_runner.py").write_text("", encoding="utf-8")
    (document_repo / "protocol/wwaa_services/owner_console").mkdir(parents=True)
    (document_repo / "deploy").mkdir(parents=True)
    (document_repo / "deploy/compose.protocol.yml").write_text("{}", encoding="utf-8")
    (document_repo / "sdk/wwaa_app_sdk").mkdir(parents=True)

    arch = document_repo / "ARCHITECTURE.md"
    arch.write_text(
        "# Architecture\n\n"
        "Services have not yet run together as a stack.\n"
        "There is no gate, node API, signer daemon, or owner console on this branch.\n"
        "None of these service containers is defined on this branch.\n"
        "`sdk/wwaa_app_sdk` (planned) and `cold-device` container (planned).\n",
        encoding="utf-8",
    )

    bad_report = docs_check.check_repository(document_repo)
    assert not bad_report.ok
    assert any("no gate, node api, signer daemon" in error for error in bad_report.errors)
    assert any("none of these service containers" in error for error in bad_report.errors)
    assert any("`cold-device` container (planned)" in error for error in bad_report.errors)

    arch.write_text(
        "# Architecture\n\n"
        "The compose services, deterministic gate, signer daemon, owner console, `cold-device` container, "
        "and `sdk/wwaa_app_sdk` exist and run. Act 1 runs end to end on the stack, and the M1 gate remains open. "
        "Acts 2-4 remain planned.\n",
        encoding="utf-8",
    )
    assert docs_check.check_repository(document_repo).ok


def test_security_requires_live_control_threat_and_app_images(document_repo: Path) -> None:
    (document_repo / "deploy/images").mkdir(parents=True)
    (document_repo / "deploy/images/Dockerfile.app").write_text("FROM scratch\n", encoding="utf-8")
    (document_repo / "mk/0D.mk").write_text("web:\n\t@true\ndown:\n\t@true\n", encoding="utf-8")
    append(
        document_repo / "LIMITATIONS_AND_RECONCILIATION.md",
        "- `make web` passes a per-run token visible to `docker inspect`.\n"
        "- Resetting needs `make down VOLUMES=1` because genesis records it.\n",
    )

    security = document_repo / "SECURITY.md"
    security.write_text(
        "# Security\n\n"
        "Tested on sample data, not yet against a running node. "
        "Base image only; no application service image exists.\n",
        encoding="utf-8",
    )

    bad_report = docs_check.check_repository(document_repo)
    assert not bad_report.ok
    assert any("no application service image exists" in error for error in bad_report.errors)
    assert any("not yet against a running node" in error for error in bad_report.errors)
    assert any("hooks bearer token" in error for error in bad_report.errors)

    security.write_text(
        "# Security\n\n"
        "Application service images exist in `deploy/images/Dockerfile.app`. Under `make web`, "
        "the demo control page holds a live bearer token visible to `docker inspect` that can "
        "advance ledger time and drop acknowledgements on nodes.\n",
        encoding="utf-8",
    )
    assert docs_check.check_repository(document_repo).ok


def _act1_script(root: Path) -> None:
    """Mark a fixture repository as one whose scripted Act 1 exists."""
    narrative = root / "scenarios/narrative"
    narrative.mkdir(parents=True)
    (narrative / "act1.json").write_text("{}\n", encoding="utf-8")
    (root / "mk/RUNNER.mk").write_text("act1:\n\t@true\n", encoding="utf-8")


_HONEST_ACT1 = (
    "## Walk Act 1 yourself\n\n"
    "Act 1 runs end to end on the stack, scripted (`make act1`) and by hand. "
    "These M1 gate items are still open: the automated stack audit (the tests/e2e services adapter); "
    "`make demo`, `make test-stack` and `make audit` (still planned); a recorded 375 x 812 audit. "
    "Acts 2-4 remain planned.\n"
)


def test_installed_demo_commands_require_current_instructions_and_mobile_evidence(document_repo: Path) -> None:
    _act1_script(document_repo)
    append(document_repo / "Makefile", "\ndemo audit test-stack:\n\t@true\n")
    readme = document_repo / "README.md"
    append(readme, _HONEST_ACT1)
    report = docs_check.check_repository(document_repo)
    assert any("command described as planned" in error for error in report.errors)
    assert any("ACT1-MOBILE" in error for error in report.errors)

    mobile = document_repo / docs_check.MOBILE_REPORT
    mobile.parent.mkdir(parents=True, exist_ok=True)
    mobile.write_text("Act 1 at 375 × 812\n", encoding="utf-8")
    readme.write_text(readme.read_text(encoding="utf-8").replace(" (still planned)", ""), encoding="utf-8")
    append(readme, "[Mobile report](docs/design/ACT1-MOBILE.md)\n")
    assert docs_check.check_repository(document_repo).ok


def test_act1_script_rejects_the_old_not_yet_passed_claim(document_repo: Path) -> None:
    _act1_script(document_repo)
    append(document_repo / "README.md", _HONEST_ACT1)
    append(document_repo / "README.md", "Act 1 acceptance has not yet passed on the stack.\n")

    report = docs_check.check_repository(document_repo)

    assert not report.ok
    assert any("not yet passed" in error for error in report.errors)


def test_act1_script_rejects_m1_gate_later_act_and_boundary_overclaims(document_repo: Path) -> None:
    _act1_script(document_repo)
    readme = document_repo / "README.md"
    base = readme.read_text(encoding="utf-8") + _HONEST_ACT1

    readme.write_text(base + "The M1 gate has passed.\n", encoding="utf-8")
    gate_report = docs_check.check_repository(document_repo)
    assert any("M1 gate" in error for error in gate_report.errors)

    readme.write_text(base + "Act 2 runs end to end on the stack.\n", encoding="utf-8")
    later_report = docs_check.check_repository(document_repo)
    assert any("Act 2" in error or "later act" in error for error in later_report.errors)

    readme.write_text(base + "The boundaries-stack probe passed.\n", encoding="utf-8")
    boundary_report = docs_check.check_repository(document_repo)
    assert any("boundaries-stack" in error for error in boundary_report.errors)

    readme.write_text(base, encoding="utf-8")
    assert docs_check.check_repository(document_repo).ok


def test_readme_must_list_protocol_htmx_copy(document_repo: Path) -> None:
    vendor_dir = document_repo / "protocol/wwaa_services/inspector/static/vendor"
    vendor_dir.mkdir(parents=True)
    (vendor_dir / "htmx.min.js").write_text("// htmx\n", encoding="utf-8")

    missing_report = docs_check.check_repository(document_repo)
    assert not missing_report.ok
    assert any(
        "protocol/wwaa_services/inspector/static/vendor/" in error
        for error in missing_report.errors
    )

    append(
        document_repo / "README.md",
        "- htmx: `protocol/wwaa_services/inspector/static/vendor/`\n",
    )
    assert docs_check.check_repository(document_repo).ok

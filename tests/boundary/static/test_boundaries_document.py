"""Keep the human rule table synchronized with the executable plane map."""

import re
from pathlib import Path

from tools.boundary_static import generate_importlinter
from tools.docs_check import MAKE_TARGET_RE
from tools.plane_map import TOP_LEVEL_PLANES

REPOSITORY = Path(__file__).parents[3]
DOCUMENT = (REPOSITORY / "BOUNDARIES.md").read_text(encoding="utf-8")


def test_every_mapped_top_level_path_has_a_documented_row() -> None:
    for path in TOP_LEVEL_PLANES:
        assert f"`{path}" in DOCUMENT, path


def test_all_fifteen_rules_have_a_row_and_exact_command() -> None:
    rows = [line for line in DOCUMENT.splitlines() if re.match(r"^\| \d+ \|", line)]
    assert len(rows) == 15
    assert [int(row.split("|")[1]) for row in rows] == list(range(1, 16))
    for row in rows:
        assert "`" in row
        assert "Current" in row or "(planned;" in row


def test_static_entry_point_and_canary_suite_are_documented() -> None:
    assert "make boundaries-static" in DOCUMENT
    assert "make wp WP=0C" in DOCUMENT
    assert "--write-importlinter" in DOCUMENT
    assert "12 contracts pass and 12 planted violations fail" in DOCUMENT


def _rule_rows(document: str) -> dict[int, str]:
    rows: dict[int, str] = {}
    for line in document.splitlines():
        match = re.match(r"^\| (\d+) \|", line)
        if match:
            rows[int(match.group(1))] = line
    return rows


def _table_row(document: str, first_cell: str) -> str:
    prefix = f"| `{first_cell}` |"
    matches = [line for line in document.splitlines() if line.startswith(prefix)]
    assert len(matches) == 1, first_cell
    return matches[0]


def _make_targets() -> set[str]:
    text = (REPOSITORY / "Makefile").read_text(encoding="utf-8")
    for path in sorted((REPOSITORY / "mk").glob("*.mk")):
        text += "\n" + path.read_text(encoding="utf-8")
    return {name for match in MAKE_TARGET_RE.finditer(text) for name in match[1].split()}


def _runtime_rules() -> tuple[int, ...]:
    """Rules the stack probe CLI accepts. Read from source so this test does not import it."""
    source = (REPOSITORY / "tools/boundary_stack.py").read_text(encoding="utf-8")
    match = re.search(r"RUNTIME_RULES = \(([^)]*)\)", source)
    assert match is not None
    return tuple(int(item) for item in re.findall(r"\d+", match.group(1)))


def test_documented_make_commands_are_real_targets() -> None:
    """DOC-11: BOUNDARIES must not send a reviewer to a make target that does not exist."""
    makefile = (REPOSITORY / "Makefile").read_text(encoding="utf-8")
    assert "test-stack" in makefile
    assert "test-stack" in _make_targets()
    named = set(re.findall(r"`make ([A-Za-z0-9_.-]+)", DOCUMENT))
    missing = sorted(named - _make_targets())
    assert missing == []
    assert "`make test-stack`" in DOCUMENT
    assert "test-protocol" not in DOCUMENT


def test_runtime_rule_rows_name_boundaries_stack_and_are_current() -> None:
    """Rules 7-11, 14 and 15 run today; rule 3 is not one of those selectors."""
    rules = _runtime_rules()
    assert rules == (7, 8, 9, 10, 11, 14, 15)
    listed: set[int] = set()
    probe_list = REPOSITORY / "tests/boundary/stack/probe_list.txt"
    for line in probe_list.read_text(encoding="utf-8").splitlines():
        if line.strip():
            listed.add(int(line.split("\t", 1)[0]))
    assert listed == set(rules)
    rows = _rule_rows(DOCUMENT)
    for rule in rules:
        row = rows[rule]
        assert f"`make boundaries-stack RULE={rule}`" in row
        assert "(planned;" not in row
    for rule, row in rows.items():
        if rule not in rules:
            assert f"RULE={rule}" not in row
    rule3 = rows[3]
    assert "(planned;" not in rule3
    assert "`make smoke`" in rule3
    assert "`make images-check`" in rule3
    assert "`make boundaries-stack RULE=7`" in rule3


def test_present_artefacts_are_not_marked_planned() -> None:
    """Status cells follow the tree: present paths are present; the absent protocol manifest stays planned."""
    assert (REPOSITORY / ".env.example").is_file()
    assert (REPOSITORY / "docker-compose.yml").is_file()
    assert (REPOSITORY / "sdk/pyproject.toml").is_file()
    assert (REPOSITORY / "sdk/wwaa_app_sdk").is_dir()
    assert (REPOSITORY / "apps/wwaaa_client/wwaaa_client").is_dir()
    manifests = sorted(path.parent.name for path in (REPOSITORY / "apps").glob("*/pyproject.toml"))
    assert manifests == ["nomad_client", "openstay_host", "turnover_oracle", "wwaaa_client"]
    assert not (REPOSITORY / "protocol/pyproject.toml").exists()
    assert (REPOSITORY / "scenarios/narrative").is_dir()
    assert (REPOSITORY / "scripts/run_demo.py").is_file()
    contracts = generate_importlinter(REPOSITORY)
    assert "rule2-harness-narrative" in contracts
    assert "rule2-harness-control" in contracts
    assert "rule2-app-wwaaa_client" in contracts
    ast_source = (REPOSITORY / "tools/ast_lint.py").read_text(encoding="utf-8")
    assert 'for plane_dir in ("apps", "sdk")' in ast_source

    for cell in (".env.example", "docker-compose.yml", "scripts/", "sdk/", "apps/", "wwaa_app_sdk", "wwaaa_client"):
        assert "(planned;" not in _table_row(DOCUMENT, cell), cell
    assert "four application roots" in _table_row(DOCUMENT, "apps/")
    assert "three application" not in DOCUMENT
    assert "three existing" not in DOCUMENT
    assert "four existing application manifests" in DOCUMENT
    assert "`sdk/pyproject.toml` (planned" not in DOCUMENT
    assert "`sdk/` (planned" not in DOCUMENT
    assert "`protocol/pyproject.toml` (planned;" in DOCUMENT
    assert "narrative contract (planned" not in DOCUMENT

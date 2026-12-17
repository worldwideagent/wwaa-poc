"""Rule 5 source/schema canaries and allowlist unit tests."""

from pathlib import Path

from tools.vocab_lint import lint_vocabulary

CANARIES = Path(__file__).parents[1] / "canaries"
REPOSITORY = Path(__file__).parents[3]


def test_current_protocol_tree_passes() -> None:
    assert lint_vocabulary(REPOSITORY) == []


def test_clean_fixture_uses_only_justified_networking_exemption() -> None:
    root = CANARIES / "vocab/clean"
    assert lint_vocabulary(root, root / "allowlist.txt") == []


def test_source_comment_and_json_schema_canaries_fail() -> None:
    root = CANARIES / "vocab/violation"
    findings = lint_vocabulary(root, root / "allowlist.txt")
    assert {finding.rule for finding in findings} == {"R5-VOCAB"}
    assert {finding.message.split("'")[1] for finding in findings} == {"turnover", "booking"}
    assert all(finding.line == 3 or finding.line == 1 for finding in findings)


def test_strings_identifiers_camel_case_and_sql_are_scanned(tmp_path: Path) -> None:
    allowlist = tmp_path / "allowlist.txt"
    allowlist.write_text("", encoding="utf-8")
    source = tmp_path / "protocol/wwaa_core/example.py"
    source.parent.mkdir(parents=True)
    source.write_text('checkoutState = "night"\n', encoding="utf-8")
    sql = tmp_path / "protocol/wwaa_ledger/schema.sql"
    sql.parent.mkdir(parents=True)
    sql.write_text('SELECT "door" FROM generic_table;\n', encoding="utf-8")
    findings = lint_vocabulary(tmp_path, allowlist)
    assert {finding.message.split("'")[1] for finding in findings} == {"checkout", "night", "door"}


def test_allowlist_requires_justification_and_rejects_stale_entries(tmp_path: Path) -> None:
    (tmp_path / "protocol").mkdir()
    allowlist = tmp_path / "allowlist.txt"
    allowlist.write_text("*\thost\tshort\n", encoding="utf-8")
    findings = lint_vocabulary(tmp_path, allowlist)
    assert {finding.rule for finding in findings} == {"R5-ALLOWLIST", "R5-ALLOWLIST-STALE"}


def test_generic_ledger_booked_field_is_not_a_domain_token(tmp_path: Path) -> None:
    (tmp_path / "protocol").mkdir()
    allowlist = tmp_path / "allowlist.txt"
    allowlist.write_text("", encoding="utf-8")
    source = tmp_path / "protocol/wwaa_ledger/accounts.py"
    source.parent.mkdir()
    source.write_text("booked = '0'\n", encoding="utf-8")
    assert lint_vocabulary(tmp_path, allowlist) == []

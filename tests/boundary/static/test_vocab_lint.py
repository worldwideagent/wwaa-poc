"""Rule 5 source/schema canaries and allowlist unit tests."""

from pathlib import Path

import pytest

from tools.vocab_lint import lint_vocabulary

CANARIES = Path(__file__).parents[1] / "canaries"
REPOSITORY = Path(__file__).parents[3]


def test_current_protocol_tree_passes() -> None:
    assert lint_vocabulary(REPOSITORY) == []


def test_finder_metadata_is_ignored_but_other_binary_files_still_fail(tmp_path: Path) -> None:
    directory = tmp_path / "protocol"
    directory.mkdir()
    allowlist = tmp_path / "allowlist.txt"
    allowlist.write_text("", encoding="utf-8")
    (directory / ".DS_Store").write_bytes(b"\xff")
    (directory / "schema.json").write_bytes(b"\xff")
    findings = lint_vocabulary(tmp_path, allowlist)
    assert [(item.path, item.rule) for item in findings] == [("protocol/schema.json", "R5-ENCODING")]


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


def test_python_scanner_never_joins_adjacent_code_tokens(tmp_path: Path) -> None:
    allowlist = tmp_path / "allowlist.txt"
    allowlist.write_text("", encoding="utf-8")
    source = tmp_path / "protocol/wwaa_verify2/report.py"
    source.parent.mkdir(parents=True)
    source.write_text(
        "def validate(self):\n"
        "    for check in self.checks:\n"
        "        assert check is not None\n"
        "    return 'check' 'in'\n",
        encoding="utf-8",
    )
    assert lint_vocabulary(tmp_path, allowlist) == []


@pytest.mark.parametrize(
    ("source_text", "token"),
    [
        ("checkin = True\n", "checkin"),
        ("check_in = True\n", "checkin"),
        ("checkIn = True\n", "checkin"),
        ("value = 'check in'\n", "checkin"),
        ("# check-in\n", "checkin"),
        ("value = 'checkout'\n", "checkout"),
    ],
)
def test_python_identifiers_strings_and_comments_still_fail(
    tmp_path: Path, source_text: str, token: str
) -> None:
    allowlist = tmp_path / "allowlist.txt"
    allowlist.write_text("", encoding="utf-8")
    source = tmp_path / "protocol/wwaa_core/example.py"
    source.parent.mkdir(parents=True)
    source.write_text(source_text, encoding="utf-8")
    findings = lint_vocabulary(tmp_path, allowlist)
    assert len(findings) == 1
    assert findings[0].rule == "R5-VOCAB"
    assert findings[0].message.split("'")[1] == token


def test_text_files_match_checkin_spellings_as_words_only(tmp_path: Path) -> None:
    allowlist = tmp_path / "allowlist.txt"
    allowlist.write_text("", encoding="utf-8")
    schema = tmp_path / "protocol/schemas/example.json"
    schema.parent.mkdir(parents=True)
    schema.write_text(
        '{"a": "check in", "b": "check-in", "c": "checkin", "d": "precheckin"}\n',
        encoding="utf-8",
    )
    findings = lint_vocabulary(tmp_path, allowlist)
    assert len(findings) == 3
    assert all(finding.message.split("'")[1] == "checkin" for finding in findings)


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

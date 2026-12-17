"""Rule 4 AST/Jinja tests and verify2 import-isolation tests."""

from pathlib import Path

import pytest

from tools.ast_lint import (
    lint_ast,
    lint_jinja_source,
    lint_python_source,
    lint_verify2_source,
)

CANARIES = Path(__file__).parents[1] / "canaries"
REPOSITORY = Path(__file__).parents[3]


def rules(findings) -> set[str]:
    return {finding.rule for finding in findings}


def test_current_tree_and_clean_fixture_pass() -> None:
    assert lint_ast(REPOSITORY) == []
    assert lint_ast(CANARIES / "ast/clean") == []


def test_ast_canary_fails_with_every_expected_rule() -> None:
    findings = lint_ast(CANARIES / "ast/violation")
    assert rules(findings) >= {
        "R4-AF_UNIX",
        "R4-AMOUNT",
        "R4-CANONICAL",
        "R4-CRC32",
        "R4-CRYPTO",
        "R4-DYNAMIC",
        "R4-TEMPLATE-ARITH",
        "R4-TEMPLATE-FILTER",
        "R4-UUID",
    }
    assert all(finding.line > 0 and finding.path for finding in findings)


@pytest.mark.parametrize(
    ("source", "rule"),
    [
        ("from uuid import uuid5\nuuid5()\n", "R4-UUID"),
        ("import socket as s\nkind = s.AF_UNIX\n", "R4-AF_UNIX"),
        ("from zlib import crc32\ncrc32(b'x')\n", "R4-CRC32"),
        ("from json import dumps\ndumps({}, sort_keys=True)\n", "R4-CANONICAL"),
        ("value = '1'\nvalue = eval('1')\n", "R4-DYNAMIC"),
        ("def f(priceTotal: str):\n    return -priceTotal\n", "R4-AMOUNT"),
        ("def f(response):\n    x = response['fee']\n    return x // 2\n", "R4-AMOUNT"),
        ("def f(amount: str):\n    copied = amount\n    return float(copied)\n", "R4-AMOUNT"),
        ("def f():\n    value = get_amount()\n    return value + 1\n", "R4-AMOUNT"),
        ("def f(amount: str):\n    return amount + 1\n", "R4-AMOUNT"),
    ],
)
def test_source_aliases_and_amount_flow(source: str, rule: str) -> None:
    assert rule in rules(lint_python_source(source))


def test_amount_heuristic_does_not_claim_schema_inference() -> None:
    source = "def f(payload):\n    value = payload['field']\n    return value + 1\n"
    assert lint_python_source(source) == []


def test_template_operators_inside_strings_are_display_text() -> None:
    assert lint_jinja_source('{{ "1 + 1" }} {{ "amount|int" }}') == []


@pytest.mark.parametrize("operator", ["+", "-", "*", "/", "//", "%", "**"])
def test_every_template_arithmetic_operator_is_rejected(operator: str) -> None:
    source = "{% if shown %}ok{% endif %}{{ left " + operator + " right }}"
    assert "R4-TEMPLATE-ARITH" in rules(lint_jinja_source(source))


def test_template_whitespace_controls_are_not_unary_operators() -> None:
    assert lint_jinja_source("{%- if shown -%}ok{%- endif -%}") == []
    assert "R4-TEMPLATE-ARITH" in rules(lint_jinja_source("{{ -amount }}"))


def test_verify2_allows_standard_library_and_relative_imports() -> None:
    source = "import hashlib\nimport tomllib\nfrom . import primitive\nfrom wwaa_verify2 import digest\n"
    assert lint_verify2_source(source) == []


@pytest.mark.parametrize(
    ("source", "rule"),
    [
        ("import unknown_dependency\n", "R2-VERIFY2-EXTERNAL"),
        ("import wwaa_core\n", "R2-VERIFY2-EXTERNAL"),
        ("import importlib\nimportlib.import_module('x')\n", "R2-VERIFY2-DYNAMIC"),
        ("import importlib as loader\nloader.import_module('x')\n", "R2-VERIFY2-DYNAMIC"),
        ("from importlib import import_module\nimport_module('x')\n", "R2-VERIFY2-DYNAMIC"),
    ],
)
def test_verify2_canaries_fail(source: str, rule: str) -> None:
    assert rule in rules(lint_verify2_source(source))

"""Rule 4 AST/Jinja tests and verify2 import-isolation tests."""

import sys
from pathlib import Path

import pytest

from tools.ast_lint import (
    _stdlib_roots,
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


def test_secrets_allowlist_permits_unpredictable_tokens_and_constant_time_comparison() -> None:
    source = (
        "import secrets as secure\n"
        "from secrets import token_hex as hexadecimal\n"
        "def f(left: str, right: str):\n"
        "    return (secure.token_urlsafe(), secure.token_hex(), secure.token_bytes(), "
        "secure.compare_digest(left, right), hexadecimal())\n"
    )
    assert lint_python_source(source) == []


@pytest.mark.parametrize(
    "source",
    [
        "import secrets\nsecrets.randbelow(10)\n",
        "import secrets as secure\nsecure.choice(['x'])\n",
        "from secrets import randbelow as token_urlsafe\n",
        "from secrets import *\n",
        "import secrets as secure\ngetattr(secure, 'randbelow')\n",
        "import secrets as secure\ngetattr(secure, dynamic_name)\n",
    ],
)
def test_secrets_disallowed_names_and_aliases_still_fail(source: str) -> None:
    assert "R4-CRYPTO" in rules(lint_python_source(source))


def test_annotations_are_not_executable_amount_expressions() -> None:
    source = (
        "class Amount: pass\n"
        "class MoneyAmount: pass\n"
        "exposure: Amount | None\n"
        "nested: tuple[Amount | None, ...]\n"
        "quoted: 'MoneyAmount | None'\n"
        "def f(value: Amount | None) -> MoneyAmount | None:\n"
        "    return value\n"
    )
    assert lint_python_source(source) == []


@pytest.mark.parametrize("expression", ["amount + 1", "amount | 1", "amount & 3"])
def test_real_amount_arithmetic_and_bitwise_operations_still_fail(expression: str) -> None:
    source = f"def f(amount: str):\n    return {expression}\n"
    assert "R4-AMOUNT" in rules(lint_python_source(source))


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


def test_count_filters_allow_lists_but_not_amount_like_values() -> None:
    clean = "{{ snapshot.bom.contributors | length }} {{ items | count }} {{ use.payout_legs | length }}"
    assert lint_jinja_source(clean) == []
    for source in ("{{ amount | length }}", "{{ preview.total | count }}"):
        assert "R4-TEMPLATE-FILTER" in rules(lint_jinja_source(source))


@pytest.mark.parametrize("filter_name", ["int", "float", "round", "sum", "abs"])
def test_computing_template_filters_still_fail(filter_name: str) -> None:
    source = "{{ value | " + filter_name + " }}"
    assert "R4-TEMPLATE-FILTER" in rules(lint_jinja_source(source))


def test_verify2_allows_standard_library_and_relative_imports() -> None:
    source = "import hashlib\nimport tomllib\nfrom . import primitive\nfrom wwaa_verify2 import digest\n"
    assert lint_verify2_source(source) == []


STDLIB_MODULES = (
    "unicodedata",
    "math",
    "hashlib",
    "struct",
    "json",
    "re",
    "dataclasses",
    "typing",
    "enum",
    "functools",
    "hmac",
    "binascii",
    "zlib",
    "array",
    "select",
    "time",
)


def test_required_standard_library_modules_are_recognised() -> None:
    source = "".join(f"import {module}\n" for module in STDLIB_MODULES)
    assert lint_verify2_source(source) == []


def test_python39_stdlib_fallback_includes_builtins_and_extensions(monkeypatch) -> None:
    monkeypatch.delattr(sys, "stdlib_module_names")
    assert set(STDLIB_MODULES) <= _stdlib_roots()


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

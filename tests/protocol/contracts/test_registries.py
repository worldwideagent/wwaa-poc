"""Python enums match the JSON mirrors, including the spellings C1 retired."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from wwaa_core.actions import ActionKind
from wwaa_core.dst import DOMAIN_TAGS, RECORD_TYPES, TAGS
from wwaa_core.errors import (
    API_ERROR_STATUS,
    ApiErrorCode,
    Decision,
    ReasonCode,
    Stage,
    SubState,
)
from wwaa_core.types import REGISTRY
from wwaa_core.types.ledger import LEDGER_OPS
from wwaa_core.types.signing import KeyRole, SignerOp, SignerResult, SignPurpose

pytestmark = pytest.mark.unit

_REGISTRY = Path("protocol/schemas/registry")

_RETIRED = (
    "MANDATE_ACTION_NOT_ALLOWED",
    "OWNER_ONLY_ACTION",
    "MANDATE_RECIPIENT_NOT_ALLOWED",
    "RECIPIENT_NOT_BOUND_TO_TERMS",
    "DRAFT_SCHEMA_INVALID",
    "DELEGATION_NOT_ATTENUATED",
    "RIGHTS_DENIED",
    "HEAD_CONFLICT",
    "POLICY_EPOCH_STALE",
    "KEY_NOT_IN_ACTIVE_POLICY_ROOT",
    "STATUS_INDETERMINATE",
    "RIGHTS_INDETERMINATE",
    "SIGN_PROMOTION",
    "KEM_UNSEAL",
    "SIGN_ENVELOPE",
    "handler",
)


def _load(name: str) -> object:
    return json.loads((_REGISTRY / name).read_text(encoding="utf-8"))


def test_record_tags_match_the_type_registry() -> None:
    assert set(REGISTRY) == set(RECORD_TYPES)
    assert set(TAGS) == set(RECORD_TYPES)
    document = _load("tags.v1.json")
    assert document["records"] == TAGS
    assert document["domains"] == DOMAIN_TAGS


@pytest.mark.parametrize(
    ("filename", "enum"),
    [
        ("decisions.v1.json", Decision),
        ("sub_states.v1.json", SubState),
        ("stages.v1.json", Stage),
        ("reason_codes.v1.json", ReasonCode),
        ("actions.v1.json", ActionKind),
        ("signer_ops.v1.json", SignerOp),
        ("signer_results.v1.json", SignerResult),
        ("sign_purposes.v1.json", SignPurpose),
        ("key_roles.v1.json", KeyRole),
    ],
)
def test_enum_mirror(filename: str, enum: type) -> None:
    assert _load(filename) == [item.value for item in enum]


def test_api_errors_carry_statuses() -> None:
    rows = _load("api_errors.v1.json")
    assert rows == [{"code": code.value, "status": API_ERROR_STATUS[code]} for code in ApiErrorCode]
    assert len(rows) == 9


def test_ledger_ops_mirror() -> None:
    assert _load("ledger_ops.v1.json") == list(LEDGER_OPS)


def test_retired_spellings_are_absent() -> None:
    codes = {code.value for code in ReasonCode}
    actions = {kind.value for kind in ActionKind}
    ops = {op.value for op in SignerOp}
    for retired in _RETIRED:
        assert retired not in codes
        assert retired not in actions
        assert retired not in ops


def test_closed_sets_have_the_frozen_sizes() -> None:
    assert len(Decision) == 3
    assert len(SubState) == 3
    assert len(Stage) == 9
    assert len(ActionKind) == 16
    assert len(SignerOp) == 12
    assert ReasonCode.EXTENSION_MISSING.value == "EXTENSION_MISSING"

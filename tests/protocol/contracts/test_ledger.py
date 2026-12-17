"""Ledger operation names, account refs, and fail-closed dispatch."""

from __future__ import annotations

import pytest
from wwaa_core.types import REGISTRY, SchemaError, example_for, validate
from wwaa_core.types.ledger import LEDGER_OPS, ZERO_POSTING
from wwaa_core.types.refs import ACCOUNT_REF_PATTERN, DECAYING_KINDS, EXEMPT_ACCOUNTS
from wwaa_ledger.txtypes import (
    ACCOUNT_REF_PATTERN as LEDGER_PATTERN,
)
from wwaa_ledger.txtypes import (
    DECAYING_KINDS as LEDGER_KINDS,
)
from wwaa_ledger.txtypes import (
    EXEMPT_ACCOUNTS as LEDGER_EXEMPT,
)
from wwaa_ledger.txtypes import (
    PAYLOAD_TYPE,
    ZERO_POSTING_OPS,
    DispatchClosed,
    LedgerOp,
    account_ref,
    dispatch,
    is_account_ref,
    is_decaying,
    is_exempt,
    register_handler,
    reset_handlers,
)

pytestmark = pytest.mark.unit


def test_operation_names_and_payload_types_match() -> None:
    assert [op.value for op in LedgerOp] == list(LEDGER_OPS)
    assert {op.value for op in ZERO_POSTING_OPS} == set(ZERO_POSTING)
    assert LEDGER_KINDS == DECAYING_KINDS
    assert LEDGER_EXEMPT == EXEMPT_ACCOUNTS
    assert LEDGER_PATTERN == ACCOUNT_REF_PATTERN
    for op in LedgerOp:
        assert PAYLOAD_TYPE[op] in REGISTRY
        validate(PAYLOAD_TYPE[op], example_for(PAYLOAD_TYPE[op]))


def test_account_refs() -> None:
    assert account_ref("spendable", "acct-a") == "spendable:acct-a"
    assert is_decaying("spendable:acct-a")
    assert is_decaying("bond_frozen:bond-1")
    assert is_exempt("commons:collector")
    assert is_exempt("issuer")
    assert is_exempt("suspense")
    assert not is_decaying("issuer")
    assert not is_account_ref("spendable:")
    assert not is_account_ref("other:acct-a")
    with pytest.raises(ValueError):
        account_ref("issuer", "acct-a")


def test_missing_handler_fails_closed() -> None:
    reset_handlers()
    payload = example_for("ledger.payload.issue_fixture")
    with pytest.raises(DispatchClosed) as caught:
        dispatch(LedgerOp.ISSUE_FIXTURE, payload)
    assert caught.value.op is LedgerOp.ISSUE_FIXTURE
    seen: dict[str, object] = {}

    def _handler(body: dict) -> str:
        seen["ok"] = body["amount"]
        return "posted"

    register_handler(LedgerOp.ISSUE_FIXTURE, _handler)
    assert dispatch(LedgerOp.ISSUE_FIXTURE, payload) == "posted"
    assert seen["ok"] == "1000000"
    with pytest.raises(ValueError):
        register_handler(LedgerOp.ISSUE_FIXTURE, _handler)
    reset_handlers()


def test_transaction_balance_and_zero_posting() -> None:
    unbalanced = example_for("ledger.transaction")
    unbalanced["postings"][1]["amount"] = "1"
    with pytest.raises(SchemaError):
        validate("ledger.transaction", unbalanced)
    clock = example_for("ledger.transaction")
    clock["op"] = "CLOCK_ADVANCE"
    with pytest.raises(SchemaError):
        validate("ledger.transaction", clock)
    clock["postings"] = []
    validate("ledger.transaction", clock)

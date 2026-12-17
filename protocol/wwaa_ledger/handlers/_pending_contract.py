"""Fields this package needs that the frozen payloads do not carry.

The frozen ``ledger.payload.*`` records name one amount and, for a hold, one
counterparty account. Opening a hold also needs the bond it liens, the
pinned default, and an optional budget. Settlement of a fee needs the
weights. Disposal needs the two principal awards. A policy update payload is
only a digest, so the compare-and-swap body has to travel beside it. Bond
posting needs the claimant and may override the schedule.

These dictionaries are not wire records. ``apply`` hashes them into the
operation body, so a retry must send the same supplement. Unknown keys are
refused. See the package report's CHANGE REQUESTS before treating any name
here as stable.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any

from wwaa_core.canonical import parse_amount, parse_index
from wwaa_core.dst import parse_digest_text
from wwaa_core.types.model import ID_PATTERN

from wwaa_ledger.journal import JournalError
from wwaa_ledger.txtypes import LedgerOp, is_account_ref

# Not a registered digest tag. Listed under CHANGE REQUESTS.
APPLY_BODY_TAG = "wwaa-poc/v1/ledger.apply-body"

_ID = re.compile(ID_PATTERN)


def canonical_supplement(op: LedgerOp, raw: Mapping[str, Any] | None) -> dict[str, Any]:
    """Validate a supplement and return the dict that is covered by the operation digest."""
    body = {} if raw is None else dict(raw)
    if op is LedgerOp.HOLD_OPEN:
        return _hold_open(body)
    if op is LedgerOp.HOLD_SETTLE:
        return _hold_settle(body)
    if op is LedgerOp.HOLD_DISPOSE:
        return _hold_dispose(body)
    if op is LedgerOp.POLICY_UPDATE:
        return _policy(body)
    if op is LedgerOp.BOND_POST:
        return _bond_post(body)
    if op is LedgerOp.BOND_SLASH:
        return _bond_slash(body)
    if body:
        raise JournalError(f"{op.value} does not take a supplement")
    return {}


def _reject_unknown(body: Mapping[str, Any], allowed: frozenset[str], what: str) -> None:
    unknown = sorted(set(body) - allowed)
    if unknown:
        raise JournalError(f"unknown {what} fields: {', '.join(unknown)}")


def _account(value: Any, what: str) -> str:
    if not isinstance(value, str) or not is_account_ref(value):
        raise JournalError(f"{what} is not an account reference")
    return value


def _ident(value: Any, what: str) -> str:
    if not isinstance(value, str) or _ID.fullmatch(value) is None:
        raise JournalError(f"{what} is not an identifier")
    return value


def _amount(value: Any, what: str) -> int:
    if not isinstance(value, str):
        raise JournalError(f"{what} must be an amount string")
    try:
        return parse_amount(value)
    except ValueError as exc:
        raise JournalError(f"{what} is not an amount") from exc


def _index(value: Any, what: str) -> int:
    if not isinstance(value, str):
        raise JournalError(f"{what} must be an index string")
    try:
        return parse_index(value)
    except ValueError as exc:
        raise JournalError(f"{what} is not an index") from exc


def _digest(value: Any, what: str) -> str:
    if not isinstance(value, str):
        raise JournalError(f"{what} must be a digest")
    try:
        parse_digest_text(value)
    except ValueError as exc:
        raise JournalError(f"{what} is not a digest") from exc
    return value


def _hold_open(body: Mapping[str, Any]) -> dict[str, Any]:
    _reject_unknown(
        body,
        frozenset({"bond_account", "default_action", "budget_authority_id", "budget_cap"}),
        "HOLD_OPEN supplement",
    )
    bond = _account(body.get("bond_account"), "bond_account")
    if not bond.startswith("bond_free:"):
        raise JournalError("bond_account must be a free bond account")
    default = body.get("default_action")
    if default not in ("release", "settle"):
        raise JournalError("default_action must be release or settle")
    out: dict[str, Any] = {"bond_account": bond, "default_action": default}
    authority = body.get("budget_authority_id")
    cap = body.get("budget_cap")
    if authority is None and cap is None:
        return out
    if authority is None or cap is None:
        raise JournalError("a budget needs both budget_authority_id and budget_cap")
    out["budget_authority_id"] = _ident(authority, "budget_authority_id")
    parsed_cap = _amount(cap, "budget_cap")
    if parsed_cap <= 0:
        raise JournalError("budget_cap must be positive")
    out["budget_cap"] = parsed_cap
    return out


def _weights(value: Any, what: str) -> list[dict[str, Any]]:
    if not isinstance(value, list) or not value:
        raise JournalError(f"{what} must be a non-empty list")
    parsed: list[dict[str, Any]] = []
    for item in value:
        if not isinstance(item, Mapping):
            raise JournalError(f"{what} entries must be objects")
        _reject_unknown(item, frozenset({"beneficiary", "weight", "children"}), what)
        beneficiary = _account(item.get("beneficiary"), "beneficiary")
        weight = item.get("weight")
        if isinstance(weight, bool) or not isinstance(weight, int) or weight < 0:
            raise JournalError("policy weight must be a non-negative integer")
        entry: dict[str, Any] = {"beneficiary": beneficiary, "weight": weight}
        if "children" in item:
            entry["children"] = _weights(item.get("children"), what + " children")
        parsed.append(entry)
    return parsed


def _hold_settle(body: Mapping[str, Any]) -> dict[str, Any]:
    _reject_unknown(body, frozenset({"fee", "weights"}), "HOLD_SETTLE supplement")
    if not body:
        return {"fee": 0}
    if "fee" not in body or "weights" not in body:
        raise JournalError("a fee split needs fee and weights")
    fee = _amount(body.get("fee"), "fee")
    if fee <= 0:
        raise JournalError("fee must be positive when a split is present")
    return {"fee": fee, "weights": _weights(body.get("weights"), "weights")}


def _hold_dispose(body: Mapping[str, Any]) -> dict[str, Any]:
    _reject_unknown(
        body,
        frozenset({"payer_principal", "payee_principal", "payee_account"}),
        "HOLD_DISPOSE supplement",
    )
    payer = _amount(body.get("payer_principal"), "payer_principal")
    payee = _amount(body.get("payee_principal"), "payee_principal")
    out: dict[str, Any] = {"payer_principal": payer, "payee_principal": payee}
    if payee:
        out["payee_account"] = _account(body.get("payee_account"), "payee_account")
    elif "payee_account" in body:
        raise JournalError("payee_account is set but the payee award is zero")
    return out


def _policy(body: Mapping[str, Any]) -> dict[str, Any]:
    _reject_unknown(body, frozenset({"policy_update", "checkpoint_digest"}), "POLICY_UPDATE supplement")
    update = body.get("policy_update")
    if not isinstance(update, Mapping):
        raise JournalError("policy_update must be an object")
    return {
        "checkpoint_digest": _digest(body.get("checkpoint_digest"), "checkpoint_digest"),
        "policy_update": {key: update[key] for key in sorted(update)},
    }


def _bond_post(body: Mapping[str, Any]) -> dict[str, Any]:
    _reject_unknown(
        body,
        frozenset({"claimant_account", "loss_unit", "cap_amount", "response_window_epochs"}),
        "BOND_POST supplement",
    )
    out: dict[str, Any] = {"claimant_account": _account(body.get("claimant_account"), "claimant_account")}
    if "loss_unit" in body:
        out["loss_unit"] = _amount(body.get("loss_unit"), "loss_unit")
    if "cap_amount" in body:
        out["cap_amount"] = _amount(body.get("cap_amount"), "cap_amount")
    if "response_window_epochs" in body:
        window = _index(body.get("response_window_epochs"), "response_window_epochs")
        if window < 1:
            raise JournalError("response_window_epochs must be at least 1")
        out["response_window_epochs"] = window
    return out


def _bond_slash(body: Mapping[str, Any]) -> dict[str, Any]:
    """Optional restitution cap. Absent means the whole forfeiture is restitution."""
    _reject_unknown(body, frozenset({"restitution"}), "BOND_SLASH supplement")
    if "restitution" not in body:
        return {}
    return {"restitution": _amount(body.get("restitution"), "restitution")}

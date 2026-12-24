"""Validated journal supplements using the frozen Amendment 2 contract records.

Contract Amendment 2 (Ruling 11) promoted all six journal supplements to frozen
wire records in ``wwaa_core.types.ledger``:
- ``ledger.supplement.hold_open``
- ``ledger.supplement.hold_settle``
- ``ledger.supplement.hold_dispose``
- ``ledger.supplement.policy_update``
- ``ledger.supplement.bond_post``
- ``ledger.supplement.bond_slash``

Each supplement is validated strictly through ``wwaa_core.types.validate``
(accepting both explicit ``schema`` headers and legacy schema-less caller dicts
by filling the record's schema tag before validation). After validation,
``canonical_supplement`` projects string amounts/indices to integers (and empty
``HOLD_SETTLE`` supplements to ``{"fee": 0}``) for the ``ledger.apply-body``
digest so committed digests remain byte-identical.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from wwaa_core.canonical import parse_amount, parse_index
from wwaa_core.dst import tag_for
from wwaa_core.types import SchemaError, validate

from wwaa_ledger.journal import JournalError
from wwaa_ledger.txtypes import LedgerOp

APPLY_BODY_TAG: str = tag_for("ledger.apply-body")

_SUPPLEMENT_RECORD: dict[LedgerOp, str] = {
    LedgerOp.HOLD_OPEN: "ledger.supplement.hold_open",
    LedgerOp.HOLD_SETTLE: "ledger.supplement.hold_settle",
    LedgerOp.HOLD_DISPOSE: "ledger.supplement.hold_dispose",
    LedgerOp.POLICY_UPDATE: "ledger.supplement.policy_update",
    LedgerOp.BOND_POST: "ledger.supplement.bond_post",
    LedgerOp.BOND_SLASH: "ledger.supplement.bond_slash",
}


def canonical_supplement(op: LedgerOp, raw: Mapping[str, Any] | None) -> dict[str, Any]:
    """Validate a supplement against its frozen record and project to apply-body form."""
    body = {} if raw is None else dict(raw)
    record_type = _SUPPLEMENT_RECORD.get(op)
    if record_type is None:
        if body:
            raise JournalError(f"{op.value} does not take a supplement")
        return {}

    candidate = dict(body)
    if "schema" not in candidate:
        candidate["schema"] = f"wwaa-poc/{record_type}/1"

    try:
        validated = validate(record_type, candidate)
    except SchemaError as exc:
        raise JournalError(str(exc)) from exc

    if op is LedgerOp.HOLD_OPEN:
        return _project_hold_open(validated)
    if op is LedgerOp.HOLD_SETTLE:
        return _project_hold_settle(validated)
    if op is LedgerOp.HOLD_DISPOSE:
        return _project_hold_dispose(validated)
    if op is LedgerOp.POLICY_UPDATE:
        return _project_policy(validated)
    if op is LedgerOp.BOND_POST:
        return _project_bond_post(validated)
    if op is LedgerOp.BOND_SLASH:
        return _project_bond_slash(validated)
    raise AssertionError(f"unhandled supplement op {op}")


def _project_hold_open(validated: Mapping[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {
        "bond_account": validated["bond_account"],
        "default_action": validated["default_action"],
    }
    if "budget_authority_id" in validated:
        out["budget_authority_id"] = validated["budget_authority_id"]
    if "claim_window_epochs" in validated:
        out["claim_window_epochs"] = parse_index(validated["claim_window_epochs"])
    return out


def _project_hold_settle(validated: Mapping[str, Any]) -> dict[str, Any]:
    if "fee" not in validated:
        return {"fee": 0}
    return {
        "fee": parse_amount(validated["fee"]),
        "weights": list(validated["weights"]),
    }


def _project_hold_dispose(validated: Mapping[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {
        "payer_principal": parse_amount(validated["payer_principal"]),
        "payee_principal": parse_amount(validated["payee_principal"]),
    }
    if "payee_account" in validated:
        out["payee_account"] = validated["payee_account"]
    if "fault_bond_account" in validated:
        out["fault_bond_account"] = validated["fault_bond_account"]
        out["max_fault_cost"] = parse_amount(validated["max_fault_cost"])
    return out


def _project_policy(validated: Mapping[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {"checkpoint_digest": validated["checkpoint_digest"]}
    if "policy_update" in validated:
        update = validated["policy_update"]
        out["policy_update"] = {key: update[key] for key in sorted(update)}
    elif "client_rebind" in validated:
        rebind = validated["client_rebind"]
        out["client_rebind"] = {key: rebind[key] for key in sorted(rebind)}
    if "unresolved_effects_digest" in validated:
        out["unresolved_effects_digest"] = validated["unresolved_effects_digest"]
    return out


def _project_bond_post(validated: Mapping[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {"claimant_account": validated["claimant_account"]}
    if "loss_unit" in validated:
        out["loss_unit"] = parse_amount(validated["loss_unit"])
    if "cap_amount" in validated:
        out["cap_amount"] = parse_amount(validated["cap_amount"])
    if "response_window_epochs" in validated:
        out["response_window_epochs"] = parse_index(validated["response_window_epochs"])
    return out


def _project_bond_slash(validated: Mapping[str, Any]) -> dict[str, Any]:
    if "restitution" not in validated:
        return {}
    return {"restitution": parse_amount(validated["restitution"])}


__all__ = ["APPLY_BODY_TAG", "canonical_supplement"]

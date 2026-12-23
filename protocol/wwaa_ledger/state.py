"""Deterministic digests of one replica.

Validators re-execute the same transactions and must reach byte-identical
state. Each sub-state is RFC 8785 JSON hashed with ``dst.digest``. The tags
are not in the frozen registry; see CHANGE REQUESTS. Amounts are integer
strings, the same convention as the wire records.

The balances document includes the ledger epoch, so a clock advance changes
a digest even though that operation posts nothing. The log is in commit
order, so two sequences that commute on balances still differ here.
"""

from __future__ import annotations

from typing import Any

from wwaa_core.canonical import dumps, format_amount, format_index
from wwaa_core.dst import digest, digest_text, tag_for

from wwaa_ledger.journal import Journal
from wwaa_ledger.sql.effects import open_claims_wire

_TAGS = {
    "balances": tag_for("ledger.substate.balances"),
    "holds": tag_for("ledger.substate.holds"),
    "bonds": tag_for("ledger.substate.bonds"),
    "budgets": tag_for("ledger.substate.budgets"),
    "policy": tag_for("ledger.substate.policy"),
    "log": tag_for("ledger.substate.log"),
}
_ROOT_TAG = tag_for("ledger.substate.root")


def _hash(tag: str, document: dict[str, Any]) -> str:
    return digest_text(digest(tag, dumps(document)))


def _balances(journal: Journal) -> dict[str, Any]:
    return {
        "accounts": [
            {
                "account_ref": row.account_ref,
                "asset_id": row.asset_id,
                "booked": format_amount(row.booked),
                "exponent": row.exponent,
                "kind": row.kind,
                "ref_epoch": format_index(row.ref_epoch),
                "version": format_index(row.version),
            }
            for row in journal.accounts()
        ],
        "ledger_epoch": format_index(journal.clock()),
    }


def _holds(journal: Journal) -> dict[str, Any]:
    return {
        "holds": [
            {
                "bond_account": row.bond_account,
                "bond_lien_released": (
                    None if row.bond_lien_released is None else format_amount(row.bond_lien_released)
                ),
                "booked": format_amount(row.booked),
                "budget_authority_id": row.budget_authority_id,
                "carry": format_amount(row.carry),
                "default_action": row.default_action,
                "dispatch_digest": row.dispatch_digest,
                "frozen_account": row.frozen_account,
                "frozen_slice": format_amount(row.frozen_slice),
                "funded_epoch": format_index(row.funded_epoch),
                "hold_account": row.hold_account,
                "hold_id": row.hold_id,
                "lien_account": row.lien_account,
                "lien_booked": format_amount(row.lien_booked),
                "lien_ref": format_index(row.lien_ref),
                "limit_epoch": format_index(row.limit_epoch),
                "open_claims": open_claims_wire(row.open_claims),
                "opened_epoch": format_index(row.opened_epoch),
                "payee_account": row.payee_account,
                "payer_account": row.payer_account,
                "principal": format_amount(row.principal),
                "ref_epoch": format_index(row.ref_epoch),
                "reference": format_amount(row.reference),
                "slice_id": row.slice_id,
                "status": row.status,
                "term_cid": row.term_cid,
            }
            for row in journal.holds()
        ]
    }


def _bonds(journal: Journal) -> dict[str, Any]:
    return {
        "bonds": [
            {
                "bond_account": row.bond_account,
                "cap_amount": format_amount(row.cap_amount),
                "claimant_account": row.claimant_account,
                "free_booked": format_amount(row.free_booked),
                "free_ref": format_index(row.free_ref),
                "freeze_decision": row.freeze_decision,
                "freeze_epoch": None if row.freeze_epoch is None else format_index(row.freeze_epoch),
                "frozen_account": row.frozen_account,
                "frozen_booked": format_amount(row.frozen_booked),
                "frozen_ref": format_index(row.frozen_ref),
                "loss_unit": format_amount(row.loss_unit),
                "response_window": format_index(row.response_window),
                "slashed_findings": format_index(row.slashed_findings),
                "terms_digest": row.terms_digest,
            }
            for row in journal.bonds()
        ]
    }


def _budgets(journal: Journal) -> dict[str, Any]:
    return {
        "budgets": [
            {
                "asset_id": row.asset_id,
                "authority_id": row.authority_id,
                "cap": format_amount(row.cap),
                "carry": format_amount(row.carry),
                "fees": format_amount(row.fees),
                "held": format_amount(row.held),
                "in_flight": format_amount(row.in_flight),
                "settled": format_amount(row.settled),
                "spent": format_amount(row.spent),
            }
            for row in journal.budgets()
        ]
    }


def _policies(journal: Journal) -> dict[str, Any]:
    return {
        "policies": [
            {
                "account_id": row.account_id,
                "active_policy_root": row.active_policy_root,
                "checkpoint_digest": row.checkpoint_digest,
                "keyset_commitment": row.keyset_commitment,
                "policy_epoch": format_index(row.policy_epoch),
                "predecessor_update_digest": row.predecessor_update_digest,
                "update_digest": row.update_digest,
            }
            for row in journal.policies()
        ]
    }


def _log(journal: Journal) -> dict[str, Any]:
    return {
        "entries": [
            {
                "body_digest": row.body_digest,
                "ledger_epoch": format_index(row.ledger_epoch),
                "op": row.op,
                "payload_digest": row.payload_digest,
                "tx_id": row.tx_id,
            }
            for row in journal.operations()
        ]
    }


def substate_digests(journal: Journal) -> dict[str, str]:
    """Digest text of each sub-state. A read: it does not post or re-anchor."""
    documents = {
        "balances": _balances(journal),
        "holds": _holds(journal),
        "bonds": _bonds(journal),
        "budgets": _budgets(journal),
        "policy": _policies(journal),
        "log": _log(journal),
    }
    return {name: _hash(_TAGS[name], documents[name]) for name in _TAGS}


def state_digest(journal: Journal) -> str:
    """One digest over the sub-state digest texts. A read."""
    return _hash(_ROOT_TAG, substate_digests(journal))

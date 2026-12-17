"""Recorded Act 1 fixture data for the in-process stub node.

Numbers match ``tests/fixtures/contract/golden_numbers.json`` and ``PLAN.md``.
Digests are fixed, deterministic ``s512:<128 hex>`` fixture constants so this
module performs no hashing and imports nothing from ``protocol/``.
"""

from __future__ import annotations

from typing import Any


def fixture_digest(seed: int) -> str:
    """Deterministic valid ``s512:`` fixture digest for recorded stub responses."""
    return "s512:" + f"{seed % 256:02x}" * 64


FIXTURE_ASSET_ID = "knc:fixture:wwaa-poc"
FIXTURE_ASSET_EXPONENT = 6

ACT1_SAM_ACCOUNT = "acct-sam"
ACT1_ALEX_ACCOUNT = "acct-alex"
ACT1_NODE_ID = "sam-node"
ACT1_OWNER_CONSOLE_BASE = "http://owner.localhost:8088"

ACT1_OPENAPI_DIGEST = fixture_digest(0x01)
ACT1_POLICY_DIGEST = fixture_digest(0x02)
ACT1_APP_SCHEMA_CID = fixture_digest(0x10)
ACT1_TERM_CID = fixture_digest(0x20)
ACT1_RELEASE_RULE_PRIMARY = fixture_digest(0x21)
ACT1_RELEASE_RULE_SECONDARY = fixture_digest(0x22)
ACT1_COMPLETION_PREDICATE = fixture_digest(0x23)
ACT1_DISPUTE_POLICY = fixture_digest(0x24)
ACT1_BOND_REF = fixture_digest(0x25)
ACT1_OFFER_EPISODE_DIGEST = fixture_digest(0x30)
ACT1_QUOTE_EPISODE_DIGEST = fixture_digest(0x31)
ACT1_SEALED_EPISODE_DIGEST = fixture_digest(0x32)
ACT1_MANDATE_APPROVAL_DIGEST = fixture_digest(0x40)
ACT1_BOM_DIGEST = fixture_digest(0x50)
ACT1_RECEIPT_DIGEST = fixture_digest(0x60)
ACT1_ALLOCATION_DIGEST = fixture_digest(0x61)
ACT1_FINALITY_BASIS = fixture_digest(0x62)
ACT1_OBSERVER_POLICY_DIGEST = fixture_digest(0x63)
ACT1_EVIDENCE_GRAPH_ROOT = fixture_digest(0x64)

ACT1_SEALED_ID = "sealed-act1-door"
ACT1_HOLD_PRIMARY_ID = "hold-act1-primary"
ACT1_HOLD_SECONDARY_ID = "hold-act1-secondary"

# Exact Act 1 golden numbers (micro-units, exponent 6).
ACT1_MANDATE_LIMIT = "600000000"
ACT1_PRIMARY_PRINCIPAL = "400000000"
ACT1_PRIMARY_CARRY = "313278"
ACT1_PRIMARY_LOCKED = "400313278"
ACT1_PRIMARY_DEMURRAGE = "134292"
ACT1_PRIMARY_REBATE = "178986"

ACT1_SECONDARY_PRINCIPAL = "100000000"
ACT1_SECONDARY_CARRY = "78320"
ACT1_SECONDARY_LOCKED = "100078320"
ACT1_SECONDARY_DEMURRAGE = "44762"
ACT1_SECONDARY_RETURNED = "100033558"

ACT1_TOTAL_LOCKED = "500391598"
ACT1_REMAINING_WHILE_LOCKED = "99608402"
ACT1_PAYER_NET_COST = "400179054"
ACT1_REMAINING_AFTER_SETTLE = "199820946"
ACT1_INITIAL_SPENDABLE = "1000000000"
ACT1_SPENDABLE_WHILE_LOCKED = "499608402"
ACT1_SPENDABLE_AFTER_SETTLE = "599820946"

ACT1_DEFAULT_APP_TERMS: dict[str, Any] = {
    "app_schema_cid": ACT1_APP_SCHEMA_CID,
    "body": {
        "listing_id": "listing-alex-flat-1",
        "title": "Sunlit Canal Flat — Central District",
        "region_coarse": "metro:central",
        "nights": 3,
        "waiver_applied": False,
    },
}

ACT1_DEFAULT_PROTOCOL_TERMS: dict[str, Any] = {
    "asset_id": FIXTURE_ASSET_ID,
    "exponent": FIXTURE_ASSET_EXPONENT,
    "price": ACT1_PRIMARY_PRINCIPAL,
    "fees": [],
    "holds": [
        {
            "hold_id": ACT1_HOLD_PRIMARY_ID,
            "amount": ACT1_PRIMARY_PRINCIPAL,
            "release_rule_digest": ACT1_RELEASE_RULE_PRIMARY,
            "max_hold_epochs": "168",
        },
        {
            "hold_id": ACT1_HOLD_SECONDARY_ID,
            "amount": ACT1_SECONDARY_PRINCIPAL,
            "release_rule_digest": ACT1_RELEASE_RULE_SECONDARY,
            "max_hold_epochs": "168",
        },
    ],
    "completion_predicate_digest": ACT1_COMPLETION_PREDICATE,
    "dispute_policy_digest": ACT1_DISPUTE_POLICY,
    "rights_dependencies": [],
    "observation_slots": ["openstay:checkout_v1"],
    "bond_ref": ACT1_BOND_REF,
}

ACT1_HOLD_PREVIEWS: list[dict[str, Any]] = [
    {
        "hold_id": ACT1_HOLD_PRIMARY_ID,
        "principal_amount": ACT1_PRIMARY_PRINCIPAL,
        "carry_amount": ACT1_PRIMARY_CARRY,
        "locked_amount": ACT1_PRIMARY_LOCKED,
        "max_hold_epochs": "168",
    },
    {
        "hold_id": ACT1_HOLD_SECONDARY_ID,
        "principal_amount": ACT1_SECONDARY_PRINCIPAL,
        "carry_amount": ACT1_SECONDARY_CARRY,
        "locked_amount": ACT1_SECONDARY_LOCKED,
        "max_hold_epochs": "168",
    },
]

ACT1_SEALED_PLAINTEXT: dict[str, Any] = {
    "access_code": "482910",
    "code_kind": "static_not_person_bound",
    "note": "Check-in keypad entry code",
}


def act1_mandate_summary() -> dict[str, Any]:
    """Return the recorded Act 1 root mandate M1 for Sam."""
    return {
        "mandate_id": "mandate-act1-sam",
        "principal_id": ACT1_SAM_ACCOUNT,
        "delegate_id": "delegate-sam",
        "policy_digest": ACT1_POLICY_DIGEST,
        "allowed_actions": ["DISCOVER", "QUOTE_ACCEPT", "PAY_HOLD", "OBSERVE"],
        "recipient_rules": [ACT1_ALEX_ACCOUNT],
        "purpose_rules": [
            "openstay:discover",
            "openstay:quote",
            "openstay:book",
            "openstay:checkout",
        ],
        "data_scope": ["openstay:region_coarse", "openstay:terms_summary"],
        "per_asset_limits": [
            {"asset_id": FIXTURE_ASSET_ID, "max_amount": ACT1_MANDATE_LIMIT},
        ],
        "fee_limits": [
            {"asset_id": FIXTURE_ASSET_ID, "max_amount": "10000000"},
        ],
        "budget_authority_id": "budget-act1",
        "expires_at": "168",
        "depth_remaining": "1",
        "parent_mandate_digest": None,
    }


def act1_bom_manifest() -> dict[str, Any]:
    """Return the recorded Act 1 booking decision SPINE-BOM manifest."""
    return {
        "bom_revision_digest": ACT1_BOM_DIGEST,
        "tenant": ACT1_SAM_ACCOUNT,
        "bom_id": "bom-act1-booking",
        "bom_revision": "1",
        "supersedes_manifest_digest": None,
        "artifact": {
            "kind": "ANSWER",
            "object_id": "booking-decision-act1",
            "revision_id": "rev-act1-1",
            "digest": ACT1_TERM_CID,
        },
        "observer_policy_digest": ACT1_OBSERVER_POLICY_DIGEST,
        "evidence_graph_root": ACT1_EVIDENCE_GRAPH_ROOT,
        "evidence_as_of_position": "3",
        "evidence_at": "72",
        "limits": {
            "max_depth": "4",
            "max_nodes": "32",
            "max_edges": "64",
            "cycle_rule": "REJECT",
        },
        "dependencies": [
            {
                "ordinal": "0",
                "ref": {
                    "issuer": ACT1_ALEX_ACCOUNT,
                    "revision_id": "ep-offer-1",
                    "digest": ACT1_OFFER_EPISODE_DIGEST,
                },
                "edge_type": "DERIVED_FROM",
                "materiality": "ESSENTIAL",
                "rights": {
                    "grant_digest": None,
                    "license_digest": None,
                    "actions": ["DISCOVER"],
                },
                "royalty": {"royalty_policy_digest": None, "obligation_id": None},
            },
            {
                "ordinal": "1",
                "ref": {
                    "issuer": ACT1_ALEX_ACCOUNT,
                    "revision_id": "ep-quote-1",
                    "digest": ACT1_QUOTE_EPISODE_DIGEST,
                },
                "edge_type": "SUPPORTS",
                "materiality": "ESSENTIAL",
                "rights": {
                    "grant_digest": None,
                    "license_digest": None,
                    "actions": ["QUOTE_ACCEPT", "PAY_HOLD"],
                },
                "royalty": {"royalty_policy_digest": None, "obligation_id": None},
            },
        ],
        "unknown_dependencies": [],
        "revoked_dependencies": [],
        "completeness_label": "COMPLETE_FOR_DECLARED_CLOSURE",
        "royalty_policy_digest": None,
        "use_receipt_digests": [],
    }


__all__ = [
    "ACT1_ALEX_ACCOUNT",
    "ACT1_ALLOCATION_DIGEST",
    "ACT1_APP_SCHEMA_CID",
    "ACT1_BOM_DIGEST",
    "ACT1_BOND_REF",
    "ACT1_COMPLETION_PREDICATE",
    "ACT1_DEFAULT_APP_TERMS",
    "ACT1_DEFAULT_PROTOCOL_TERMS",
    "ACT1_DISPUTE_POLICY",
    "ACT1_FINALITY_BASIS",
    "ACT1_HOLD_PREVIEWS",
    "ACT1_HOLD_PRIMARY_ID",
    "ACT1_HOLD_SECONDARY_ID",
    "ACT1_INITIAL_SPENDABLE",
    "ACT1_MANDATE_APPROVAL_DIGEST",
    "ACT1_MANDATE_LIMIT",
    "ACT1_NODE_ID",
    "ACT1_OFFER_EPISODE_DIGEST",
    "ACT1_OPENAPI_DIGEST",
    "ACT1_OWNER_CONSOLE_BASE",
    "ACT1_PAYER_NET_COST",
    "ACT1_POLICY_DIGEST",
    "ACT1_PRIMARY_CARRY",
    "ACT1_PRIMARY_DEMURRAGE",
    "ACT1_PRIMARY_LOCKED",
    "ACT1_PRIMARY_PRINCIPAL",
    "ACT1_PRIMARY_REBATE",
    "ACT1_QUOTE_EPISODE_DIGEST",
    "ACT1_RECEIPT_DIGEST",
    "ACT1_RELEASE_RULE_PRIMARY",
    "ACT1_RELEASE_RULE_SECONDARY",
    "ACT1_REMAINING_AFTER_SETTLE",
    "ACT1_REMAINING_WHILE_LOCKED",
    "ACT1_SAM_ACCOUNT",
    "ACT1_SEALED_EPISODE_DIGEST",
    "ACT1_SEALED_ID",
    "ACT1_SEALED_PLAINTEXT",
    "ACT1_SECONDARY_CARRY",
    "ACT1_SECONDARY_DEMURRAGE",
    "ACT1_SECONDARY_LOCKED",
    "ACT1_SECONDARY_PRINCIPAL",
    "ACT1_SECONDARY_RETURNED",
    "ACT1_SPENDABLE_AFTER_SETTLE",
    "ACT1_SPENDABLE_WHILE_LOCKED",
    "ACT1_TERM_CID",
    "ACT1_TOTAL_LOCKED",
    "FIXTURE_ASSET_EXPONENT",
    "FIXTURE_ASSET_ID",
    "act1_bom_manifest",
    "act1_mandate_summary",
    "fixture_digest",
]

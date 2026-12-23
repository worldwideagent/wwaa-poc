"""Recorded Act 1 fixture data for the in-process stub node.

Numbers match ``tests/fixtures/contract/golden_numbers.json`` and ``PLAN.md``.
Digests are fixed, deterministic ``s512:<128 hex>`` fixture constants so this
module performs no hashing and imports nothing from ``protocol/``.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


def fixture_digest(seed: int) -> str:
    """Deterministic valid ``s512:`` fixture digest for recorded stub responses."""
    return "s512:" + f"{seed % 256:02x}" * 64


FIXTURE_ASSET_ID = "knc:fixture:wwaa-poc"
FIXTURE_ASSET_EXPONENT = 6
ASSET_DISPLAY_LABELS: dict[str, str] = {
    FIXTURE_ASSET_ID: "KNC",
}


def format_stub_display(amount_str: str, asset_id: str = FIXTURE_ASSET_ID) -> str:
    """Format an exact micro-unit integer string as '<whole>.<6 digits> <LABEL>' (ruling 17).

    Used only by the recorded stub node fixtures; real nodes must call
    ``wwaa_core.canonical.format_display(amount, asset_id)``.
    """
    label = ASSET_DISPLAY_LABELS.get(asset_id)
    if label is None:
        prefix = asset_id.split(":", 1)[0].upper()
        label = prefix if prefix and prefix[0].isalpha() else "UNIT"
    padded = amount_str.rjust(FIXTURE_ASSET_EXPONENT + 1, "0")
    whole = padded[:-FIXTURE_ASSET_EXPONENT]
    frac = padded[-FIXTURE_ASSET_EXPONENT:]
    return f"{whole}.{frac} {label}"


def pinned_protocol_terms_view(protocol_terms: dict[str, Any]) -> dict[str, Any]:
    """Attach required ``<f>_display`` twins to a protocol_terms dict for responses."""
    asset_id = protocol_terms["asset_id"]
    out: dict[str, Any] = {
        "asset_id": asset_id,
        "exponent": protocol_terms["exponent"],
        "price": protocol_terms["price"],
        "price_display": format_stub_display(protocol_terms["price"], asset_id),
        "fees": [
            {
                **fee,
                "amount_display": format_stub_display(fee["amount"], asset_id),
            }
            for fee in protocol_terms.get("fees", [])
        ],
        "holds": [_hold_line_view(hold, asset_id) for hold in protocol_terms.get("holds", [])],
        "completion_predicate_digest": protocol_terms["completion_predicate_digest"],
        "dispute_policy_digest": protocol_terms["dispute_policy_digest"],
        "rights_dependencies": [
            {
                **dep,
                "fee_display": format_stub_display(dep["fee"], asset_id),
            }
            for dep in protocol_terms.get("rights_dependencies", [])
        ],
        "observation_slots": list(protocol_terms.get("observation_slots", [])),
        "bond_ref": protocol_terms.get("bond_ref"),
    }
    return out

def _hold_line_view(hold: dict[str, Any], asset_id: str) -> dict[str, Any]:
    """Response view of one hold line. Absent close fields stay absent."""
    view = {
        "hold_id": hold["hold_id"],
        "amount": hold["amount"],
        "amount_display": format_stub_display(hold["amount"], asset_id),
        "release_rule_digest": hold["release_rule_digest"],
        "max_hold_epochs": hold["max_hold_epochs"],
    }
    for key in ("default_action", "claim_window_epochs", "settle_slot"):
        if hold.get(key) is not None:
            view[key] = hold[key]
    return view


# Frozen genesis owner accounts (RULINGS.md). Fresh mode uses these.
# Legacy recordings keep the acct-* ids below so existing app tests still run.
FRESH_DIRECTORY: tuple[tuple[str, str], ...] = (
    ("sam", "sam-node"),
    ("alex", "alex-node"),
    ("maya", "maya-node"),
)
FRESH_ACCOUNT_BY_PERSONA: dict[str, tuple[str, str]] = {
    "payer": ("sam", "sam-node"),
    "provider": ("alex", "alex-node"),
    "publisher": ("maya", "maya-node"),
}

ACT1_SAM_ACCOUNT = "acct-sam"
ACT1_ALEX_ACCOUNT = "acct-alex"
ACT1_MAYA_ACCOUNT = "acct-maya"
ACT1_NODE_ID = "sam-node"
ACT1_ALEX_NODE_ID = "alex-node"
ACT1_MAYA_NODE_ID = "maya-node"


def account_directory(fresh: bool) -> tuple[tuple[str, str], ...]:
    """Genesis owner accounts that have a node, including the caller."""
    if fresh:
        return FRESH_DIRECTORY
    return (
        (ACT1_SAM_ACCOUNT, ACT1_NODE_ID),
        (ACT1_ALEX_ACCOUNT, ACT1_ALEX_NODE_ID),
        (ACT1_MAYA_ACCOUNT, ACT1_MAYA_NODE_ID),
    )
ACT1_OWNER_CONSOLE_BASE = "http://owner.localhost:8088"

ACT1_OPENAPI_DIGEST = fixture_digest(0x01)
ACT1_POLICY_DIGEST = fixture_digest(0x02)
ACT1_MANDATE_DIGEST = fixture_digest(0x03)
ACT1_PROVIDER_MANDATE_DIGEST = fixture_digest(0x04)
ACT1_PUBLISHER_MANDATE_DIGEST = fixture_digest(0x05)
ACT1_QUOTE_REQUEST_EPISODE_DIGEST = fixture_digest(0x06)
ACT1_SEALED_REQUEST_EPISODE_DIGEST = fixture_digest(0x07)
ACT2_ROYALTY_POLICY_DIGEST = fixture_digest(0x85)
ACT2_ALLOCATION_DIGEST = fixture_digest(0x84)
ACT2_LICENSE_DIGEST = fixture_digest(0x86)
ACT2_BOM_DIGEST = fixture_digest(0x81)
ACT2_USE_RECEIPT_DIGEST = fixture_digest(0x83)
ACT2_UTILIZATION_EVENT_DIGEST = fixture_digest(0x87)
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
ACT1_OBSERVATION_REQUEST_EPISODE_DIGEST = fixture_digest(0x34)
# AllocationResponse requires a royalty_policy_digest. Act 1's BOM records none,
# so the receipt's allocation names this fixture digest and does not register a policy.
ACT1_ROYALTY_POLICY_DIGEST = fixture_digest(0x65)
ACT1_GENESIS_REVISION_DIGEST = fixture_digest(0x66)
# Sum of the two Act 1 hold-preview carries (primary 313278 + secondary 89514).
ACT1_CARRY_BUFFER_TOTAL = "402792"
# Golden act1.liens_total: primary lien 313524 + secondary lien 89595.
ACT1_SELLER_LIEN = "403119"
# Golden act2.fee. Per-use royalty shares are this fee times basis points.
ACT2_MODULE_FEE = "10000000"
# Golden act2.hold_decay. Commons demurrage is not an allocation leg.
ACT2_COMMONS_DEMURRAGE = "137650"

ACT1_SEALED_ID = "sealed-act1-door"
ACT1_HOLD_PRIMARY_ID = "hold-act1-primary"
ACT1_HOLD_SECONDARY_ID = "hold-act1-secondary"

# Exact Act 1 golden numbers (micro-units, exponent 6).
ACT1_MANDATE_LIMIT = "600000000"
ACT1_PRIMARY_PRINCIPAL = "400000000"
# Golden primary bond_release / lien_live. Not the opening lien and not the carry.
ACT1_PRIMARY_BOND_LIEN_RELEASED = "313418"
ACT1_PRIMARY_CARRY = "313278"
ACT1_PRIMARY_LOCKED = "400313278"
ACT1_PRIMARY_DEMURRAGE = "134292"
ACT1_PRIMARY_REBATE = "178986"

ACT1_SECONDARY_PRINCIPAL = "100000000"
ACT1_SECONDARY_CARRY = "89514"
ACT1_SECONDARY_LOCKED = "100089514"
ACT1_SECONDARY_DEMURRAGE = "44767"
ACT1_SECONDARY_RETURNED = "100044747"

ACT1_TOTAL_LOCKED = "500402792"
ACT1_REMAINING_WHILE_LOCKED = "99597208"
ACT1_PAYER_NET_COST = "400179059"
ACT1_REMAINING_AFTER_SETTLE = "199820941"
ACT1_INITIAL_SPENDABLE = "1000000000"
ACT1_SPENDABLE_WHILE_LOCKED = "499597208"
ACT1_SPENDABLE_AFTER_SETTLE = "599820941"
ACT1_PROVIDER_INITIAL_SPENDABLE = "500000000"
ACT1_PROVIDER_SPENDABLE_AFTER_SETTLE = "900000000"
ACT1_PROVIDER_BOND_FREE = "150000000"


@dataclass(frozen=True)
class StubPersona:
    """Named persona configuration for constructing a stub node."""

    name: str
    account_id: str
    node_id: str
    delegate_id: str
    mandate_id: str
    mandate_digest: str
    allowed_actions: tuple[str, ...]
    recipient_rules: tuple[str, ...]
    purpose_rules: tuple[str, ...]
    data_scope: tuple[str, ...]
    budget_authority_id: str
    budget_limit: str
    initial_spendable: str
    bond_free: str | None = None
    per_action_limits: tuple[dict[str, str], ...] = ()


PAYER_PERSONA = StubPersona(
    name="payer",
    account_id=ACT1_SAM_ACCOUNT,
    node_id=ACT1_NODE_ID,
    delegate_id="delegate-sam",
    mandate_id="mandate-act1-sam",
    mandate_digest=ACT1_MANDATE_DIGEST,
    allowed_actions=("DISCOVER", "QUOTE_ACCEPT", "PAY_HOLD", "OBSERVE"),
    recipient_rules=(ACT1_ALEX_ACCOUNT,),
    purpose_rules=("openstay:discover", "openstay:quote", "openstay:book", "openstay:checkout"),
    data_scope=("openstay:region_coarse", "openstay:terms_summary"),
    budget_authority_id="budget-act1",
    budget_limit=ACT1_MANDATE_LIMIT,
    initial_spendable=ACT1_INITIAL_SPENDABLE,
    per_action_limits=(
        {
            "action_kind": "PAY_HOLD",
            "asset_id": FIXTURE_ASSET_ID,
            "max_amount": ACT1_MANDATE_LIMIT,
        },
    ),
)

PROVIDER_PERSONA = StubPersona(
    name="provider",
    account_id=ACT1_ALEX_ACCOUNT,
    node_id=ACT1_ALEX_NODE_ID,
    delegate_id="delegate-alex",
    mandate_id="mandate-act1-alex",
    mandate_digest=ACT1_PROVIDER_MANDATE_DIGEST,
    allowed_actions=("PUBLISH", "QUOTE_OFFER", "DELIVER_SEALED", "OBSERVE", "HOLD_RELEASE", "ATTEST"),
    recipient_rules=(ACT1_SAM_ACCOUNT,),
    purpose_rules=(
        "openstay:publish",
        "openstay:quote",
        "openstay:access",
        "openstay:checkout",
        "openstay:release",
    ),
    data_scope=("openstay:region_coarse", "openstay:terms_summary"),
    budget_authority_id="budget-act1-provider",
    budget_limit="150000000",
    initial_spendable=ACT1_PROVIDER_INITIAL_SPENDABLE,
    bond_free=ACT1_PROVIDER_BOND_FREE,
)

PUBLISHER_PERSONA = StubPersona(
    name="publisher",
    account_id=ACT1_MAYA_ACCOUNT,
    node_id=ACT1_MAYA_NODE_ID,
    delegate_id="delegate-maya",
    mandate_id="mandate-act2-maya",
    mandate_digest=ACT1_PUBLISHER_MANDATE_DIGEST,
    allowed_actions=("PUBLISH", "ATTEST", "CONSULT_EXECUTE", "OBSERVE"),
    recipient_rules=(ACT1_ALEX_ACCOUNT, ACT1_SAM_ACCOUNT),
    purpose_rules=("openstay:module", "openstay:consult", "openstay:attest"),
    data_scope=("openstay:telemetry_summary",),
    budget_authority_id="budget-act2-publisher",
    budget_limit="100000000",
    initial_spendable="100000000",
)

NAMED_PERSONAS: dict[str, StubPersona] = {
    "payer": PAYER_PERSONA,
    "provider": PROVIDER_PERSONA,
    "publisher": PUBLISHER_PERSONA,
}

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
            "claim_window_epochs": "24",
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
        "principal_amount_display": format_stub_display(ACT1_PRIMARY_PRINCIPAL),
        "carry_amount": ACT1_PRIMARY_CARRY,
        "carry_amount_display": format_stub_display(ACT1_PRIMARY_CARRY),
        "locked_amount": ACT1_PRIMARY_LOCKED,
        "locked_amount_display": format_stub_display(ACT1_PRIMARY_LOCKED),
        "max_hold_epochs": "168",
    },
    {
        "hold_id": ACT1_HOLD_SECONDARY_ID,
        "principal_amount": ACT1_SECONDARY_PRINCIPAL,
        "principal_amount_display": format_stub_display(ACT1_SECONDARY_PRINCIPAL),
        "carry_amount": ACT1_SECONDARY_CARRY,
        "carry_amount_display": format_stub_display(ACT1_SECONDARY_CARRY),
        "locked_amount": ACT1_SECONDARY_LOCKED,
        "locked_amount_display": format_stub_display(ACT1_SECONDARY_LOCKED),
        "max_hold_epochs": "168",
    },
]

ACT1_SEALED_PLAINTEXT: dict[str, Any] = {
    "access_code": "482910",
    "code_kind": "static_not_person_bound",
    "note": "Check-in keypad entry code",
}


def mandate_summary_for(persona: StubPersona) -> dict[str, Any]:
    """Return a MandateSummary dict for ``persona``."""
    return {
        "mandate_id": persona.mandate_id,
        "principal_id": persona.account_id,
        "delegate_id": persona.delegate_id,
        "policy_digest": ACT1_POLICY_DIGEST,
        "allowed_actions": list(persona.allowed_actions),
        "recipient_rules": list(persona.recipient_rules),
        "purpose_rules": list(persona.purpose_rules),
        "data_scope": list(persona.data_scope),
        "per_asset_limits": [
            {
                "asset_id": FIXTURE_ASSET_ID,
                "max_amount": persona.budget_limit,
                "max_amount_display": format_stub_display(persona.budget_limit),
            },
        ],
        "fee_limits": [
            {
                "asset_id": FIXTURE_ASSET_ID,
                "max_amount": "10000000",
                "max_amount_display": format_stub_display("10000000"),
            },
        ],
        "budget_authority_id": persona.budget_authority_id,
        "expires_at": "168",
        "depth_remaining": "1",
        "parent_mandate_digest": None,
        "mandate_digest": persona.mandate_digest,
        "per_action_limits": [
            {
                **item,
                "max_amount_display": format_stub_display(
                    item["max_amount"], item.get("asset_id", FIXTURE_ASSET_ID)
                ),
            }
            for item in persona.per_action_limits
        ],
    }


def act1_mandate_summary() -> dict[str, Any]:
    """Return the recorded Act 1 root mandate M1 for Sam."""
    return mandate_summary_for(PAYER_PERSONA)


def _per_use_fields(basis_points: str, base: str) -> dict[str, str]:
    """Share of ``base`` at ``basis_points`` per 10000, plus its display twin."""
    amount = str(int(basis_points) * int(base) // 10000)
    return {
        "per_use_amount": amount,
        "per_use_amount_display": format_stub_display(amount),
    }


def act1_pinned_aggregates(asset_id: str = FIXTURE_ASSET_ID) -> dict[str, str]:
    """Return the Act 1 carry total, seller lien, and refundable principal."""
    carry = str(int(ACT1_PRIMARY_CARRY) + int(ACT1_SECONDARY_CARRY))
    if carry != ACT1_CARRY_BUFFER_TOTAL:
        raise ValueError("Act 1 carry buffer total drifted from the preview carries")
    return {
        "carry_buffer_total": ACT1_CARRY_BUFFER_TOTAL,
        "carry_buffer_total_display": format_stub_display(ACT1_CARRY_BUFFER_TOTAL, asset_id),
        "seller_lien": ACT1_SELLER_LIEN,
        "seller_lien_display": format_stub_display(ACT1_SELLER_LIEN, asset_id),
        "refundable_hold_principal": ACT1_SECONDARY_PRINCIPAL,
        "refundable_hold_principal_display": format_stub_display(ACT1_SECONDARY_PRINCIPAL, asset_id),
    }


def act2_royalty_policy() -> dict[str, Any]:
    """Return the recorded Act 2 signed royalty policy (70/28/2 and 60/40 weights)."""
    pool_share = _per_use_fields("2800", ACT2_MODULE_FEE)
    return {
        "royalty_policy_digest": ACT2_ROYALTY_POLICY_DIGEST,
        "bom_revision_digest": ACT2_BOM_DIGEST,
        "license_digest": ACT2_LICENSE_DIGEST,
        "asset_id": FIXTURE_ASSET_ID,
        "exponent": FIXTURE_ASSET_EXPONENT,
        "fee_split": [
            {
                "payee_account_id": ACT1_MAYA_ACCOUNT,
                "basis_points": "7000",
                "role_label": "poc:publisher",
                **_per_use_fields("7000", ACT2_MODULE_FEE),
            },
            {
                "payee_account_id": "acct-upstream-pool",
                "basis_points": "2800",
                "role_label": "poc:upstream_pool",
                **pool_share,
            },
            {
                "payee_account_id": "commons:reserve",
                "basis_points": "200",
                "role_label": "poc:commons",
                **_per_use_fields("200", ACT2_MODULE_FEE),
            },
        ],
        "pool_account_id": "acct-upstream-pool",
        "pool_split": [
            {
                "payee_account_id": "acct-upstream-1",
                "basis_points": "6000",
                "role_label": "poc:upstream_primary",
                **_per_use_fields("6000", pool_share["per_use_amount"]),
            },
            {
                "payee_account_id": "acct-upstream-2",
                "basis_points": "4000",
                "role_label": "poc:upstream_secondary",
                **_per_use_fields("4000", pool_share["per_use_amount"]),
            },
        ],
        "cascade": "NONE",
    }


def act1_allocation() -> dict[str, Any]:
    """Return the allocation named by the Act 1 receipt.

    Legs use only the existing Act 1 integers and sum to ``ACT1_TOTAL_LOCKED``.
    """
    legs = [
        {
            "payee_account_id": ACT1_ALEX_ACCOUNT,
            "amount": ACT1_PRIMARY_PRINCIPAL,
            "amount_display": format_stub_display(ACT1_PRIMARY_PRINCIPAL),
            "role_label": "poc:payee",
        },
        {
            "payee_account_id": "commons:reserve",
            "amount": ACT1_PRIMARY_DEMURRAGE,
            "amount_display": format_stub_display(ACT1_PRIMARY_DEMURRAGE),
            "role_label": "poc:commons",
        },
        {
            "payee_account_id": "commons:reserve",
            "amount": ACT1_SECONDARY_DEMURRAGE,
            "amount_display": format_stub_display(ACT1_SECONDARY_DEMURRAGE),
            "role_label": "poc:commons_secondary",
        },
        {
            "payee_account_id": ACT1_SAM_ACCOUNT,
            "amount": ACT1_PRIMARY_REBATE,
            "amount_display": format_stub_display(ACT1_PRIMARY_REBATE),
            "role_label": "poc:rebate",
        },
        {
            "payee_account_id": ACT1_SAM_ACCOUNT,
            "amount": ACT1_SECONDARY_RETURNED,
            "amount_display": format_stub_display(ACT1_SECONDARY_RETURNED),
            "role_label": "poc:returned",
        },
    ]
    leg_total = 0
    for leg in legs:
        leg_total += int(leg["amount"])
    if str(leg_total) != ACT1_TOTAL_LOCKED:
        raise ValueError("Act 1 allocation legs must sum to ACT1_TOTAL_LOCKED")
    return {
        "allocation_digest": ACT1_ALLOCATION_DIGEST,
        "royalty_policy_digest": ACT1_ROYALTY_POLICY_DIGEST,
        "bom_revision_digest": ACT1_BOM_DIGEST,
        "use_receipt_digest": ACT1_RECEIPT_DIGEST,
        "term_cid": ACT1_TERM_CID,
        "checkpoint_seq": "2",
        "asset_id": FIXTURE_ASSET_ID,
        "exponent": FIXTURE_ASSET_EXPONENT,
        "gross_amount": ACT1_TOTAL_LOCKED,
        "gross_amount_display": format_stub_display(ACT1_TOTAL_LOCKED),
        "legs": legs,
        "finalized": True,
    }


def act2_allocation() -> dict[str, Any]:
    """Return the recorded Act 2 finalised ledger allocation legs (golden numbers)."""
    return {
        "allocation_digest": ACT2_ALLOCATION_DIGEST,
        "royalty_policy_digest": ACT2_ROYALTY_POLICY_DIGEST,
        "bom_revision_digest": ACT2_BOM_DIGEST,
        "use_receipt_digest": ACT2_USE_RECEIPT_DIGEST,
        "utilization_event_digest": ACT2_UTILIZATION_EVENT_DIGEST,
        "term_cid": ACT1_TERM_CID,
        "checkpoint_seq": "4",
        "asset_id": FIXTURE_ASSET_ID,
        "exponent": FIXTURE_ASSET_EXPONENT,
        "gross_amount": "10000000",
        "gross_amount_display": format_stub_display("10000000"),
        "legs": [
            {
                "payee_account_id": ACT1_MAYA_ACCOUNT,
                "amount": "7000000",
                "amount_display": format_stub_display("7000000"),
                "basis_points": "7000",
                "role_label": "poc:publisher",
            },
            {
                "payee_account_id": "acct-upstream-1",
                "amount": "1680000",
                "amount_display": format_stub_display("1680000"),
                "basis_points": "1680",
                "role_label": "poc:upstream_primary",
            },
            {
                "payee_account_id": "acct-upstream-2",
                "amount": "1120000",
                "amount_display": format_stub_display("1120000"),
                "basis_points": "1120",
                "role_label": "poc:upstream_secondary",
            },
            {
                "payee_account_id": "commons:reserve",
                "amount": "62350",
                "amount_display": format_stub_display("62350"),
                "basis_points": "200",
                "role_label": "poc:commons",
            },
        ],
        "finalized": True,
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
    "ACT1_ALEX_NODE_ID",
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
    "ACT1_MANDATE_DIGEST",
    "ACT1_MANDATE_LIMIT",
    "ACT1_MAYA_ACCOUNT",
    "ACT1_MAYA_NODE_ID",
    "ACT1_NODE_ID",
    "ACT1_OBSERVATION_REQUEST_EPISODE_DIGEST",
    "ACT1_OFFER_EPISODE_DIGEST",
    "ACT1_OPENAPI_DIGEST",
    "ACT1_OWNER_CONSOLE_BASE",
    "ACT1_PAYER_NET_COST",
    "ACT1_POLICY_DIGEST",
    "ACT1_PRIMARY_BOND_LIEN_RELEASED",
    "ACT1_PRIMARY_CARRY",
    "ACT1_PRIMARY_DEMURRAGE",
    "ACT1_PRIMARY_LOCKED",
    "ACT1_PRIMARY_PRINCIPAL",
    "ACT1_PRIMARY_REBATE",
    "ACT1_PROVIDER_BOND_FREE",
    "ACT1_PROVIDER_INITIAL_SPENDABLE",
    "ACT1_PROVIDER_MANDATE_DIGEST",
    "ACT1_PROVIDER_SPENDABLE_AFTER_SETTLE",
    "ACT1_PUBLISHER_MANDATE_DIGEST",
    "ACT1_QUOTE_EPISODE_DIGEST",
    "ACT1_QUOTE_REQUEST_EPISODE_DIGEST",
    "ACT1_RECEIPT_DIGEST",
    "ACT1_RELEASE_RULE_PRIMARY",
    "ACT1_RELEASE_RULE_SECONDARY",
    "ACT1_REMAINING_AFTER_SETTLE",
    "ACT1_REMAINING_WHILE_LOCKED",
    "ACT1_ROYALTY_POLICY_DIGEST",
    "ACT1_SAM_ACCOUNT",
    "ACT1_SEALED_EPISODE_DIGEST",
    "ACT1_SEALED_ID",
    "ACT1_SEALED_PLAINTEXT",
    "ACT1_SEALED_REQUEST_EPISODE_DIGEST",
    "ACT1_SECONDARY_CARRY",
    "ACT1_SECONDARY_DEMURRAGE",
    "ACT1_SECONDARY_LOCKED",
    "ACT1_SECONDARY_PRINCIPAL",
    "ACT1_SECONDARY_RETURNED",
    "ACT1_SPENDABLE_AFTER_SETTLE",
    "ACT1_SPENDABLE_WHILE_LOCKED",
    "ACT1_TERM_CID",
    "ACT1_TOTAL_LOCKED",
    "ACT2_ALLOCATION_DIGEST",
    "ACT2_BOM_DIGEST",
    "ACT2_LICENSE_DIGEST",
    "ACT2_ROYALTY_POLICY_DIGEST",
    "ACT2_USE_RECEIPT_DIGEST",
    "ACT2_UTILIZATION_EVENT_DIGEST",
    "FIXTURE_ASSET_EXPONENT",
    "FIXTURE_ASSET_ID",
    "NAMED_PERSONAS",
    "PAYER_PERSONA",
    "PROVIDER_PERSONA",
    "PUBLISHER_PERSONA",
    "StubPersona",
    "act1_allocation",
    "act1_bom_manifest",
    "act1_mandate_summary",
    "act2_allocation",
    "act2_royalty_policy",
    "fixture_digest",
    "mandate_summary_for",
]

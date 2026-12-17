"""Typed data-port models shaped after Local Agent API v1 (Appendix A, Reference C3).

All monetary values are represented as base-10 integer strings in micro-units
(exponent 6; `knc:fixture:wwaa-poc`) and never support numeric arithmetic.
All outbound draft models are explicitly unsigned: signing happens only inside
`maya-signer` after `maya-node`'s broker returns ALLOW (draft WWAA v5.3 p.366).
"""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

ASSET_ID = "knc:fixture:wwaa-poc"
ASSET_EXPONENT = 6

Decision = Literal["ALLOW", "DENY", "INDETERMINATE"]
SubState = Literal["NEEDS_APPROVAL", "PENDING", "STALE"]
OperationStage = Literal[
    "DRAFT",
    "ELIGIBLE",
    "RESERVED",
    "DISPATCHED",
    "UNKNOWN",
    "CONFIRMED",
    "SETTLED",
    "DENIED",
    "EXPIRED",
]
CompletenessLabel = Literal[
    "COMPLETE_FOR_DECLARED_CLOSURE",
    "TRUNCATED",
    "MISSING_WITNESS",
    "UNKNOWN_SOURCE",
]
RightsRule = Literal["ALLOW", "DENY"]


class MoneyAmount(BaseModel):
    """Node-supplied monetary figure in micro-units (string only; no arithmetic)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    asset_id: str = ASSET_ID
    exponent: int = ASSET_EXPONENT
    amount: str

    @field_validator("amount")
    @classmethod
    def _validate_integer_string(cls, value: str) -> str:
        raw = value.strip()
        check = raw[1:] if raw.startswith(("-", "+")) else raw
        if not check or not check.isascii() or not check.isdigit():
            raise ValueError(f"MoneyAmount.amount must be a base-10 integer string, got {value!r}")
        return raw


class PrincipalState(BaseModel):
    """Summary of the owner's runtime returned by `GET /agent/v1/principal`."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    account_id: str
    display_name: str
    policy_epoch: int
    watermark: int
    capabilities: tuple[str, ...] = ("read", "draft")
    connection_mode: Literal["fixture_demo", "node_sdk"] = "fixture_demo"


class BalanceEntry(BaseModel):
    """Account balance row returned by `GET /agent/v1/balances`."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    kind: str
    booked: MoneyAmount
    ref_epoch: int
    live: MoneyAmount


class LicenceTerms(BaseModel):
    """WWAP-RIGHTS permissions declared for the published module (draft WWAA v5.3 p.107)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    consult_execute: RightsRule = "ALLOW"
    ai_training: RightsRule = "DENY"
    redistribute: RightsRule = "DENY"


class BomContributor(BaseModel):
    """One upstream contributor declared in the module's SPINE-BOM (draft WWAA v5.3 p.224)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    ordinal: int
    contributor_id: str
    display_name: str
    revision_id: str
    digest: str
    edge_type: str = "DERIVED_FROM"
    materiality: str = "essential"
    pool_share_bp: str = Field(description="Basis-point share of the upstream pool, as string")
    per_use_share: MoneyAmount | None = Field(
        default=None,
        description="Node-reported per-consultation share from the royalty policy (never computed here)",
    )


class BomLimits(BaseModel):
    """Declared closure limits of a SPINE-BOM manifest (Appendix L.7)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    max_depth: int = 1
    max_nodes: int = 2
    max_edges: int = 2
    cycle_rule: str = "REJECT"


class BomView(BaseModel):
    """SPINE-BOM read model returned by `GET /agent/v1/spine/boms/{digest}`."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    bom_id: str
    bom_revision: int
    bom_revision_digest: str | None = None
    manifest_digest: str | None = None
    royalty_policy_digest: str | None = None
    completeness_label: CompletenessLabel = "COMPLETE_FOR_DECLARED_CLOSURE"
    limits: BomLimits = Field(default_factory=BomLimits)
    contributors: tuple[BomContributor, ...]
    unknown_dependencies: tuple[str, ...] = ()
    revoked_dependencies: tuple[str, ...] = ()
    publisher_share_bp: str = "7000"
    upstream_pool_share_bp: str = "2800"
    commons_share_bp: str = "200"
    cascade: str = "NONE"


class UnsignedBomDraft(BaseModel):
    """Unsigned SPINE-BOM draft submitted to `POST /agent/v1/spine/bom-drafts`."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    bom_schema: str = "spine.bom/1"
    bom_id: str
    bom_revision: int
    artifact_kind: Literal["PROCEDURE"] = "PROCEDURE"
    module_address: str
    module_title: str
    predicate_version: str
    limits: BomLimits
    contributors: tuple[BomContributor, ...]
    completeness_label: CompletenessLabel = "COMPLETE_FOR_DECLARED_CLOSURE"
    publisher_share_bp: str = "7000"
    upstream_pool_share_bp: str = "2800"
    commons_share_bp: str = "200"
    cascade: str = "NONE"


class BomDraftReceipt(BaseModel):
    """Node response to `POST /agent/v1/spine/bom-drafts`."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    bom_revision_digest: str
    manifest_digest: str
    royalty_policy_digest: str
    completeness_label: CompletenessLabel


class UnsignedTermsDraft(BaseModel):
    """Unsigned terms draft submitted to `POST /agent/v1/terms-drafts` (Review S S-04)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    protocol_terms: dict[str, Any]
    app_schema_cid: str
    app_terms: dict[str, Any]


class TermsDraftReceipt(BaseModel):
    """Node response to `POST /agent/v1/terms-drafts`."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    term_cid: str
    all_in_total: MoneyAmount


class UnsignedDraftIntent(BaseModel):
    """Unsigned DraftIntent submitted to `POST /agent/v1/drafts` (draft WWAA v5.3 p.555).

    Carries NO signature fields; the node broker evaluates and forwards canonical
    bytes to `maya-signer` only on ALLOW.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    suggested_action: Literal["OFFER_PUBLISH", "RESULT_SUBMIT"]
    purpose: str
    data_scope: tuple[str, ...]
    term_cid: str | None = None
    in_reply_to: str | None = None
    bom_revision_digest: str | None = None
    app_terms: dict[str, Any] = Field(default_factory=dict)


class DraftSubmissionResult(BaseModel):
    """Broker evaluation result returned by `POST /agent/v1/drafts`."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    operation_id: str
    decision: Decision
    sub_state: SubState | None = None
    reason_codes: tuple[str, ...] = ()
    stage: OperationStage
    action_intent_digest: str
    approval_url: str | None = None
    signer_invoked: bool = False


class OperationStatus(BaseModel):
    """Operation view returned by `GET /agent/v1/operations/{id}`."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    operation_id: str
    stage: OperationStage
    decision: Decision
    term_cid: str | None = None
    receipts: tuple[str, ...] = ()


class AgentEvent(BaseModel):
    """Event item returned by `GET /agent/v1/events` (Reference C3 §2)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    seq: int
    event_id: str
    kind: str
    operation_id: str
    episode_id: str | None = None
    counterparty_authority_id: str | None = None
    counterparty_label: str = ""
    term_cid: str | None = None
    verification: str = "verified_at_border"
    deadline: str | None = None
    payload: dict[str, Any] = Field(default_factory=dict)


class EventFeedBatch(BaseModel):
    """Cursor-paginated response from `GET /agent/v1/events`."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    events: tuple[AgentEvent, ...]
    next_cursor: str


class PayoutLeg(BaseModel):
    """One settlement payout leg reported by the node receipt (never computed by app)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    account_id: str
    display_name: str
    role: str
    amount: MoneyAmount


class ConsultationUse(BaseModel):
    """A recorded consultation of Maya's verification module and its node receipt."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    use_id: str
    utilization_event_id: str
    operation_id: str
    counterparty_authority_id: str
    counterparty_label: str
    stay_ref: str
    verdict: Literal["PASS", "FAIL"]
    predicate_version: str
    invariants_summary: str
    stage: OperationStage
    block_ref: str | None = None
    receipt_digest: str | None = None
    term_cid: str | None = None
    bom_revision_digest: str | None = None
    royalty_policy_digest: str | None = None
    fee_charged: MoneyAmount
    publisher_payout: MoneyAmount
    payout_legs: tuple[PayoutLeg, ...] = ()
    note_from_counterparty: str = ""


class EarningsSummary(BaseModel):
    """Node-reported earnings and payout totals (all integer strings from node)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    spendable_live: MoneyAmount
    spendable_booked: MoneyAmount
    ref_epoch: int
    publisher_total_earned: MoneyAmount
    upstream_acoustic_paid: MoneyAmount
    upstream_hvac_paid: MoneyAmount
    commons_reserve_paid: MoneyAmount
    commons_collector_demurrage: MoneyAmount
    settled_use_count: int


class ModuleSnapshot(BaseModel):
    """Complete read view for the one-screen publisher UI, sourced from the port."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    principal: PrincipalState
    module_title: str
    module_address: str
    predicate_version: str
    consultation_fee: MoneyAmount
    licence_terms: LicenceTerms
    publication_status: Literal["UNPUBLISHED", "DRAFT", "PENDING", "PUBLISHED", "DENIED"]
    publish_operation_id: str | None = None
    publish_decision: Decision | None = None
    publish_reason_codes: tuple[str, ...] = ()
    term_cid: str | None = None
    bom: BomView
    uses: tuple[ConsultationUse, ...]
    pending_request_count: int
    earnings: EarningsSummary
    feed_cursor: str

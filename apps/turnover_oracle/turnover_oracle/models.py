"""Typed data-port models shaped after Local Agent API v1 (Appendix A, Reference C3).

All monetary values are represented as base-10 integer strings in micro-units
(exponent 6; `knc:fixture:wwaa-poc`) and never support numeric arithmetic.
All outbound draft models are explicitly unsigned: signing happens only inside
`maya-signer` after `maya-node`'s broker returns ALLOW (draft WWAA v5.3 p.366).
"""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from turnover_oracle.predicate import TurnoverInvariants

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


class NodePortError(Exception):
    """Base error surfaced by `SdkPublisherDataPort` when node communication fails."""

    def __init__(
        self,
        *,
        message: str,
        node_label: str,
        status_code: int | None = None,
        code: str = "NODE_ERROR",
        detail: str = "",
        retryable: bool = True,
    ) -> None:
        self.message = message
        self.node_label = node_label
        self.status_code = status_code
        self.code = code
        self.detail = detail
        self.retryable = retryable
        super().__init__(message)


class NodeUnreachableError(NodePortError):
    """Raised when the configured owner node cannot be reached over HTTP."""


class NodeAuthError(NodePortError):
    """Raised when the configured owner node rejects authentication (401/403)."""


def _as_epoch_str(value: int | str) -> str:
    if isinstance(value, bool):
        raise ValueError("epoch value must be an integer or base-10 integer string")
    text = str(value).strip()
    if not text or not text.isascii() or not text.isdigit():
        raise ValueError(f"epoch value must be a non-negative integer string, got {value!r}")
    return text


class MoneyAmount(BaseModel):
    """Node-supplied monetary display string and its API provenance (ruling 17, rule 15).

    Carries the verbatim `<field>_display` string written by the owner's node
    together with the Local Agent API route and RFC 6901 JSON pointer it came
    from. Never formatted, parsed, compared, or computed by application code.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    asset_id: str = ASSET_ID
    exponent: int = ASSET_EXPONENT
    amount: str
    display: str
    node_route: str
    node_pointer: str


class PrincipalState(BaseModel):
    """Summary of the owner's runtime returned by `GET /agent/v1/principal`."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    account_id: str
    display_name: str
    node_id: str = "standalone-fixture"
    node_target: str | None = None
    policy_epoch: str
    watermark: str
    capabilities: tuple[str, ...] = ("read", "draft")
    connection_mode: Literal["fixture_demo", "node_sdk"] = "fixture_demo"

    @field_validator("policy_epoch", "watermark", mode="before")
    @classmethod
    def _coerce_epoch(cls, value: int | str) -> str:
        return _as_epoch_str(value)


class BalanceEntry(BaseModel):
    """Account balance row returned by `GET /agent/v1/balances`."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    account_ref: str = "spendable:acct:maya"
    kind: str
    booked: MoneyAmount
    ref_epoch: str
    live: MoneyAmount

    @field_validator("ref_epoch", mode="before")
    @classmethod
    def _coerce_ref_epoch(cls, value: int | str) -> str:
        return _as_epoch_str(value)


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
    materiality: str = "ESSENTIAL"
    pool_share_bp: str | None = Field(
        default=None,
        description="Node-reported basis-point share of the upstream pool, if reported by node",
    )
    obligation_id: str | None = None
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
    bom_revision: str
    bom_revision_digest: str | None = None
    manifest_digest: str | None = None
    royalty_policy_digest: str | None = None
    completeness_label: CompletenessLabel = "COMPLETE_FOR_DECLARED_CLOSURE"
    limits: BomLimits = Field(default_factory=BomLimits)
    contributors: tuple[BomContributor, ...]
    unknown_dependencies: tuple[str, ...] = ()
    revoked_dependencies: tuple[str, ...] = ()
    use_receipt_digests: tuple[str, ...] = ()
    publisher_share_bp: str | None = None
    upstream_pool_share_bp: str | None = None
    commons_share_bp: str | None = None
    cascade: str | None = None

    @field_validator("bom_revision", mode="before")
    @classmethod
    def _coerce_bom_rev(cls, value: int | str) -> str:
        return _as_epoch_str(value)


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
    royalty_policy_digest: str | None = None
    completeness_label: CompletenessLabel


class UnsignedTermsDraft(BaseModel):
    """Unsigned terms draft submitted to `POST /agent/v1/terms-drafts` (Review S S-04)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    protocol_terms: dict[str, Any]
    app_schema_cid: str | None = None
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

    suggested_action: Literal["PUBLISH", "ATTEST", "OFFER_PUBLISH", "RESULT_SUBMIT"]
    purpose: str
    data_scope: tuple[str, ...]
    recipient_authority_id: str | None = None
    expires_at: str | None = None
    term_cid: str | None = None
    in_reply_to: str | None = None
    bom_revision_digest: str | None = None
    app_terms: dict[str, Any] = Field(default_factory=dict)


class DraftSubmissionResult(BaseModel):
    """Broker evaluation result returned by `POST /agent/v1/drafts`."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    operation_id: str
    original_operation_id: str | None = None
    decision: Decision
    sub_state: SubState | None = None
    reason_codes: tuple[str, ...] = ()
    stage: OperationStage
    action_intent_digest: str | None = None
    term_cid: str | None = None
    bom_revision_digest: str | None = None
    approval_url: str | None = None
    signer_invoked: bool = False


class ReceiptSummaryView(BaseModel):
    """Finalised ledger receipt summary attached to a node operation."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    receipt_digest: str
    accepted_contract_digest: str
    allocation_digest: str
    finality_basis: str
    checkpoint_seq: str | None = None
    status: Literal["ACCEPTED", "REJECTED", "UNKNOWN"]


class OperationStatus(BaseModel):
    """Operation view returned by `GET /agent/v1/operations/{id}` or `GET /agent/v1/operations`."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    operation_id: str
    proposal_id: str = ""
    original_operation_id: str | None = None
    action_kind: str = ""
    stage: OperationStage
    decision: Decision
    sub_state: SubState | None = None
    reason_codes: tuple[str, ...] = ()
    term_cid: str | None = None
    bom_revision_digest: str | None = None
    reconciled: bool = False
    signer_invoked: bool = False
    receipts: tuple[str, ...] = ()
    receipt_summaries: tuple[ReceiptSummaryView, ...] = ()


class AgentEvent(BaseModel):
    """Event item returned by `GET /agent/v1/events` (Reference C3 §2)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    seq: int
    event_id: str
    kind: str
    operation_id: str | None = None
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
    has_more: bool = False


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
    verdict: Literal["PASS", "FAIL", "UNKNOWN"]
    predicate_version: str
    invariants_summary: str
    stage: OperationStage
    decision: Decision | None = None
    sub_state: SubState | None = None
    reason_codes: tuple[str, ...] = ()
    reconciled: bool = False
    block_ref: str | None = None
    receipt_digest: str | None = None
    allocation_digest: str | None = None
    term_cid: str | None = None
    bom_revision_digest: str | None = None
    royalty_policy_digest: str | None = None
    fee_charged: MoneyAmount | None = None
    publisher_payout: MoneyAmount | None = None
    payout_legs: tuple[PayoutLeg, ...] = ()
    note_from_counterparty: str = ""


class EarningsSummary(BaseModel):
    """Node-reported earnings and payout totals (all integer strings from node)."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    spendable_live: MoneyAmount | None = None
    spendable_booked: MoneyAmount | None = None
    ref_epoch: str | None = None
    publisher_total_earned: MoneyAmount | None = None
    upstream_acoustic_paid: MoneyAmount | None = None
    upstream_hvac_paid: MoneyAmount | None = None
    commons_reserve_paid: MoneyAmount | None = None
    commons_collector_demurrage: MoneyAmount | None = None
    settled_use_count: int = 0
    balances: tuple[BalanceEntry, ...] = ()

    @field_validator("ref_epoch", mode="before")
    @classmethod
    def _coerce_optional_epoch(cls, value: int | str | None) -> str | None:
        if value is None:
            return None
        return _as_epoch_str(value)


class ModuleSnapshot(BaseModel):
    """Complete read view for the one-screen publisher UI, sourced from the port."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    principal: PrincipalState
    mandate_required: bool = False
    approval_url: str | None = None
    module_title: str
    module_address: str
    predicate_version: str
    invariants: TurnoverInvariants = Field(default_factory=TurnoverInvariants)
    consultation_fee: MoneyAmount | None = None
    licence_terms: LicenceTerms
    publication_status: Literal["UNPUBLISHED", "DRAFT", "PENDING", "PUBLISHED", "DENIED", "UNKNOWN"]
    publish_operation_id: str | None = None
    publish_decision: Decision | None = None
    publish_sub_state: SubState | None = None
    publish_reason_codes: tuple[str, ...] = ()
    spine_status: str | None = None
    term_cid: str | None = None
    bom: BomView | None = None
    uses: tuple[ConsultationUse, ...]
    operations: tuple[OperationStatus, ...] = ()
    pending_request_count: int
    earnings: EarningsSummary
    feed_cursor: str

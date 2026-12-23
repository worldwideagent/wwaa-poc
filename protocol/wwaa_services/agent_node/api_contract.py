"""Local Agent API v1 contract: the sole bridge between apps and protocol.

This module freezes the domain-agnostic ``/agent/v1`` FastAPI surface, its
strict Pydantic request/response models, its bearer-token capability guard,
and the ``NodeBackend`` protocol that the real agent node implements later.

Design lineage (for honesty and auditability):
- CLI-001 and CLI-003 (v5.6.2 folio 381): untrusted application UIs never hold keys,
  never sign, and never write directly to the ledger.
- RGT-012 (v5.6.2 folio 125): three-way gate result (``ALLOW``, ``DENY``,
  ``INDETERMINATE``); anything other than ``ALLOW`` halts execution.
- CLI-013 (v5.6.2 folio 384): pinned ``term_cid`` binds closed ``protocol_terms`` plus opaque
  ``app_terms``; the node canonicalises, hashes and signs terms drafts.
- FLW-011 (v5.6.2 folio 446): operation stages. ``reconcile`` asks for the outcome
  and never sends anything. ``redeliver`` is the separate, explicit second send.
- Appendix G (v5.6.2 folio 523): ``application/problem+json`` error payloads with closed codes.
- Design brief & rulings: no webhooks (apps long-poll ``GET /agent/v1/events``);
  capabilities are exactly ``read``, ``draft``, ``ingest``, ``sealed.open``;
  one bearer token per app; FastAPI docs/redoc/openapi routes are disabled on
  the live app; amounts and logical indices are base-10 integer strings.
"""

from __future__ import annotations

import copy
import json
from collections.abc import Awaitable, Callable, Sequence
from inspect import isawaitable
from typing import Annotated, Any, Literal, Protocol, get_args

from fastapi import Depends, FastAPI, Header, Query, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.routing import APIRoute, APIRouter
from pydantic import BaseModel, ConfigDict, Field, StringConstraints, model_validator
from starlette.exceptions import HTTPException as StarletteHTTPException
from wwaa_core.actions import LABEL_PATTERN, ActionKind
from wwaa_core.canonical import CanonicalError, loads_strict
from wwaa_core.dst import HASH_SUITE
from wwaa_core.errors import (
    API_ERROR_STATUS,
    ApiErrorCode,
    Decision,
    ReasonCode,
    Stage,
    SubState,
)
from wwaa_core.types.bundle import CAPABILITIES
from wwaa_core.types.model import ASSET_PATTERN, ID_PATTERN
from wwaa_core.types.refs import ACCOUNT_REF_PATTERN

# The edition that the folio citations in this module refer to. The API follows
# it in part. This is not a conformance claim.
SPECIFICATION_EDITION = "v5.6.2"

API_PREFIX = "/agent/v1"
API_VERSION = "v1"
PROBLEM_MEDIA_TYPE = "application/problem+json"

AMOUNT_PATTERN = r"^(0|[1-9][0-9]{0,19})$"
DISPLAY_AMOUNT_PATTERN = r"^(0|[1-9][0-9]{0,19})\.[0-9]{6} [A-Z][A-Z0-9]{1,15}$"
DISPLAY_AMOUNT_DESCRIPTION = (
    "Node-formatted exact decimal display value with all six decimal places, a single "
    "space, and the asset's display label from the registry (for the fixture asset, "
    "KNC), with no rounding and no thousands separator (for example '500.402792 KNC' "
    "or '0.000000 KNC'). Produced by wwaa_core.canonical.format_display(amount, asset_id) "
    "(ruling 17); applications render this string verbatim."
)
BASIS_POINTS_PATTERN = r"^(0|[1-9][0-9]{0,3}|10000)$"
DIGEST_PATTERN = r"^s512:[0-9a-f]{128}$"
IDEMPOTENCY_KEY_PATTERN = r"^[A-Za-z0-9._:-]{1,128}$"

AmountStr = Annotated[str, StringConstraints(pattern=AMOUNT_PATTERN)]
DisplayAmountStr = Annotated[str, StringConstraints(pattern=DISPLAY_AMOUNT_PATTERN)]
BasisPointsStr = Annotated[str, StringConstraints(pattern=BASIS_POINTS_PATTERN)]
IndexStr = Annotated[str, StringConstraints(pattern=AMOUNT_PATTERN)]
DigestStr = Annotated[str, StringConstraints(pattern=DIGEST_PATTERN)]
IdentStr = Annotated[str, StringConstraints(pattern=ID_PATTERN)]
LabelStr = Annotated[str, StringConstraints(pattern=LABEL_PATTERN)]
AssetIdStr = Annotated[str, StringConstraints(pattern=ASSET_PATTERN)]
AccountRefStr = Annotated[str, StringConstraints(pattern=ACCOUNT_REF_PATTERN)]
IdempotencyKeyStr = Annotated[str, StringConstraints(pattern=IDEMPOTENCY_KEY_PATTERN)]

CapabilityName = Literal["read", "draft", "ingest", "sealed.open"]
AccountKindName = Literal[
    "spendable",
    "hold",
    "lien",
    "bond_free",
    "bond_frozen",
    "commons",
    "issuer",
    "suspense",
]
HoldStateName = Literal["OPEN", "FROZEN", "SETTLED", "RELEASED", "COVERAGE_BREACH"]
CLOSED_HOLD_STATES: frozenset[str] = frozenset({"SETTLED", "RELEASED", "COVERAGE_BREACH"})
HOLD_STATE_DESCRIPTION = (
    "COVERAGE_BREACH: the hold closed with less than it owed. It is neither settled nor returned; "
    "part of what a party should get is still unpaid."
)
DisputeStateName = Literal[
    "OPEN",
    "PROVISIONAL_HOLD",
    "REVIEW_READY",
    "DECIDED",
    "DISPOSED",
    "CLOSED",
]
ApprovalKindName = Literal[
    "MANDATE_ISSUE",
    "PROMOTION_APPROVAL",
    "CLIENT_REBIND",
    "EPOCH_BUMP",
    "ACTION_APPROVAL",
]
ApprovalStatusName = Literal["PENDING", "APPROVED", "REJECTED", "EXPIRED"]
SpineClassName = Literal["STATE", "PROCEDURES", "INVARIANTS", "NOTES", "EPISODES"]
PromotionTargetClassName = Literal["STATE", "PROCEDURES", "INVARIANTS", "NOTES"]
SpineCompartmentName = Literal["PRIVATE", "MESH", "PUBLIC_ADVISORY"]
SpineStatusName = Literal[
    "CAPTURED",
    "EVALUATED",
    "PROMOTED",
    "REJECTED",
    "WITHDRAWN",
    "STALE",
    "GENESIS_SEEDED",
]
PromotionProposalStatusName = Literal["PENDING", "NEEDS_APPROVAL", "COMMITTED", "REJECTED", "CONFLICT"]
BomEdgeTypeName = Literal["DERIVED_FROM", "SUPPORTS", "CONTRADICTS", "SUPERSEDES", "INVALIDATES"]
BomMaterialityName = Literal["ESSENTIAL", "CORROBORATING", "BACKGROUND", "EXECUTION_ONLY"]
BomCompletenessName = Literal[
    "COMPLETE_FOR_DECLARED_CLOSURE",
    "TRUNCATED",
    "MISSING_WITNESS",
    "UNKNOWN_SOURCE",
]
EventKindName = Literal[
    "request.quote",
    "request.sealed_delivery",
    "request.observation",
    "request.evaluation",
    "notice.acceptance",
    "notice.dispute",
    "operation.updated",
    "approval.resolved",
    "hold.updated",
    "receipt.final",
    "sealed.received",
    "episode.captured",
    "spine.status_changed",
    "policy.epoch_changed",
    "writer.fenced",
    "bundle.updated",
]
ProblemCodeName = Literal[
    "SCHEMA_INVALID",
    "TOKEN_INVALID",
    "CAPABILITY_MISSING",
    "IDEMPOTENCY_KEY_REUSED",
    "REVISION_CONFLICT",
    "PROPOSAL_TOO_LARGE",
    "UNSUPPORTED_APP_SCHEMA",
    "QUOTA_LIMIT",
    "VERIFICATION_UNAVAILABLE",
    "NOT_FOUND",
    "NOT_IMPLEMENTED",
]

# Verify frozen capability tuple alignment with wwaa_core.types.bundle.
assert CAPABILITIES == ("read", "draft", "ingest", "sealed.open")

# Closed route -> required capability map, mirrored into OpenAPI x-wwaa-capability.
ROUTE_CAPABILITIES: dict[tuple[str, str], CapabilityName] = {
    ("GET", f"{API_PREFIX}/health"): "read",
    ("GET", f"{API_PREFIX}/meta"): "read",
    ("GET", f"{API_PREFIX}/principal"): "read",
    ("GET", f"{API_PREFIX}/peers"): "read",
    ("GET", f"{API_PREFIX}/balances"): "read",
    ("GET", f"{API_PREFIX}/earnings"): "read",
    ("GET", f"{API_PREFIX}/holds"): "read",
    ("POST", f"{API_PREFIX}/mandate-requests"): "draft",
    ("POST", f"{API_PREFIX}/app-schemas"): "draft",
    ("POST", f"{API_PREFIX}/terms-drafts"): "draft",
    ("GET", f"{API_PREFIX}/terms/{{term_cid}}"): "read",
    ("POST", f"{API_PREFIX}/drafts"): "draft",
    ("GET", f"{API_PREFIX}/operations"): "read",
    ("GET", f"{API_PREFIX}/operations/{{operation_id}}"): "read",
    ("POST", f"{API_PREFIX}/operations/{{operation_id}}/reconcile"): "draft",
    ("POST", f"{API_PREFIX}/operations/{{operation_id}}/redeliver"): "draft",
    ("GET", f"{API_PREFIX}/approvals/{{approval_request_digest}}"): "read",
    ("GET", f"{API_PREFIX}/events"): "read",
    ("POST", f"{API_PREFIX}/spine/episodes"): "ingest",
    ("POST", f"{API_PREFIX}/spine/promotion-proposals"): "draft",
    ("GET", f"{API_PREFIX}/spine/promotion-proposals/{{proposal_id}}"): "read",
    ("GET", f"{API_PREFIX}/spine/query"): "read",
    ("GET", f"{API_PREFIX}/spine/revisions/{{revision_digest}}"): "read",
    ("POST", f"{API_PREFIX}/spine/bom-drafts"): "draft",
    ("GET", f"{API_PREFIX}/spine/boms/{{bom_revision_digest}}"): "read",
    ("POST", f"{API_PREFIX}/sealed"): "draft",
    ("POST", f"{API_PREFIX}/sealed/{{sealed_id}}/open"): "sealed.open",
    ("POST", f"{API_PREFIX}/bundles/export-requests"): "draft",
    ("POST", f"{API_PREFIX}/bundles/import-requests"): "draft",
    ("GET", f"{API_PREFIX}/bundles/imports"): "read",
    ("GET", f"{API_PREFIX}/bundles/{{bundle_id}}"): "read",
    ("GET", f"{API_PREFIX}/royalty-policies/{{royalty_policy_digest}}"): "read",
    ("GET", f"{API_PREFIX}/allocations/{{allocation_digest}}"): "read",
}


class _StrictModel(BaseModel):
    """Base for closed protocol API models; rejects unknown fields."""

    model_config = ConfigDict(extra="forbid")


class ProblemDetail(_StrictModel):
    """RFC 9457 problem+json error body carrying closed error codes (v5.6.2 folio 523)."""

    type: str
    title: str
    status: int = Field(ge=400, le=599)
    detail: str
    instance: str | None = None
    code: ProblemCodeName
    reason_codes: list[ReasonCode] = Field(default_factory=list)
    operation_id: IdentStr | None = None
    retryable: bool = False
    evidence_ref: DigestStr | None = None


class CallerAuth(_StrictModel):
    """Resolved bearer-token context returned by a node backend."""

    account_id: IdentStr
    node_id: IdentStr
    app_id: IdentStr
    capabilities: list[CapabilityName] = Field(min_length=1)


class MoneyAmount(_StrictModel):
    """Typed value with base-10 integer amount string and node display string (v5.6.2 folio 516, rule 15, ruling 17)."""

    asset_id: AssetIdStr
    exponent: int = Field(ge=0, le=18)
    amount: AmountStr
    amount_display: DisplayAmountStr = Field(description=DISPLAY_AMOUNT_DESCRIPTION)


class ApprovalHandoff(_StrictModel):
    """Hand-off link to the owner console for owner-only actions (CLI-011, v5.6.2 folio 383)."""

    approval_request_digest: DigestStr
    kind: ApprovalKindName
    url: str = Field(min_length=1, max_length=512)
    account_id: IdentStr
    node_id: IdentStr
    expires_at: IndexStr
    status: ApprovalStatusName = "PENDING"


class AppTermsObject(_StrictModel):
    """Opaque application terms container; protocol hashes and never interprets body."""

    app_schema_cid: DigestStr
    body: dict[str, Any]


class TermsFeeLine(_StrictModel):
    """One typed fee line in protocol terms."""

    fee_id: IdentStr
    payee_account_id: IdentStr
    amount: AmountStr


class TermsHoldLine(_StrictModel):
    """One typed hold line in protocol terms (flat list per frozen contract)."""

    hold_id: IdentStr
    amount: AmountStr
    release_rule_digest: DigestStr
    max_hold_epochs: IndexStr
    default_action: Literal["release", "settle"] | None = Field(
        default=None,
        description="How this hold line closes when no observation names it. Omitted means release.",
    )
    claim_window_epochs: IndexStr | None = Field(
        default=None,
        description=(
            "How many epochs a disputed part of this hold line may remain open after max_hold_epochs. "
            "Carry buffer and seller lien are funded through this window as well. Omitted means no "
            "claim window. Together the two may be at most 8760 epochs."
        ),
    )
    settle_slot: LabelStr | None = Field(
        default=None,
        description=(
            "Observation slot that can close this hold line. It must be one of the terms "
            "observation slots. A line without one cannot be closed by an observation."
        ),
    )


class TermsRightsDependency(_StrictModel):
    """One rights/royalty dependency pinned inside protocol terms."""

    license_digest: DigestStr
    royalty_policy_digest: DigestStr
    bom_revision_digest: DigestStr
    fee: AmountStr
    payer_account_id: IdentStr


class ProtocolTermsInput(_StrictModel):
    """Closed economic terms evaluated by the gate and ledger (CLI-013, v5.6.2 folio 384)."""

    asset_id: AssetIdStr
    exponent: int = Field(ge=0, le=18)
    price: AmountStr
    fees: list[TermsFeeLine] = Field(default_factory=list)
    holds: list[TermsHoldLine] = Field(default_factory=list)
    completion_predicate_digest: DigestStr
    dispute_policy_digest: DigestStr
    rights_dependencies: list[TermsRightsDependency] = Field(default_factory=list)
    observation_slots: list[LabelStr] = Field(default_factory=list)
    bond_ref: DigestStr | None = Field(
        default=None,
        description=(
            "Null means the node binds the caller's own genesis bond (the BOND_POST whose "
            "principal is this account). A non-null value must equal that digest or the "
            "request is refused with 422."
        ),
    )


class TermsDraftRequest(_StrictModel):
    """Unsigned terms draft submitted by an app; the node canonicalises and hashes."""

    protocol_terms: ProtocolTermsInput
    app_terms: AppTermsObject


class TermsFeeLineView(TermsFeeLine):
    """Response view of one protocol-terms fee line with node-formatted display string."""

    amount_display: DisplayAmountStr = Field(description=DISPLAY_AMOUNT_DESCRIPTION)


class TermsHoldLineView(TermsHoldLine):
    """Response view of one protocol-terms hold line with node-formatted display string."""

    amount_display: DisplayAmountStr = Field(description=DISPLAY_AMOUNT_DESCRIPTION)


class TermsRightsDependencyView(TermsRightsDependency):
    """Response view of one rights/royalty dependency with node-formatted display string."""

    fee_display: DisplayAmountStr = Field(description=DISPLAY_AMOUNT_DESCRIPTION)


class PinnedProtocolTermsView(_StrictModel):
    """Response view of pinned protocol terms carrying node-formatted display strings (ruling 17)."""

    asset_id: AssetIdStr
    exponent: int = Field(ge=0, le=18)
    price: AmountStr
    price_display: DisplayAmountStr = Field(description=DISPLAY_AMOUNT_DESCRIPTION)
    fees: list[TermsFeeLineView] = Field(default_factory=list)
    holds: list[TermsHoldLineView] = Field(default_factory=list)
    completion_predicate_digest: DigestStr
    dispute_policy_digest: DigestStr
    rights_dependencies: list[TermsRightsDependencyView] = Field(default_factory=list)
    observation_slots: list[LabelStr] = Field(default_factory=list)
    bond_ref: DigestStr | None = None


class TermsHoldPreview(_StrictModel):
    """Node-computed hold lock preview including carry buffer (rule 15, ruling 17)."""

    hold_id: IdentStr
    principal_amount: AmountStr
    principal_amount_display: DisplayAmountStr = Field(description=DISPLAY_AMOUNT_DESCRIPTION)
    carry_amount: AmountStr
    carry_amount_display: DisplayAmountStr = Field(description=DISPLAY_AMOUNT_DESCRIPTION)
    locked_amount: AmountStr
    locked_amount_display: DisplayAmountStr = Field(description=DISPLAY_AMOUNT_DESCRIPTION)
    max_hold_epochs: IndexStr


_PINNED_TERMS_DISPLAY_TWINS: dict[str, list[str]] = {
    "carry_buffer_total": ["carry_buffer_total_display"],
    "seller_lien": ["seller_lien_display"],
    "refundable_hold_principal": ["refundable_hold_principal_display"],
}


class PinnedTermsResponse(_StrictModel):
    """Canonical pinned terms returned by the node with its term_cid and totals."""

    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={"dependentRequired": _PINNED_TERMS_DISPLAY_TWINS},
    )

    term_cid: DigestStr
    hash_suite: Literal["shake256-512"] = HASH_SUITE
    protocol_terms: PinnedProtocolTermsView
    app_terms: AppTermsObject
    all_in_total: MoneyAmount
    hold_previews: list[TermsHoldPreview] = Field(default_factory=list)
    carry_buffer_total: AmountStr | None = Field(
        default=None,
        description="Sum of hold-preview carry buffers for these pinned terms.",
    )
    carry_buffer_total_display: DisplayAmountStr | None = Field(
        default=None,
        description=DISPLAY_AMOUNT_DESCRIPTION,
    )
    seller_lien: AmountStr | None = Field(
        default=None,
        description="Total seller carry lien for these pinned terms, when the node has computed one.",
    )
    seller_lien_display: DisplayAmountStr | None = Field(
        default=None,
        description=DISPLAY_AMOUNT_DESCRIPTION,
    )
    refundable_hold_principal: AmountStr | None = Field(
        default=None,
        description="Principal of the hold line that releases back to the payer.",
    )
    refundable_hold_principal_display: DisplayAmountStr | None = Field(
        default=None,
        description=DISPLAY_AMOUNT_DESCRIPTION,
    )
    signed: bool = True

    @model_validator(mode="before")
    @classmethod
    def _twins(cls, data: Any) -> Any:
        return _require_display_twins(data, _PINNED_TERMS_DISPLAY_TWINS)


class AppSchemaRegisterRequest(_StrictModel):
    """Register an application JSON Schema document; node computes app_schema_cid."""

    schema_document: dict[str, Any]


class AppSchemaRegisterResponse(_StrictModel):
    """Canonical digest of a registered application schema."""

    app_schema_cid: DigestStr


class HealthResponse(_StrictModel):
    """Node liveness and current watermark summary."""

    status: Literal["ok", "degraded"]
    node_id: IdentStr
    account_id: IdentStr
    policy_epoch: IndexStr
    watermark: IndexStr


class MetaResponse(_StrictModel):
    """API version, snapshot digest, closed action kinds and caller capabilities."""

    api_version: Literal["v1"] = API_VERSION
    openapi_digest: DigestStr
    action_kinds: list[ActionKind]
    capabilities: list[CapabilityName]


class AssetLimitView(_StrictModel):
    """Per-asset spending or fee cap in a mandate."""

    asset_id: AssetIdStr
    max_amount: AmountStr


class ActionLimitView(_StrictModel):
    """Per-action spending cap matching amended ``auth.mandate.per_action_limits``."""

    action_kind: ActionKind
    asset_id: AssetIdStr
    max_amount: AmountStr


class MandateAssetLimitView(AssetLimitView):
    """Response view of a mandate per-asset spending or fee cap with node-formatted display string."""

    max_amount_display: DisplayAmountStr = Field(description=DISPLAY_AMOUNT_DESCRIPTION)


class MandateActionLimitView(ActionLimitView):
    """Response view of a mandate per-action spending cap with node-formatted display string."""

    max_amount_display: DisplayAmountStr = Field(description=DISPLAY_AMOUNT_DESCRIPTION)


class MandateSummary(_StrictModel):
    """Read view of an active mandate as seen by the owner's node."""

    mandate_id: IdentStr
    principal_id: IdentStr
    delegate_id: IdentStr
    policy_digest: DigestStr
    allowed_actions: list[ActionKind]
    recipient_rules: list[IdentStr]
    purpose_rules: list[LabelStr]
    data_scope: list[LabelStr]
    per_asset_limits: list[MandateAssetLimitView]
    fee_limits: list[MandateAssetLimitView]
    budget_authority_id: IdentStr
    expires_at: IndexStr
    depth_remaining: IndexStr
    parent_mandate_digest: DigestStr | None = None
    mandate_digest: DigestStr | None = None
    per_action_limits: list[MandateActionLimitView] = Field(default_factory=list)


class BudgetBreakdown(_StrictModel):
    """Node-computed mandate budget breakdown; UNKNOWN exposure remains counted (CLI-007, v5.6.2 folio 382, ruling 17)."""

    budget_authority_id: IdentStr
    asset_id: AssetIdStr
    exponent: int = Field(ge=0, le=18)
    limit_amount: AmountStr
    limit_amount_display: DisplayAmountStr = Field(description=DISPLAY_AMOUNT_DESCRIPTION)
    spent_amount: AmountStr
    spent_amount_display: DisplayAmountStr = Field(description=DISPLAY_AMOUNT_DESCRIPTION)
    held_amount: AmountStr
    held_amount_display: DisplayAmountStr = Field(description=DISPLAY_AMOUNT_DESCRIPTION)
    unknown_amount: AmountStr
    unknown_amount_display: DisplayAmountStr = Field(description=DISPLAY_AMOUNT_DESCRIPTION)
    remaining_amount: AmountStr
    remaining_amount_display: DisplayAmountStr = Field(description=DISPLAY_AMOUNT_DESCRIPTION)


class TransferTarget(_StrictModel):
    """Standby runtime and delegate identity provisioned in genesis."""

    node_id: IdentStr
    delegate_key_id: DigestStr


class PrincipalResponse(_StrictModel):
    """Account policy epoch, watermark, active mandates and budget breakdowns."""

    account_id: IdentStr
    node_id: IdentStr
    policy_epoch: IndexStr
    watermark: IndexStr
    mandates: list[MandateSummary]
    budgets: list[BudgetBreakdown]
    transfer_targets: list[TransferTarget] = Field(default_factory=list)


class PeerEntry(_StrictModel):
    """One genesis owner account and the node that serves it."""

    account_id: IdentStr
    node_id: IdentStr


class PeersResponse(_StrictModel):
    """Owner accounts other than the caller that have a node. Identifiers only."""

    account_id: IdentStr
    peers: list[PeerEntry]


class BalanceEntry(_StrictModel):
    """One balance row as reported by the node (rule 15, ruling 17)."""

    account_ref: AccountRefStr
    kind: AccountKindName
    asset_id: AssetIdStr
    exponent: int = Field(ge=0, le=18)
    booked: AmountStr
    booked_display: DisplayAmountStr = Field(description=DISPLAY_AMOUNT_DESCRIPTION)
    ref_epoch: IndexStr
    live: AmountStr
    live_display: DisplayAmountStr = Field(description=DISPLAY_AMOUNT_DESCRIPTION)


class BalancesResponse(_StrictModel):
    """Account balances at the node's current watermark."""

    account_id: IdentStr
    watermark: IndexStr
    balances: list[BalanceEntry]


class EarningsPayeeTotal(_StrictModel):
    """Cumulative settled-allocation credit for one payee and role."""

    payee_account_id: IdentStr
    role_label: LabelStr | None = None
    amount: AmountStr
    amount_display: DisplayAmountStr = Field(description=DISPLAY_AMOUNT_DESCRIPTION)


_EARNINGS_DISPLAY_TWINS: dict[str, list[str]] = {
    "commons_demurrage": ["commons_demurrage_display"],
}


class EarningsResponse(_StrictModel):
    """Cumulative per-payee credits across settled allocations at this watermark."""

    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={"dependentRequired": _EARNINGS_DISPLAY_TWINS},
    )

    account_id: IdentStr
    watermark: IndexStr
    asset_id: AssetIdStr
    exponent: int = Field(ge=0, le=18)
    payees: list[EarningsPayeeTotal] = Field(default_factory=list)
    allocation_digests: list[DigestStr] = Field(default_factory=list)
    commons_demurrage: AmountStr | None = Field(
        default=None,
        description="Commons demurrage total across those settlements, when it is not a payee leg.",
    )
    commons_demurrage_display: DisplayAmountStr | None = Field(
        default=None,
        description=DISPLAY_AMOUNT_DESCRIPTION,
    )

    @model_validator(mode="before")
    @classmethod
    def _twins(cls, data: Any) -> Any:
        return _require_display_twins(data, _EARNINGS_DISPLAY_TWINS)


class FrozenSliceView(_StrictModel):
    """One provisionally frozen slice on an open hold."""

    slice_id: IdentStr
    hold_id: IdentStr
    asset_id: AssetIdStr
    amount: AmountStr
    amount_display: DisplayAmountStr = Field(description=DISPLAY_AMOUNT_DESCRIPTION)


class HoldOpenClaimView(_StrictModel):
    """What one party is still owed after a coverage breach."""

    account_ref: str = Field(description="Ledger account that is still owed the amount.")
    amount: AmountStr
    amount_display: DisplayAmountStr = Field(description=DISPLAY_AMOUNT_DESCRIPTION)
    secured_amount: AmountStr = Field(description="The part of the amount that a lien or bond still secures.")
    secured_amount_display: DisplayAmountStr = Field(description=DISPLAY_AMOUNT_DESCRIPTION)


class HoldEntry(_StrictModel):
    """One hold row as seen by the owner's node (rule 15, ruling 17)."""

    hold_id: IdentStr
    term_cid: DigestStr
    asset_id: AssetIdStr
    exponent: int = Field(ge=0, le=18)
    principal_amount: AmountStr
    principal_amount_display: DisplayAmountStr = Field(description=DISPLAY_AMOUNT_DESCRIPTION)
    carry_amount: AmountStr
    carry_amount_display: DisplayAmountStr = Field(description=DISPLAY_AMOUNT_DESCRIPTION)
    locked_amount: AmountStr
    locked_amount_display: DisplayAmountStr = Field(description=DISPLAY_AMOUNT_DESCRIPTION)
    live_amount: AmountStr
    live_amount_display: DisplayAmountStr = Field(description=DISPLAY_AMOUNT_DESCRIPTION)
    state: HoldStateName = Field(description=HOLD_STATE_DESCRIPTION)
    max_hold_epochs: IndexStr
    frozen_slices: list[FrozenSliceView] = Field(default_factory=list)
    open_claims: list[HoldOpenClaimView] = Field(
        default_factory=list,
        description=(
            "What each party is still owed when the state is COVERAGE_BREACH: the unpaid part of its award and, "
            "after a named fault of the payee, of the payer's restitution. Empty otherwise."
        ),
    )


class HoldsResponse(_StrictModel):
    """Holds visible to the owner's node at the current watermark."""

    account_id: IdentStr
    watermark: IndexStr
    holds: list[HoldEntry]


class MandateRequestInput(_StrictModel):
    """Unsigned request asking the owner to issue a mandate on the owner console."""

    allowed_actions: list[ActionKind] = Field(min_length=1)
    recipient_rules: list[IdentStr]
    purpose_rules: list[LabelStr]
    data_scope: list[LabelStr]
    per_asset_limits: list[AssetLimitView]
    fee_limits: list[AssetLimitView] = Field(default_factory=list)
    window_epochs: IndexStr
    expires_at: IndexStr
    budget_authority_id: IdentStr | None = None
    per_action_limits: list[ActionLimitView] = Field(default_factory=list)


class MandateRequestResponse(_StrictModel):
    """Always returns INDETERMINATE/NEEDS_APPROVAL with an owner-console hand-off link."""

    decision: Literal["INDETERMINATE"] = "INDETERMINATE"
    sub_state: Literal["NEEDS_APPROVAL"] = "NEEDS_APPROVAL"
    reason_codes: list[ReasonCode]
    approval: ApprovalHandoff


class DraftProposedParams(_StrictModel):
    """Parameters attached to an unsigned DraftIntent."""

    term_cid: DigestStr | None = None
    in_reply_to: DigestStr | None = None
    app_terms: AppTermsObject | None = None
    registration: Literal[
        "rights.grant", "rights.license", "royalty_policy",
        "completion.attestation", "rights.utilization_event", "rights.use_receipt",
    ] | None = None
    verdict: Literal["SATISFIED", "NOT_SATISFIED", "INDETERMINATE"] | None = None
    hold_id: IdentStr | None = None
    amount: AmountStr | None = None
    evidence_digest: DigestStr | None = None
    disposition_digest: DigestStr | None = None
    fault_authority_id: IdentStr | None = Field(
        default=None,
        description=(
            "Only in a proposal to resolve a dispute: the payee of the hold, when both sides accept that "
            "the payee broke the contract. The payee's lien then restores the payer's loss on the part "
            "that goes back. Both parties must name it."
        ),
    )


class DraftIntentRequest(_StrictModel):
    """Unsigned DraftIntent submitted by an app (v5.6.2 folio 610; node overwrites source digest)."""

    proposal_id: IdentStr
    action_kind: ActionKind
    purpose: LabelStr
    data_scope: list[LabelStr]
    recipient_authority_id: IdentStr
    proposed_params: DraftProposedParams
    expires_at: IndexStr
    source_manifest_digest: DigestStr | None = None


class ReceiptSummary(_StrictModel):
    """Finalised ledger receipt summary attached to an operation (v5.6.2 folio 516)."""

    receipt_digest: DigestStr
    accepted_contract_digest: DigestStr
    allocation_digest: DigestStr
    status: Literal["ACCEPTED", "REJECTED", "UNKNOWN"]
    finality_basis: DigestStr
    checkpoint_seq: IndexStr | None = None


class DraftDecisionResponse(_StrictModel):
    """Evaluated gate outcome for a submitted DraftIntent (RGT-012, v5.6.2 folios 125 and 610)."""

    operation_id: IdentStr
    original_operation_id: IdentStr
    proposal_id: IdentStr
    decision: Decision
    sub_state: SubState | None = None
    reason_codes: list[ReasonCode]
    stage: Stage
    action_intent_digest: DigestStr | None = None
    term_cid: DigestStr | None = None
    approval: ApprovalHandoff | None = None
    signer_invoked: bool
    bom_revision_digest: DigestStr | None = None
    next_poll_ms: int | None = Field(default=None, ge=0, le=60000)


class OperationResponse(_StrictModel):
    """Full read view of an operation, its stage, exposure and receipts (FLW-011, v5.6.2 folio 446)."""

    operation_id: IdentStr
    original_operation_id: IdentStr
    proposal_id: IdentStr
    action_kind: ActionKind
    decision: Decision
    sub_state: SubState | None = None
    reason_codes: list[ReasonCode]
    stage: Stage
    action_intent_digest: DigestStr | None = None
    term_cid: DigestStr | None = None
    exposure: list[MoneyAmount] = Field(default_factory=list)
    receipts: list[ReceiptSummary] = Field(default_factory=list)
    approval: ApprovalHandoff | None = None
    signer_invoked: bool
    reconciled: bool = False
    bom_revision_digest: DigestStr | None = None
    next_poll_ms: int | None = Field(default=None, ge=0, le=60000)


class OperationsListResponse(_StrictModel):
    """List of operations known to the node."""

    operations: list[OperationResponse]


class ReconcileRequest(_StrictModel):
    """Optional note when asking for the recorded outcome of an UNKNOWN operation."""

    note: str | None = Field(default=None, max_length=256)


class RedeliverRequest(_StrictModel):
    """Explicit request to send the stored signed bytes of an UNKNOWN operation again.

    The first copy may never have arrived, so this can be the first execution.
    ``intent_digest`` is the ``action_intent_digest`` of the operation.
    """

    intent_digest: DigestStr
    confirm_execute: Literal[True]


class EventVerification(_StrictModel):
    """Border verification metadata attached to each feed event."""

    verified: bool
    sender_authority_id: IdentStr | None = None
    policy_epoch: IndexStr | None = None
    checkpoint_seq: IndexStr | None = None


_DISPUTE_DISPLAY_TWINS: dict[str, list[str]] = {
    "payer_receives_limit": ["payer_receives_limit_display"],
    "payee_receives_limit": ["payee_receives_limit_display"],
    "proposed_payer_amount": ["proposed_payer_amount_display"],
    "proposed_payee_amount": ["proposed_payee_amount_display"],
}


class DisputeNoticeProjection(_StrictModel):
    """Structured dispute projection carried on ``notice.dispute`` events."""

    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={"dependentRequired": _DISPUTE_DISPLAY_TWINS},
    )

    case_id: IdentStr
    hold_id: IdentStr
    asset_id: AssetIdStr
    exponent: int = Field(ge=0, le=18)
    disputed_amount: AmountStr
    disputed_amount_display: DisplayAmountStr = Field(description=DISPLAY_AMOUNT_DESCRIPTION)
    payer_receives_limit: AmountStr | None = Field(
        default=None,
        description="Most the payer can receive from this hold under the pinned terms.",
    )
    payer_receives_limit_display: DisplayAmountStr | None = Field(
        default=None,
        description=DISPLAY_AMOUNT_DESCRIPTION,
    )
    payee_receives_limit: AmountStr | None = Field(
        default=None,
        description="Most the payee can receive from this hold under the pinned terms.",
    )
    payee_receives_limit_display: DisplayAmountStr | None = Field(
        default=None,
        description=DISPLAY_AMOUNT_DESCRIPTION,
    )
    proposed_payer_amount: AmountStr | None = Field(
        default=None,
        description="Amount the proposed disposition gives the payer.",
    )
    proposed_payer_amount_display: DisplayAmountStr | None = Field(
        default=None,
        description=DISPLAY_AMOUNT_DESCRIPTION,
    )
    proposed_payee_amount: AmountStr | None = Field(
        default=None,
        description="Amount the proposed disposition gives the payee.",
    )
    proposed_payee_amount_display: DisplayAmountStr | None = Field(
        default=None,
        description=DISPLAY_AMOUNT_DESCRIPTION,
    )
    state: DisputeStateName
    deadline_epoch: IndexStr
    alleged_rule: LabelStr | None = None
    disposition_digest: DigestStr | None = None

    @model_validator(mode="before")
    @classmethod
    def _twins(cls, data: Any) -> Any:
        return _require_display_twins(data, _DISPUTE_DISPLAY_TWINS)


def _require_display_twins(data: Any, pairs: dict[str, list[str]]) -> Any:
    """Reject an amount that arrived without the display string the node must write."""
    if not isinstance(data, dict):
        return data
    missing = [
        deps[0]
        for amount, deps in pairs.items()
        if data.get(amount) is not None and data.get(deps[0]) is None
    ]
    if missing:
        raise ValueError("missing display twin: " + ", ".join(missing))
    return data


_HOLD_UPDATED_DISPLAY_TWINS: dict[str, list[str]] = {
    "principal_amount": ["principal_amount_display"],
    "locked_amount": ["locked_amount_display"],
    "payee_amount": ["payee_amount_display"],
    "demurrage": ["demurrage_display"],
    "rebate": ["rebate_display"],
    "returned": ["returned_display"],
    "bond_lien_released": ["bond_lien_released_display"],
    "breach_open": ["breach_open_display"],
    "breach_secured": ["breach_secured_display"],
}
_RECEIPT_FINAL_DISPLAY_TWINS: dict[str, list[str]] = {
    "payer_net_cost": ["payer_net_cost_display"],
    "payee_amount": ["payee_amount_display"],
}
_NOTICE_ACCEPTANCE_DISPLAY_TWINS: dict[str, list[str]] = {
    "max_total": ["max_total_display"],
}


class HoldUpdatedPayload(_StrictModel):
    """Payload of hold.updated. Each present amount requires its display twin.

    ``state: OPEN`` is already in ``HoldStateName``. The payee's node emits it
    the first time the ledger reports a known hold OPEN. ``operation.updated``
    is also emitted when reconcile changes a stage, with payload
    ``{operation_id, action_kind, stage, decision, reconciled: true}``, and on
    the sender after DELIVER_SEALED. Neither sentence adds a field.
    """

    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={"dependentRequired": _HOLD_UPDATED_DISPLAY_TWINS},
    )

    hold_id: IdentStr | None = None
    hold_ids: list[IdentStr] | None = None
    state: HoldStateName = Field(description=HOLD_STATE_DESCRIPTION)
    term_cid: DigestStr | None = None
    principal_amount: AmountStr | None = None
    principal_amount_display: DisplayAmountStr | None = Field(
        default=None,
        description=DISPLAY_AMOUNT_DESCRIPTION,
    )
    locked_amount: AmountStr | None = None
    locked_amount_display: DisplayAmountStr | None = Field(
        default=None,
        description=DISPLAY_AMOUNT_DESCRIPTION,
    )
    payee_amount: AmountStr | None = None
    payee_amount_display: DisplayAmountStr | None = Field(
        default=None,
        description=DISPLAY_AMOUNT_DESCRIPTION,
    )
    demurrage: AmountStr | None = None
    demurrage_display: DisplayAmountStr | None = Field(
        default=None,
        description=DISPLAY_AMOUNT_DESCRIPTION,
    )
    rebate: AmountStr | None = None
    rebate_display: DisplayAmountStr | None = Field(
        default=None,
        description=DISPLAY_AMOUNT_DESCRIPTION,
    )
    returned: AmountStr | None = None
    returned_display: DisplayAmountStr | None = Field(
        default=None,
        description=DISPLAY_AMOUNT_DESCRIPTION,
    )
    bond_lien_released: AmountStr | None = None
    bond_lien_released_display: DisplayAmountStr | None = Field(
        default=None,
        description=DISPLAY_AMOUNT_DESCRIPTION,
    )
    breach_open: AmountStr | None = Field(
        default=None,
        description="COVERAGE_BREACH only: what all awards together are still owed.",
    )
    breach_open_display: DisplayAmountStr | None = Field(
        default=None,
        description=DISPLAY_AMOUNT_DESCRIPTION,
    )
    breach_secured: AmountStr | None = Field(
        default=None,
        description="COVERAGE_BREACH only: the part of breach_open that a lien or bond still secures.",
    )
    breach_secured_display: DisplayAmountStr | None = Field(
        default=None,
        description=DISPLAY_AMOUNT_DESCRIPTION,
    )

    @model_validator(mode="before")
    @classmethod
    def _twins(cls, data: Any) -> Any:
        return _require_display_twins(data, _HOLD_UPDATED_DISPLAY_TWINS)


class ReceiptFinalPayload(_StrictModel):
    """Payload of receipt.final. Each present amount requires its display twin."""

    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={"dependentRequired": _RECEIPT_FINAL_DISPLAY_TWINS},
    )

    receipt_digest: DigestStr | None = None
    bom_revision_digest: DigestStr | None = None
    payer_net_cost: AmountStr | None = None
    payer_net_cost_display: DisplayAmountStr | None = Field(
        default=None,
        description=DISPLAY_AMOUNT_DESCRIPTION,
    )
    payee_amount: AmountStr | None = None
    payee_amount_display: DisplayAmountStr | None = Field(
        default=None,
        description=DISPLAY_AMOUNT_DESCRIPTION,
    )
    operation_id: IdentStr | None = None
    term_cid: DigestStr | None = None
    checkpoint_seq: IndexStr | None = None
    finality_basis: DigestStr | None = None

    @model_validator(mode="before")
    @classmethod
    def _twins(cls, data: Any) -> Any:
        return _require_display_twins(data, _RECEIPT_FINAL_DISPLAY_TWINS)


class NoticeAcceptancePayload(_StrictModel):
    """Payload of notice.acceptance. max_total requires max_total_display."""

    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={"dependentRequired": _NOTICE_ACCEPTANCE_DISPLAY_TWINS},
    )

    quote_digest: DigestStr | None = None
    max_total: AmountStr | None = None
    max_total_display: DisplayAmountStr | None = Field(
        default=None,
        description=DISPLAY_AMOUNT_DESCRIPTION,
    )
    term_cid: DigestStr | None = None
    stage: str | None = None

    @model_validator(mode="before")
    @classmethod
    def _twins(cls, data: Any) -> Any:
        return _require_display_twins(data, _NOTICE_ACCEPTANCE_DISPLAY_TWINS)


_AMOUNT_EVENT_PAYLOADS: dict[str, type[BaseModel]] = {
    "hold.updated": HoldUpdatedPayload,
    "receipt.final": ReceiptFinalPayload,
    "notice.acceptance": NoticeAcceptancePayload,
}


class AgentEvent(_StrictModel):
    """One durable-cursor event delivered by long-polling GET /agent/v1/events."""

    seq: IndexStr
    event_id: IdentStr
    kind: EventKindName
    operation_id: IdentStr | None = None
    episode_id: DigestStr | None = None
    term_cid: DigestStr | None = None
    sealed_id: IdentStr | None = None
    verification: EventVerification
    deadline: IndexStr | None = None
    dispute: DisputeNoticeProjection | None = None
    payload: dict[str, Any] = Field(default_factory=dict)

    @model_validator(mode="before")
    @classmethod
    def _type_amount_payload(cls, data: Any) -> Any:
        """Keep ``payload`` a dict, and type it when the kind carries amounts.

        Apps read ``payload`` with ``dict.get``. The OpenAPI snapshot, written
        by ``_install_typed_event_union``, is the kind-discriminated union.
        """
        if not isinstance(data, dict):
            return data
        kind = data.get("kind")
        if hasattr(kind, "value"):
            kind = kind.value
        payload_model = _AMOUNT_EVENT_PAYLOADS.get(kind)
        if payload_model is None:
            return data
        payload = data.get("payload") or {}
        if not isinstance(payload, dict):
            raise ValueError("payload must be an object")
        checked = payload_model.model_validate(payload)
        rewritten = dict(data)
        rewritten["payload"] = checked.model_dump(mode="json", exclude_unset=True)
        return rewritten


class EventFeedResponse(_StrictModel):
    """Page of ordered events plus durable cursor for the next long-poll."""

    events: list[AgentEvent]
    next_cursor: str
    has_more: bool


class EpisodeIngestRequest(_StrictModel):
    """Ingest external material as a captured, unpromoted Episode (v5.6.2 folio 116).

    Apps never supply source or taint labels: the node assigns them.
    """

    object_id: IdentStr
    purpose: LabelStr
    app_schema_cid: DigestStr
    payload: dict[str, Any]
    valid_from: IndexStr | None = None
    valid_to: IndexStr | None = None


class EpisodeIngestResponse(_StrictModel):
    """Captured Episode confirmation with node-assigned source label."""

    revision_digest: DigestStr
    object_id: IdentStr
    spine_class: Literal["EPISODES"] = "EPISODES"
    status: Literal["CAPTURED"] = "CAPTURED"
    source_label: LabelStr


class PromotionProposalRequest(_StrictModel):
    """Request a SPINE promotion; commit is never exposed to apps (v5.6.2 folios 102 and 522)."""

    source_revision_digest: DigestStr
    target_object_id: IdentStr
    target_spine_class: PromotionTargetClassName
    expected_head_digest: DigestStr | None = None
    bom_revision_digest: DigestStr | None = None


class PromotionProposalResponse(_StrictModel):
    """Status of a promotion proposal and optional owner-console hand-off."""

    proposal_id: IdentStr
    source_revision_digest: DigestStr
    target_object_id: IdentStr
    target_spine_class: PromotionTargetClassName
    status: PromotionProposalStatusName
    approval: ApprovalHandoff | None = None
    reason_codes: list[ReasonCode] = Field(default_factory=list)


class SpineRevisionView(_StrictModel):
    """Read view of one immutable SPINE revision and its derived status (v5.6.2 folios 100 and 101)."""

    revision_digest: DigestStr
    object_id: IdentStr
    spine_class: SpineClassName
    compartment: SpineCompartmentName
    purpose: LabelStr
    author_principal: IdentStr
    status: SpineStatusName
    source_label: LabelStr
    license_digest: DigestStr | None = None
    supersedes: DigestStr | None = None
    valid_from: IndexStr
    valid_to: IndexStr | None = None
    observed_at: IndexStr
    recorded_at: IndexStr
    payload_digest: DigestStr
    payload: dict[str, Any] = Field(default_factory=dict)


class SpineQueryResponse(_StrictModel):
    """Matching SPINE revisions at the node's watermark."""

    revisions: list[SpineRevisionView]
    watermark: IndexStr


class BomRevisionRef(_StrictModel):
    """Reference to one upstream revision in a SPINE-BOM dependency list."""

    issuer: IdentStr
    revision_id: IdentStr
    digest: DigestStr


class BomArtifact(_StrictModel):
    """Artifact described by a SPINE-BOM manifest."""

    kind: Literal["ANSWER", "PROCEDURE"]
    object_id: IdentStr
    revision_id: IdentStr
    digest: DigestStr


class BomLimits(_StrictModel):
    """Closure bounds declared on a SPINE-BOM manifest."""

    max_depth: IndexStr
    max_nodes: IndexStr
    max_edges: IndexStr
    cycle_rule: Literal["REJECT"] = "REJECT"


class BomRights(_StrictModel):
    """Rights metadata attached to one BOM dependency edge."""

    grant_digest: DigestStr | None = None
    license_digest: DigestStr | None = None
    actions: list[ActionKind] = Field(default_factory=list)


class BomRoyalty(_StrictModel):
    """Royalty policy reference attached to one BOM dependency edge."""

    royalty_policy_digest: DigestStr | None = None
    obligation_id: IdentStr | None = None


class BomDependency(_StrictModel):
    """One declared dependency edge in a SPINE-BOM manifest."""

    ordinal: IndexStr
    ref: BomRevisionRef
    edge_type: BomEdgeTypeName
    materiality: BomMaterialityName
    rights: BomRights
    royalty: BomRoyalty


class BomUnknownDependency(_StrictModel):
    """Unresolved dependency entry recorded in a SPINE-BOM manifest."""

    hint_digest: DigestStr
    reason: LabelStr


class BomRevokedDependency(_StrictModel):
    """Revoked dependency entry recorded in a SPINE-BOM manifest."""

    ref: BomRevisionRef
    withdrawal_digest: DigestStr


class BomDraftRequest(_StrictModel):
    """Unsigned SPINE-BOM draft submitted by an app for node sealing/digesting."""

    bom_id: IdentStr
    bom_revision: IndexStr
    supersedes_manifest_digest: DigestStr | None = None
    artifact: BomArtifact
    observer_policy_digest: DigestStr
    limits: BomLimits
    dependencies: list[BomDependency] = Field(default_factory=list)
    unknown_dependencies: list[BomUnknownDependency] = Field(default_factory=list)
    revoked_dependencies: list[BomRevokedDependency] = Field(default_factory=list)
    completeness_label: BomCompletenessName


class BomResponse(_StrictModel):
    """Immutable SPINE-BOM read model (v5.6.2 folios 239 and 431)."""

    bom_revision_digest: DigestStr
    tenant: IdentStr
    bom_id: IdentStr
    bom_revision: IndexStr
    supersedes_manifest_digest: DigestStr | None = None
    artifact: BomArtifact
    observer_policy_digest: DigestStr
    evidence_graph_root: DigestStr
    evidence_as_of_position: IndexStr
    evidence_at: IndexStr
    limits: BomLimits
    dependencies: list[BomDependency]
    unknown_dependencies: list[BomUnknownDependency]
    revoked_dependencies: list[BomRevokedDependency]
    completeness_label: BomCompletenessName
    royalty_policy_digest: DigestStr | None = None
    use_receipt_digests: list[DigestStr] = Field(default_factory=list)


class SealedCreateRequest(_StrictModel):
    """Request sealing opaque plaintext to a recipient; crypto runs inside node/signer."""

    recipient_authority_id: IdentStr
    term_cid: DigestStr
    in_reply_to: DigestStr | None = None
    resource_ref: DigestStr | None = None
    valid_not_before: IndexStr
    valid_expires_at: IndexStr
    plaintext: dict[str, Any]


class SealedCreateResponse(_StrictModel):
    """Outcome of a broker-checked sealed delivery request."""

    sealed_id: IdentStr | None = None
    operation_id: IdentStr
    decision: Decision
    sub_state: SubState | None = None
    reason_codes: list[ReasonCode]
    stage: Stage
    signer_invoked: bool


class SealedOpenRequest(_StrictModel):
    """Request to open a sealed delivery addressed to this owner."""

    purpose: LabelStr


class SealedOpenResponse(_StrictModel):
    """Decrypted opaque payload for the owner; served with Cache-Control: no-store."""

    sealed_id: IdentStr
    term_cid: DigestStr
    sender_authority_id: IdentStr
    episode_digest: DigestStr
    plaintext: dict[str, Any]


class BundleExportRequest(_StrictModel):
    """Request active-state bundle export; always requires owner approval (CLI-017, v5.6.2 folio 385)."""

    target_delegate_key_id: DigestStr
    target_node_id: IdentStr


class BundleImportRequest(_StrictModel):
    """Request active-state bundle import from opaque base64 bundle bytes."""

    bundle_b64: str = Field(min_length=1)
    expected_manifest_digest: DigestStr | None = None


class BundleImportReport(_StrictModel):
    """Verification report comparing the node and independent verifier outputs."""

    verify2_equal: bool
    manifest_digest: DigestStr
    items_verified: IndexStr
    writer_fence: DigestStr | None = None


class BundleResponse(_StrictModel):
    """Status and opaque payload/report of an active-state bundle operation."""

    bundle_id: IdentStr
    direction: Literal["EXPORT", "IMPORT"]
    status: Literal["NEEDS_APPROVAL", "PENDING", "READY", "IMPORTED", "REJECTED"]
    approval: ApprovalHandoff | None = None
    bundle_b64: str | None = None
    import_report: BundleImportReport | None = None
    reason_codes: list[ReasonCode] = Field(default_factory=list)


class BundleImportsListResponse(_StrictModel):
    """Import bundle reports held by this node, ordered newest first."""

    imports: list[BundleResponse]


_ROYALTY_SPLIT_DISPLAY_TWINS: dict[str, list[str]] = {
    "per_use_amount": ["per_use_amount_display"],
}


class RoyaltySplitWeight(_StrictModel):
    """One beneficiary split weight in basis points as an integer string."""

    model_config = ConfigDict(
        extra="forbid",
        json_schema_extra={"dependentRequired": _ROYALTY_SPLIT_DISPLAY_TWINS},
    )

    payee_account_id: IdentStr
    basis_points: BasisPointsStr
    role_label: LabelStr | None = None
    per_use_amount: AmountStr | None = Field(
        default=None,
        description="This row's per-use share of the pinned module fee.",
    )
    per_use_amount_display: DisplayAmountStr | None = Field(
        default=None,
        description=DISPLAY_AMOUNT_DESCRIPTION,
    )

    @model_validator(mode="before")
    @classmethod
    def _twins(cls, data: Any) -> Any:
        return _require_display_twins(data, _ROYALTY_SPLIT_DISPLAY_TWINS)


class RoyaltyPolicyResponse(_StrictModel):
    """Genesis schedule or registered royalty policy pinned to a BOM revision."""

    royalty_policy_digest: DigestStr
    bom_revision_digest: DigestStr
    license_digest: DigestStr
    asset_id: AssetIdStr
    exponent: int = Field(ge=0, le=18)
    fee_split: list[RoyaltySplitWeight] = Field(min_length=1)
    pool_account_id: IdentStr
    pool_split: list[RoyaltySplitWeight] = Field(min_length=1)
    cascade: Literal["NONE"] = "NONE"


class AllocationLeg(_StrictModel):
    """One finalised payout leg per beneficiary as an integer micro-unit string."""

    payee_account_id: IdentStr
    amount: AmountStr
    amount_display: DisplayAmountStr = Field(description=DISPLAY_AMOUNT_DESCRIPTION)
    basis_points: BasisPointsStr | None = None
    role_label: LabelStr | None = None


class AllocationResponse(_StrictModel):
    """Finalised ledger allocation legs bound to a royalty policy and BOM revision."""

    allocation_digest: DigestStr
    royalty_policy_digest: DigestStr
    bom_revision_digest: DigestStr
    use_receipt_digest: DigestStr | None = None
    utilization_event_digest: DigestStr | None = None
    term_cid: DigestStr | None = None
    checkpoint_seq: IndexStr | None = None
    asset_id: AssetIdStr
    exponent: int = Field(ge=0, le=18)
    gross_amount: AmountStr
    gross_amount_display: DisplayAmountStr = Field(description=DISPLAY_AMOUNT_DESCRIPTION)
    legs: list[AllocationLeg] = Field(min_length=1)
    finalized: Literal[True] = True


class ApiProblemError(Exception):
    """Structured error turned into an application/problem+json HTTP response."""

    def __init__(
        self,
        *,
        code: ProblemCodeName,
        status: int,
        title: str,
        detail: str,
        reason_codes: Sequence[ReasonCode] = (),
        operation_id: str | None = None,
        retryable: bool = False,
        evidence_ref: str | None = None,
        instance: str | None = None,
    ) -> None:
        self.code = code
        self.status = status
        self.title = title
        self.detail = detail
        self.reason_codes = list(reason_codes)
        self.operation_id = operation_id
        self.retryable = retryable
        self.evidence_ref = evidence_ref
        self.instance = instance
        super().__init__(detail)

    @classmethod
    def from_api_error(
        cls,
        code: ApiErrorCode,
        detail: str,
        *,
        title: str | None = None,
        reason_codes: Sequence[ReasonCode] = (),
        operation_id: str | None = None,
        retryable: bool | None = None,
        evidence_ref: str | None = None,
        instance: str | None = None,
    ) -> ApiProblemError:
        """Build an error whose HTTP status follows wwaa_core.errors.API_ERROR_STATUS."""
        status = API_ERROR_STATUS[code]
        default_retryable = code in {ApiErrorCode.QUOTA_LIMIT, ApiErrorCode.VERIFICATION_UNAVAILABLE}
        return cls(
            code=code.value,  # type: ignore[arg-type]
            status=status,
            title=title or code.value.replace("_", " ").title(),
            detail=detail,
            reason_codes=reason_codes,
            operation_id=operation_id,
            retryable=default_retryable if retryable is None else retryable,
            evidence_ref=evidence_ref,
            instance=instance,
        )

    @classmethod
    def not_found(cls, detail: str, *, instance: str | None = None) -> ApiProblemError:
        """Build a 404 problem+json error."""
        return cls(
            code="NOT_FOUND",
            status=404,
            title="Not Found",
            detail=detail,
            retryable=False,
            instance=instance,
        )

    @classmethod
    def not_implemented(cls, operation_name: str, *, instance: str | None = None) -> ApiProblemError:
        """Build a 501 problem+json error for an unimplemented backend method."""
        return cls(
            code="NOT_IMPLEMENTED",
            status=501,
            title="Not Implemented",
            detail=f"backend method {operation_name} is not implemented",
            retryable=False,
            instance=instance,
        )

    def to_problem(self, instance: str | None = None) -> ProblemDetail:
        """Convert to a validated ProblemDetail body."""
        return ProblemDetail(
            type=f"urn:wwaa-poc:problem:{self.code}",
            title=self.title,
            status=self.status,
            detail=self.detail,
            instance=self.instance or instance,
            code=self.code,
            reason_codes=list(self.reason_codes),
            operation_id=self.operation_id,
            retryable=self.retryable,
            evidence_ref=self.evidence_ref,
        )


class NodeBackend(Protocol):
    """Protocol implemented by the real agent node (and test doubles).

    Any method may be sync or async. Raising ``NotImplementedError`` causes the
    router to answer HTTP 501 with an ``application/problem+json`` body.
    """

    def authenticate(self, token: str) -> CallerAuth | None | Awaitable[CallerAuth | None]: ...

    def get_health(self, caller: CallerAuth) -> HealthResponse | Awaitable[HealthResponse]: ...

    def get_meta(self, caller: CallerAuth) -> MetaResponse | Awaitable[MetaResponse]: ...

    def get_principal(self, caller: CallerAuth) -> PrincipalResponse | Awaitable[PrincipalResponse]: ...

    def list_peers(self, caller: CallerAuth) -> PeersResponse | Awaitable[PeersResponse]: ...

    def get_balances(self, caller: CallerAuth) -> BalancesResponse | Awaitable[BalancesResponse]: ...

    def get_earnings(self, caller: CallerAuth) -> EarningsResponse | Awaitable[EarningsResponse]: ...

    def list_holds(self, caller: CallerAuth) -> HoldsResponse | Awaitable[HoldsResponse]: ...

    def request_mandate(
        self,
        caller: CallerAuth,
        body: MandateRequestInput,
        *,
        idempotency_key: str,
    ) -> MandateRequestResponse | Awaitable[MandateRequestResponse]: ...

    def register_app_schema(
        self,
        caller: CallerAuth,
        body: AppSchemaRegisterRequest,
        *,
        idempotency_key: str,
    ) -> AppSchemaRegisterResponse | Awaitable[AppSchemaRegisterResponse]: ...

    def submit_terms_draft(
        self,
        caller: CallerAuth,
        body: TermsDraftRequest,
        *,
        idempotency_key: str,
    ) -> PinnedTermsResponse | Awaitable[PinnedTermsResponse]: ...

    def get_terms(
        self,
        caller: CallerAuth,
        term_cid: str,
    ) -> PinnedTermsResponse | Awaitable[PinnedTermsResponse]: ...

    def submit_draft(
        self,
        caller: CallerAuth,
        body: DraftIntentRequest,
        *,
        idempotency_key: str,
    ) -> DraftDecisionResponse | Awaitable[DraftDecisionResponse]: ...

    def list_operations(
        self,
        caller: CallerAuth,
        *,
        stage: Stage | None = None,
        limit: int = 50,
    ) -> OperationsListResponse | Awaitable[OperationsListResponse]: ...

    def get_operation(
        self,
        caller: CallerAuth,
        operation_id: str,
    ) -> OperationResponse | Awaitable[OperationResponse]: ...

    def reconcile_operation(
        self,
        caller: CallerAuth,
        operation_id: str,
        body: ReconcileRequest,
        *,
        idempotency_key: str,
    ) -> OperationResponse | Awaitable[OperationResponse]: ...

    def redeliver_operation(
        self,
        caller: CallerAuth,
        operation_id: str,
        body: RedeliverRequest,
        *,
        idempotency_key: str,
    ) -> OperationResponse | Awaitable[OperationResponse]: ...

    def get_approval(
        self,
        caller: CallerAuth,
        approval_request_digest: str,
    ) -> ApprovalHandoff | Awaitable[ApprovalHandoff]: ...

    def get_events(
        self,
        caller: CallerAuth,
        *,
        cursor: str | None = None,
        wait_ms: int = 0,
        limit: int = 50,
        kinds: Sequence[EventKindName] | None = None,
    ) -> EventFeedResponse | Awaitable[EventFeedResponse]: ...

    def ingest_episode(
        self,
        caller: CallerAuth,
        body: EpisodeIngestRequest,
        *,
        idempotency_key: str,
    ) -> EpisodeIngestResponse | Awaitable[EpisodeIngestResponse]: ...

    def request_promotion(
        self,
        caller: CallerAuth,
        body: PromotionProposalRequest,
        *,
        idempotency_key: str,
    ) -> PromotionProposalResponse | Awaitable[PromotionProposalResponse]: ...

    def get_promotion_proposal(
        self,
        caller: CallerAuth,
        proposal_id: str,
    ) -> PromotionProposalResponse | Awaitable[PromotionProposalResponse]: ...

    def query_spine(
        self,
        caller: CallerAuth,
        *,
        spine_class: SpineClassName | None = None,
        object_id: str | None = None,
        status: SpineStatusName | None = None,
        as_of_valid: str | None = None,
        as_of_observed: str | None = None,
        as_of_recorded: str | None = None,
        limit: int = 50,
    ) -> SpineQueryResponse | Awaitable[SpineQueryResponse]: ...

    def get_spine_revision(
        self,
        caller: CallerAuth,
        revision_digest: str,
    ) -> SpineRevisionView | Awaitable[SpineRevisionView]: ...

    def submit_bom_draft(
        self,
        caller: CallerAuth,
        body: BomDraftRequest,
        *,
        idempotency_key: str,
    ) -> BomResponse | Awaitable[BomResponse]: ...

    def get_bom(
        self,
        caller: CallerAuth,
        bom_revision_digest: str,
    ) -> BomResponse | Awaitable[BomResponse]: ...

    def create_sealed(
        self,
        caller: CallerAuth,
        body: SealedCreateRequest,
        *,
        idempotency_key: str,
    ) -> SealedCreateResponse | Awaitable[SealedCreateResponse]: ...

    def open_sealed(
        self,
        caller: CallerAuth,
        sealed_id: str,
        body: SealedOpenRequest,
        *,
        idempotency_key: str,
    ) -> SealedOpenResponse | Awaitable[SealedOpenResponse]: ...

    def request_bundle_export(
        self,
        caller: CallerAuth,
        body: BundleExportRequest,
        *,
        idempotency_key: str,
    ) -> BundleResponse | Awaitable[BundleResponse]: ...

    def request_bundle_import(
        self,
        caller: CallerAuth,
        body: BundleImportRequest,
        *,
        idempotency_key: str,
    ) -> BundleResponse | Awaitable[BundleResponse]: ...

    def list_bundle_imports(
        self,
        caller: CallerAuth,
        *,
        limit: int = 50,
    ) -> BundleImportsListResponse | Awaitable[BundleImportsListResponse]: ...

    def get_bundle(
        self,
        caller: CallerAuth,
        bundle_id: str,
    ) -> BundleResponse | Awaitable[BundleResponse]: ...

    def get_royalty_policy(
        self,
        caller: CallerAuth,
        royalty_policy_digest: str,
    ) -> RoyaltyPolicyResponse | Awaitable[RoyaltyPolicyResponse]: ...

    def get_allocation(
        self,
        caller: CallerAuth,
        allocation_digest: str,
    ) -> AllocationResponse | Awaitable[AllocationResponse]: ...


class UnimplementedNodeBackend:
    """Default backend whose methods raise NotImplementedError (HTTP 501).

    Useful for contract testing and incremental node bring-up.
    """

    def __init__(self, tokens: dict[str, CallerAuth] | None = None) -> None:
        self._tokens = dict(tokens or {})

    def authenticate(self, token: str) -> CallerAuth | None:
        return self._tokens.get(token)

    def list_peers(self, caller: CallerAuth) -> PeersResponse:
        raise NotImplementedError("list_peers")

    def __getattr__(self, name: str) -> Callable[..., Any]:
        if name.startswith("_"):
            raise AttributeError(name)

        def _unimplemented(*_args: Any, **_kwargs: Any) -> Any:
            raise NotImplementedError(name)

        return _unimplemented


async def _invoke(fn: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
    result = fn(*args, **kwargs)
    if isawaitable(result):
        return await result
    return result


def _problem_response(problem: ProblemDetail) -> JSONResponse:
    return JSONResponse(
        status_code=problem.status,
        content=problem.model_dump(mode="json"),
        media_type=PROBLEM_MEDIA_TYPE,
    )


def _error_responses(*statuses: int) -> dict[int | str, dict[str, Any]]:
    return {
        status: {
            "content": {PROBLEM_MEDIA_TYPE: {"schema": {"$ref": "#/components/schemas/ProblemDetail"}}},
        }
        for status in statuses
    }


def _extract_bearer(authorization: str | None) -> str:
    if not authorization:
        raise ApiProblemError.from_api_error(
            ApiErrorCode.TOKEN_INVALID,
            "missing Authorization bearer token",
        )
    parts = authorization.split(" ", 1)
    if len(parts) != 2 or parts[0].lower() != "bearer" or not parts[1].strip():
        raise ApiProblemError.from_api_error(
            ApiErrorCode.TOKEN_INVALID,
            "Authorization header must use Bearer scheme",
        )
    return parts[1].strip()


def _require_idempotency_key(
    idempotency_key: str = Header(
        ...,
        alias="Idempotency-Key",
        pattern=IDEMPOTENCY_KEY_PATTERN,
        description="Caller-generated idempotency key required on every POST.",
    ),
) -> str:
    return idempotency_key


def _make_auth_dependency(
    backend: NodeBackend,
    required_capability: CapabilityName,
) -> Callable[..., Awaitable[CallerAuth]]:
    async def _dependency(
        authorization: str | None = Header(default=None, alias="Authorization"),
    ) -> CallerAuth:
        token = _extract_bearer(authorization)
        caller = await _invoke(backend.authenticate, token)
        if caller is None:
            raise ApiProblemError.from_api_error(
                ApiErrorCode.TOKEN_INVALID,
                "bearer token is not recognised by this node",
            )
        if required_capability not in caller.capabilities:
            raise ApiProblemError.from_api_error(
                ApiErrorCode.CAPABILITY_MISSING,
                f"token lacks required capability {required_capability!r}",
            )
        return caller

    return _dependency


def _draft_http_status(result: DraftDecisionResponse) -> int:
    if result.decision is Decision.DENY:
        return 200
    if result.decision is Decision.INDETERMINATE:
        return 202
    if result.stage in {Stage.CONFIRMED, Stage.SETTLED}:
        return 200
    return 202


def _has_negative_zero_token(text: str) -> bool:
    """Return True when raw JSON text contains a ``-0`` numeric token outside strings."""
    idx = 0
    length = len(text)
    while idx < length:
        ch = text[idx]
        if ch == '"':
            idx += 1
            while idx < length:
                c = text[idx]
                if c == "\\":
                    idx += 2
                    continue
                if c == '"':
                    idx += 1
                    break
                idx += 1
        elif ch == "-" and idx + 1 < length and text[idx + 1] == "0":
            end = idx + 2
            if end >= length or text[end] not in "0123456789.eE":
                return True
            idx = end
        else:
            idx += 1
    return False


def parse_strict_api_json(raw_bytes: bytes) -> dict[str, Any]:
    """Parse raw POST bytes strictly (no duplicate keys, floats or non-canonical numbers)."""
    parsed = loads_strict(raw_bytes)
    if _has_negative_zero_token(raw_bytes.decode("utf-8")):
        raise CanonicalError("negative zero is not canonical")
    if not isinstance(parsed, dict):
        raise CanonicalError("request body must be a JSON object")
    return parsed


class _StrictJsonAPIRoute(APIRoute):
    """APIRoute enforcing strict raw-bytes JSON parsing on every POST before Pydantic runs."""

    def get_route_handler(self) -> Callable[[Request], Awaitable[Response]]:
        original_handler = super().get_route_handler()

        async def _strict_handler(request: Request) -> Response:
            if request.method == "POST":
                raw_bytes = await request.body()
                try:
                    parse_strict_api_json(raw_bytes)
                except CanonicalError as exc:
                    err = ApiProblemError.from_api_error(
                        ApiErrorCode.SCHEMA_INVALID,
                        f"UNTYPED_PROPOSAL: {exc}",
                        reason_codes=(ReasonCode.UNTYPED_PROPOSAL,),
                        instance=str(request.url.path),
                    )
                    return _problem_response(err.to_problem(instance=str(request.url.path)))
            return await original_handler(request)

        return _strict_handler


def create_agent_api_router(backend: NodeBackend) -> APIRouter:
    """Create the ``/agent/v1`` FastAPI router bound to ``backend``."""
    router = APIRouter(prefix=API_PREFIX, route_class=_StrictJsonAPIRoute)

    read_auth = _make_auth_dependency(backend, "read")
    draft_auth = _make_auth_dependency(backend, "draft")
    ingest_auth = _make_auth_dependency(backend, "ingest")
    sealed_open_auth = _make_auth_dependency(backend, "sealed.open")

    common_read_errors = _error_responses(400, 401, 403, 404, 501, 503)
    common_write_errors = _error_responses(400, 401, 403, 404, 409, 413, 422, 429, 501, 503)

    @router.get(
        "/health",
        operation_id="get_health",
        response_model=HealthResponse,
        responses=common_read_errors,
        openapi_extra={"x-wwaa-capability": "read"},
    )
    async def get_health(caller: CallerAuth = Depends(read_auth)) -> HealthResponse:
        return await _invoke(backend.get_health, caller)

    @router.get(
        "/meta",
        operation_id="get_meta",
        response_model=MetaResponse,
        responses=common_read_errors,
        openapi_extra={"x-wwaa-capability": "read"},
    )
    async def get_meta(caller: CallerAuth = Depends(read_auth)) -> MetaResponse:
        return await _invoke(backend.get_meta, caller)

    @router.get(
        "/principal",
        operation_id="get_principal",
        response_model=PrincipalResponse,
        responses=common_read_errors,
        openapi_extra={"x-wwaa-capability": "read"},
    )
    async def get_principal(caller: CallerAuth = Depends(read_auth)) -> PrincipalResponse:
        return await _invoke(backend.get_principal, caller)

    @router.get(
        "/peers",
        operation_id="list_peers",
        response_model=PeersResponse,
        responses=common_read_errors,
        openapi_extra={"x-wwaa-capability": "read"},
    )
    async def list_peers(caller: CallerAuth = Depends(read_auth)) -> PeersResponse:
        """Genesis owner accounts that have a node, excluding the caller."""
        return await _invoke(backend.list_peers, caller)

    @router.get(
        "/balances",
        operation_id="get_balances",
        response_model=BalancesResponse,
        responses=common_read_errors,
        openapi_extra={"x-wwaa-capability": "read"},
    )
    async def get_balances(caller: CallerAuth = Depends(read_auth)) -> BalancesResponse:
        return await _invoke(backend.get_balances, caller)

    @router.get(
        "/earnings",
        operation_id="get_earnings",
        response_model=EarningsResponse,
        responses=common_read_errors,
        openapi_extra={"x-wwaa-capability": "read"},
    )
    async def get_earnings(caller: CallerAuth = Depends(read_auth)) -> EarningsResponse:
        """Cumulative per-payee credits across settled allocations."""
        return await _invoke(backend.get_earnings, caller)

    @router.get(
        "/holds",
        operation_id="list_holds",
        response_model=HoldsResponse,
        responses=common_read_errors,
        openapi_extra={"x-wwaa-capability": "read"},
    )
    async def list_holds(caller: CallerAuth = Depends(read_auth)) -> HoldsResponse:
        return await _invoke(backend.list_holds, caller)

    @router.post(
        "/mandate-requests",
        operation_id="request_mandate",
        status_code=202,
        response_model=MandateRequestResponse,
        responses=common_write_errors,
        openapi_extra={"x-wwaa-capability": "draft"},
    )
    async def request_mandate(
        body: MandateRequestInput,
        caller: CallerAuth = Depends(draft_auth),
        idempotency_key: str = Depends(_require_idempotency_key),
    ) -> MandateRequestResponse:
        return await _invoke(backend.request_mandate, caller, body, idempotency_key=idempotency_key)

    @router.post(
        "/app-schemas",
        operation_id="register_app_schema",
        status_code=201,
        response_model=AppSchemaRegisterResponse,
        responses=common_write_errors,
        openapi_extra={"x-wwaa-capability": "draft"},
    )
    async def register_app_schema(
        body: AppSchemaRegisterRequest,
        caller: CallerAuth = Depends(draft_auth),
        idempotency_key: str = Depends(_require_idempotency_key),
    ) -> AppSchemaRegisterResponse:
        return await _invoke(backend.register_app_schema, caller, body, idempotency_key=idempotency_key)

    @router.post(
        "/terms-drafts",
        operation_id="submit_terms_draft",
        status_code=201,
        response_model=PinnedTermsResponse,
        responses=common_write_errors,
        openapi_extra={"x-wwaa-capability": "draft"},
    )
    async def submit_terms_draft(
        body: TermsDraftRequest,
        caller: CallerAuth = Depends(draft_auth),
        idempotency_key: str = Depends(_require_idempotency_key),
    ) -> PinnedTermsResponse:
        return await _invoke(backend.submit_terms_draft, caller, body, idempotency_key=idempotency_key)

    @router.get(
        "/terms/{term_cid}",
        operation_id="get_terms",
        response_model=PinnedTermsResponse,
        responses=common_read_errors,
        openapi_extra={"x-wwaa-capability": "read"},
    )
    async def get_terms(
        term_cid: DigestStr,
        caller: CallerAuth = Depends(read_auth),
    ) -> PinnedTermsResponse:
        return await _invoke(backend.get_terms, caller, term_cid)

    @router.post(
        "/drafts",
        operation_id="submit_draft",
        response_model=DraftDecisionResponse,
        responses={
            200: {"model": DraftDecisionResponse},
            202: {"model": DraftDecisionResponse},
            **common_write_errors,
        },
        openapi_extra={"x-wwaa-capability": "draft"},
    )
    async def submit_draft(
        body: DraftIntentRequest,
        response: Response,
        caller: CallerAuth = Depends(draft_auth),
        idempotency_key: str = Depends(_require_idempotency_key),
    ) -> DraftDecisionResponse:
        result: DraftDecisionResponse = await _invoke(
            backend.submit_draft,
            caller,
            body,
            idempotency_key=idempotency_key,
        )
        response.status_code = _draft_http_status(result)
        return result

    @router.get(
        "/operations",
        operation_id="list_operations",
        response_model=OperationsListResponse,
        responses=common_read_errors,
        openapi_extra={"x-wwaa-capability": "read"},
    )
    async def list_operations(
        stage: Stage | None = Query(default=None),
        limit: int = Query(default=50, ge=1, le=200),
        caller: CallerAuth = Depends(read_auth),
    ) -> OperationsListResponse:
        return await _invoke(backend.list_operations, caller, stage=stage, limit=limit)

    @router.get(
        "/operations/{operation_id}",
        operation_id="get_operation",
        response_model=OperationResponse,
        responses=common_read_errors,
        openapi_extra={"x-wwaa-capability": "read"},
    )
    async def get_operation(
        operation_id: IdentStr,
        caller: CallerAuth = Depends(read_auth),
    ) -> OperationResponse:
        return await _invoke(backend.get_operation, caller, operation_id)

    @router.post(
        "/operations/{operation_id}/reconcile",
        operation_id="reconcile_operation",
        response_model=OperationResponse,
        responses=common_write_errors,
        openapi_extra={"x-wwaa-capability": "draft"},
    )
    async def reconcile_operation(
        operation_id: IdentStr,
        body: ReconcileRequest,
        caller: CallerAuth = Depends(draft_auth),
        idempotency_key: str = Depends(_require_idempotency_key),
    ) -> OperationResponse:
        return await _invoke(
            backend.reconcile_operation,
            caller,
            operation_id,
            body,
            idempotency_key=idempotency_key,
        )

    @router.post(
        "/operations/{operation_id}/redeliver",
        operation_id="redeliver_operation",
        response_model=OperationResponse,
        responses=common_write_errors,
        openapi_extra={"x-wwaa-capability": "draft"},
    )
    async def redeliver_operation(
        operation_id: IdentStr,
        body: RedeliverRequest,
        caller: CallerAuth = Depends(draft_auth),
        idempotency_key: str = Depends(_require_idempotency_key),
    ) -> OperationResponse:
        return await _invoke(
            backend.redeliver_operation,
            caller,
            operation_id,
            body,
            idempotency_key=idempotency_key,
        )

    @router.get(
        "/approvals/{approval_request_digest}",
        operation_id="get_approval",
        response_model=ApprovalHandoff,
        responses=common_read_errors,
        openapi_extra={"x-wwaa-capability": "read"},
    )
    async def get_approval(
        approval_request_digest: DigestStr,
        caller: CallerAuth = Depends(read_auth),
    ) -> ApprovalHandoff:
        return await _invoke(backend.get_approval, caller, approval_request_digest)

    @router.get(
        "/events",
        operation_id="get_events",
        response_model=EventFeedResponse,
        responses=common_read_errors,
        openapi_extra={"x-wwaa-capability": "read"},
    )
    async def get_events(
        cursor: str | None = Query(default=None, max_length=128),
        wait_ms: int = Query(default=0, ge=0, le=30000),
        limit: int = Query(default=50, ge=1, le=200),
        kinds: list[EventKindName] | None = Query(default=None),
        caller: CallerAuth = Depends(read_auth),
    ) -> EventFeedResponse:
        return await _invoke(
            backend.get_events,
            caller,
            cursor=cursor,
            wait_ms=wait_ms,
            limit=limit,
            kinds=kinds,
        )

    @router.post(
        "/spine/episodes",
        operation_id="ingest_episode",
        status_code=201,
        response_model=EpisodeIngestResponse,
        responses=common_write_errors,
        openapi_extra={"x-wwaa-capability": "ingest"},
    )
    async def ingest_episode(
        body: EpisodeIngestRequest,
        caller: CallerAuth = Depends(ingest_auth),
        idempotency_key: str = Depends(_require_idempotency_key),
    ) -> EpisodeIngestResponse:
        return await _invoke(backend.ingest_episode, caller, body, idempotency_key=idempotency_key)

    @router.post(
        "/spine/promotion-proposals",
        operation_id="request_promotion",
        status_code=202,
        response_model=PromotionProposalResponse,
        responses=common_write_errors,
        openapi_extra={"x-wwaa-capability": "draft"},
    )
    async def request_promotion(
        body: PromotionProposalRequest,
        caller: CallerAuth = Depends(draft_auth),
        idempotency_key: str = Depends(_require_idempotency_key),
    ) -> PromotionProposalResponse:
        return await _invoke(backend.request_promotion, caller, body, idempotency_key=idempotency_key)

    @router.get(
        "/spine/promotion-proposals/{proposal_id}",
        operation_id="get_promotion_proposal",
        response_model=PromotionProposalResponse,
        responses=common_read_errors,
        openapi_extra={"x-wwaa-capability": "read"},
    )
    async def get_promotion_proposal(
        proposal_id: IdentStr,
        caller: CallerAuth = Depends(read_auth),
    ) -> PromotionProposalResponse:
        return await _invoke(backend.get_promotion_proposal, caller, proposal_id)

    @router.get(
        "/spine/query",
        operation_id="query_spine",
        response_model=SpineQueryResponse,
        responses=common_read_errors,
        openapi_extra={"x-wwaa-capability": "read"},
    )
    async def query_spine(
        spine_class: SpineClassName | None = Query(default=None),
        object_id: IdentStr | None = Query(default=None),
        status: SpineStatusName | None = Query(default=None),
        as_of_valid: IndexStr | None = Query(default=None),
        as_of_observed: IndexStr | None = Query(default=None),
        as_of_recorded: IndexStr | None = Query(default=None),
        limit: int = Query(default=50, ge=1, le=200),
        caller: CallerAuth = Depends(read_auth),
    ) -> SpineQueryResponse:
        return await _invoke(
            backend.query_spine,
            caller,
            spine_class=spine_class,
            object_id=object_id,
            status=status,
            as_of_valid=as_of_valid,
            as_of_observed=as_of_observed,
            as_of_recorded=as_of_recorded,
            limit=limit,
        )

    @router.get(
        "/spine/revisions/{revision_digest}",
        operation_id="get_spine_revision",
        response_model=SpineRevisionView,
        responses=common_read_errors,
        openapi_extra={"x-wwaa-capability": "read"},
    )
    async def get_spine_revision(
        revision_digest: DigestStr,
        caller: CallerAuth = Depends(read_auth),
    ) -> SpineRevisionView:
        return await _invoke(backend.get_spine_revision, caller, revision_digest)

    @router.post(
        "/spine/bom-drafts",
        operation_id="submit_bom_draft",
        status_code=201,
        response_model=BomResponse,
        responses=common_write_errors,
        openapi_extra={"x-wwaa-capability": "draft"},
    )
    async def submit_bom_draft(
        body: BomDraftRequest,
        caller: CallerAuth = Depends(draft_auth),
        idempotency_key: str = Depends(_require_idempotency_key),
    ) -> BomResponse:
        return await _invoke(backend.submit_bom_draft, caller, body, idempotency_key=idempotency_key)

    @router.get(
        "/spine/boms/{bom_revision_digest}",
        operation_id="get_bom",
        response_model=BomResponse,
        responses=common_read_errors,
        openapi_extra={"x-wwaa-capability": "read"},
    )
    async def get_bom(
        bom_revision_digest: DigestStr,
        caller: CallerAuth = Depends(read_auth),
    ) -> BomResponse:
        return await _invoke(backend.get_bom, caller, bom_revision_digest)

    @router.post(
        "/sealed",
        operation_id="create_sealed",
        status_code=202,
        response_model=SealedCreateResponse,
        responses=common_write_errors,
        openapi_extra={"x-wwaa-capability": "draft"},
    )
    async def create_sealed(
        body: SealedCreateRequest,
        caller: CallerAuth = Depends(draft_auth),
        idempotency_key: str = Depends(_require_idempotency_key),
    ) -> SealedCreateResponse:
        return await _invoke(backend.create_sealed, caller, body, idempotency_key=idempotency_key)

    @router.post(
        "/sealed/{sealed_id}/open",
        operation_id="open_sealed",
        response_model=SealedOpenResponse,
        responses=common_write_errors,
        openapi_extra={"x-wwaa-capability": "sealed.open"},
    )
    async def open_sealed(
        sealed_id: IdentStr,
        body: SealedOpenRequest,
        response: Response,
        caller: CallerAuth = Depends(sealed_open_auth),
        idempotency_key: str = Depends(_require_idempotency_key),
    ) -> SealedOpenResponse:
        result: SealedOpenResponse = await _invoke(
            backend.open_sealed,
            caller,
            sealed_id,
            body,
            idempotency_key=idempotency_key,
        )
        response.headers["Cache-Control"] = "no-store"
        return result

    @router.post(
        "/bundles/export-requests",
        operation_id="request_bundle_export",
        status_code=202,
        response_model=BundleResponse,
        responses=common_write_errors,
        openapi_extra={"x-wwaa-capability": "draft"},
    )
    async def request_bundle_export(
        body: BundleExportRequest,
        caller: CallerAuth = Depends(draft_auth),
        idempotency_key: str = Depends(_require_idempotency_key),
    ) -> BundleResponse:
        return await _invoke(backend.request_bundle_export, caller, body, idempotency_key=idempotency_key)

    @router.post(
        "/bundles/import-requests",
        operation_id="request_bundle_import",
        status_code=202,
        response_model=BundleResponse,
        responses=common_write_errors,
        openapi_extra={"x-wwaa-capability": "draft"},
    )
    async def request_bundle_import(
        body: BundleImportRequest,
        caller: CallerAuth = Depends(draft_auth),
        idempotency_key: str = Depends(_require_idempotency_key),
    ) -> BundleResponse:
        return await _invoke(backend.request_bundle_import, caller, body, idempotency_key=idempotency_key)

    # Register /bundles/imports before /bundles/{bundle_id} so the literal segment wins.
    @router.get(
        "/bundles/imports",
        operation_id="list_bundle_imports",
        response_model=BundleImportsListResponse,
        responses=common_read_errors,
        openapi_extra={"x-wwaa-capability": "read"},
    )
    async def list_bundle_imports(
        limit: int = Query(default=50, ge=1, le=200),
        caller: CallerAuth = Depends(read_auth),
    ) -> BundleImportsListResponse:
        return await _invoke(backend.list_bundle_imports, caller, limit=limit)

    @router.get(
        "/bundles/{bundle_id}",
        operation_id="get_bundle",
        response_model=BundleResponse,
        responses=common_read_errors,
        openapi_extra={"x-wwaa-capability": "read"},
    )
    async def get_bundle(
        bundle_id: IdentStr,
        caller: CallerAuth = Depends(read_auth),
    ) -> BundleResponse:
        return await _invoke(backend.get_bundle, caller, bundle_id)

    @router.get(
        "/royalty-policies/{royalty_policy_digest}",
        operation_id="get_royalty_policy",
        response_model=RoyaltyPolicyResponse,
        responses=common_read_errors,
        openapi_extra={"x-wwaa-capability": "read"},
    )
    async def get_royalty_policy(
        royalty_policy_digest: DigestStr,
        caller: CallerAuth = Depends(read_auth),
    ) -> RoyaltyPolicyResponse:
        return await _invoke(backend.get_royalty_policy, caller, royalty_policy_digest)

    @router.get(
        "/allocations/{allocation_digest}",
        operation_id="get_allocation",
        response_model=AllocationResponse,
        responses=common_read_errors,
        openapi_extra={"x-wwaa-capability": "read"},
    )
    async def get_allocation(
        allocation_digest: DigestStr,
        caller: CallerAuth = Depends(read_auth),
    ) -> AllocationResponse:
        return await _invoke(backend.get_allocation, caller, allocation_digest)

    return router


def create_agent_api_app(backend: NodeBackend | None = None) -> FastAPI:
    """Create the Local Agent API FastAPI application with docs/redoc/openapi disabled."""
    resolved_backend: NodeBackend = backend if backend is not None else UnimplementedNodeBackend()
    app = FastAPI(
        title="WWAA PoC Local Agent API",
        version="1.0.0",
        description=(
            "Domain-agnostic Local Agent API v1: the sole bridge between untrusted "
            "application code and an owner's protocol node. Requests are closed: the node "
            "refuses a member it does not define. Responses and events are open: a client "
            "ignores a member it does not know, passes on an event kind it does not know, "
            "and refuses a body that names an entry in critical_extensions that it does not "
            "implement. An unknown decision, stage or action stops the client."
        ),
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    app.include_router(create_agent_api_router(resolved_backend))

    @app.exception_handler(ApiProblemError)
    async def _handle_api_problem(request: Request, exc: ApiProblemError) -> JSONResponse:
        return _problem_response(exc.to_problem(instance=str(request.url.path)))

    @app.exception_handler(NotImplementedError)
    async def _handle_not_implemented(request: Request, exc: NotImplementedError) -> JSONResponse:
        name = str(exc) or request.url.path
        err = ApiProblemError.not_implemented(name, instance=str(request.url.path))
        return _problem_response(err.to_problem(instance=str(request.url.path)))

    @app.exception_handler(RequestValidationError)
    async def _handle_validation(request: Request, exc: RequestValidationError) -> JSONResponse:
        err = ApiProblemError.from_api_error(
            ApiErrorCode.SCHEMA_INVALID,
            f"request failed schema validation: {len(exc.errors())} error(s)",
            instance=str(request.url.path),
        )
        return _problem_response(err.to_problem(instance=str(request.url.path)))

    @app.exception_handler(StarletteHTTPException)
    async def _handle_http_exception(request: Request, exc: StarletteHTTPException) -> JSONResponse:
        if exc.status_code == 404:
            err = ApiProblemError.not_found(str(exc.detail), instance=str(request.url.path))
        else:
            err = ApiProblemError.from_api_error(
                ApiErrorCode.SCHEMA_INVALID,
                str(exc.detail),
                instance=str(request.url.path),
            )
            err.status = exc.status_code
        return _problem_response(err.to_problem(instance=str(request.url.path)))

    return app


def live_route_table(app: FastAPI) -> dict[tuple[str, str], str]:
    """Return {(METHOD, path): operation_id} for every live HTTP route on ``app``.

    Handles both direct ``APIRoute``/Starlette ``Route`` entries and FastAPI's
    nested ``_IncludedRouter`` wrappers (``effective_route_contexts()``),
    including routes with ``include_in_schema=False`` so no hidden route can
    escape detection.
    """
    table: dict[tuple[str, str], str] = {}

    def _record(path: str, methods: Any, op_id: str) -> None:
        for method in sorted(methods or ()):
            if method in {"HEAD", "OPTIONS"}:
                continue
            table[(method, path)] = op_id

    for entry in app.routes:
        if hasattr(entry, "effective_route_contexts"):
            for ctx in entry.effective_route_contexts():
                _record(ctx.path, ctx.methods, ctx.operation_id or ctx.name)
        elif isinstance(entry, APIRoute):
            _record(entry.path, entry.methods, entry.operation_id or entry.name)
        elif hasattr(entry, "path") and hasattr(entry, "methods"):
            _record(entry.path, entry.methods, getattr(entry, "name", ""))
    return table


def _schema_component(model: type[BaseModel]) -> dict[str, Any]:
    """JSON Schema for one payload model, without a local ``$defs`` block."""
    raw = model.model_json_schema(ref_template="#/components/schemas/{model}")
    raw.pop("$defs", None)
    raw.pop("$schema", None)
    return raw


def _install_typed_event_union(schema: dict[str, Any]) -> None:
    """Replace ``AgentEvent`` with a kind-discriminated union.

    The Python class remains one constructable model whose ``payload`` is a dict.
    Amount-bearing kinds (``hold.updated``, ``receipt.final``, ``notice.acceptance``)
    get closed payload schemas. Every other kind keeps a free object payload, which
    is what the stub and the node already send for those kinds.
    """
    components = schema.setdefault("components", {}).setdefault("schemas", {})
    base = components["AgentEvent"]
    payload_models: dict[str, type[BaseModel]] = {
        "HoldUpdatedPayload": HoldUpdatedPayload,
        "ReceiptFinalPayload": ReceiptFinalPayload,
        "NoticeAcceptancePayload": NoticeAcceptancePayload,
    }
    for name, model in payload_models.items():
        components[name] = _schema_component(model)

    def branch(
        title: str,
        description: str,
        kind_schema: dict[str, Any],
        payload_schema: dict[str, Any],
    ) -> dict[str, Any]:
        properties = copy.deepcopy(base["properties"])
        properties["kind"] = kind_schema
        properties["payload"] = payload_schema
        return {
            "additionalProperties": False,
            "description": description,
            "properties": properties,
            "required": list(base["required"]),
            "title": title,
            "type": "object",
        }

    typed = (
        ("hold.updated", "HoldUpdatedEvent", "HoldUpdatedPayload"),
        ("receipt.final", "ReceiptFinalEvent", "ReceiptFinalPayload"),
        ("notice.acceptance", "NoticeAcceptanceEvent", "NoticeAcceptancePayload"),
    )
    mapping: dict[str, str] = {}
    one_of: list[dict[str, str]] = []
    for kind, event_name, payload_name in typed:
        components[event_name] = branch(
            event_name,
            f"Agent event whose kind is {kind}.",
            {"const": kind, "title": "Kind", "type": "string"},
            {"$ref": f"#/components/schemas/{payload_name}"},
        )
        ref = f"#/components/schemas/{event_name}"
        mapping[kind] = ref
        one_of.append({"$ref": ref})

    other_kinds = [kind for kind in get_args(EventKindName) if kind not in mapping]
    untyped_name = "UntypedAgentEvent"
    components[untyped_name] = branch(
        untyped_name,
        "Agent event whose payload carries no protocol amount.",
        {"enum": list(other_kinds), "title": "Kind", "type": "string"},
        {"additionalProperties": True, "title": "Payload", "type": "object"},
    )
    untyped_ref = f"#/components/schemas/{untyped_name}"
    for kind in other_kinds:
        mapping[kind] = untyped_ref
    one_of.append({"$ref": untyped_ref})
    components["AgentEvent"] = {
        "description": base.get(
            "description",
            "One durable-cursor event delivered by long-polling GET /agent/v1/events.",
        ),
        "discriminator": {"mapping": mapping, "propertyName": "kind"},
        "oneOf": one_of,
        "title": "AgentEvent",
    }


def export_openapi_schema() -> dict[str, Any]:
    """Export the deterministic OpenAPI schema dict for Local Agent API v1.

    Adds ``x-wwaa-capabilities`` and ``components.securitySchemes.BearerAuth``
    and removes FastAPI's unused default ``HTTPValidationError``/``ValidationError``
    entries because every error uses ``ProblemDetail`` (application/problem+json).
    """
    app = create_agent_api_app()
    schema = app.openapi()
    schema["x-wwaa-capabilities"] = list(CAPABILITIES)
    schema["info"]["x-specification-edition"] = SPECIFICATION_EDITION

    components = schema.setdefault("components", {})
    components["securitySchemes"] = {
        "BearerAuth": {
            "type": "http",
            "scheme": "bearer",
            "description": "Per-app bearer token scoped to a subset of read, draft, ingest, sealed.open.",
        }
    }
    schema["security"] = [{"BearerAuth": []}]

    # FastAPI adds 422 HTTPValidationError by default; this API uses ProblemDetail (400 SCHEMA_INVALID).
    schemas = components.setdefault("schemas", {})
    schemas.pop("HTTPValidationError", None)
    schemas.pop("ValidationError", None)
    # Ensure ProblemDetail is always included in components.schemas.
    if "ProblemDetail" not in schemas:
        schemas["ProblemDetail"] = ProblemDetail.model_json_schema(ref_template="#/components/schemas/{model}")
    for path, path_item in schema.get("paths", {}).items():
        for method, operation in path_item.items():
            if method.lower() not in {"get", "post", "put", "patch", "delete"}:
                continue
            responses = operation.get("responses", {})
            for status_key in list(responses):
                resp = responses[status_key]
                content = resp.get("content", {})
                if PROBLEM_MEDIA_TYPE in content:
                    content.pop("application/json", None)
                elif status_key == "422":
                    responses.pop("422", None)
            if path == f"{API_PREFIX}/sealed/{{sealed_id}}/open" and method.lower() == "post":
                resp_200 = responses.get("200")
                if resp_200 is not None:
                    resp_200["headers"] = {
                        "Cache-Control": {
                            "description": "Always no-store for opened sealed payloads.",
                            "schema": {"const": "no-store", "type": "string"},
                        }
                    }
            # Remove Authorization header from per-operation params (covered by BearerAuth security scheme).
            params = operation.get("parameters")
            if params:
                filtered = [
                    p for p in params if not (p.get("in") == "header" and p.get("name") == "Authorization")
                ]
                if filtered:
                    operation["parameters"] = filtered
                else:
                    operation.pop("parameters", None)
    _install_typed_event_union(schema)
    return schema


def serialize_openapi_schema(schema: dict[str, Any] | None = None) -> bytes:
    """Byte-stable ASCII JSON matching ``tools/gen_schemas.py``."""
    doc = export_openapi_schema() if schema is None else schema
    text = json.dumps(doc, indent=2, sort_keys=True, ensure_ascii=True) + "\n"
    return text.encode("ascii")


def main() -> None:
    """Emit the OpenAPI JSON snapshot to stdout (used by tools/gen_sdk.py)."""
    import sys

    sys.stdout.buffer.write(serialize_openapi_schema())


if __name__ == "__main__":
    main()

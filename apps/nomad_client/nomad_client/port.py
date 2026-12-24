"""Data port contract between Nomad's web layer and the owner's agent node.

Shaped after the Local Agent API v1 (docs/design/notes/appendix-A and
reference-C3) so the `wwaa_app_sdk`-backed adapter (`SdkNomadPort`) is a thin
translation layer with zero protocol logic, zero cryptography, and zero
monetary arithmetic.

Spec references (not copied; cited by page from the design notes):
- WWAA v5.3 p.366 (CLI-001/003): untrusted app submits unsigned DraftIntents.
- WWAA v5.3 p.368 (CLI-008): owner approvals render only on the owner console.
- WWAA v5.3 p.370-371 (CLI-017/018/020/024): active-state bundle import and
  completeness reporting.
- WWAA v5.3 p.279: coarse-region discovery and codes labelled
  "static, not person-bound".
- WWAA v5.3 p.224 & p.416: SPINE-BOM manifest and completeness labels.
"""

from __future__ import annotations

from typing import Literal, Protocol, runtime_checkable

from pydantic import BaseModel, ConfigDict, Field

DecisionKind = Literal["ALLOW", "DENY", "INDETERMINATE"]
DecisionSubState = Literal["NONE", "DISPATCHED", "CONFIRMED", "NEEDS_APPROVAL", "PENDING", "STALE"]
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
COVERAGE_BREACH = "COVERAGE_BREACH"
EQUIVOCATION_PROVEN = "EQUIVOCATION_PROVEN"


class NodeMeta(BaseModel):
    """Response shape for GET /agent/v1/meta."""

    model_config = ConfigDict(frozen=True)

    api_version: str = "v1"
    runtime_id: str
    openapi_digest: str
    action_kinds: list[str]
    capabilities: list[str]


class AmountView(BaseModel):
    """One node-written display amount with its API response provenance."""

    model_config = ConfigDict(frozen=True)

    amount: str
    display: str
    node_route: str
    node_pointer: str


class BudgetBreakdown(BaseModel):
    """Node-computed mandate budget breakdown; every figure is a micro-unit string."""

    model_config = ConfigDict(frozen=True)

    asset_id: str = "knc:fixture:wwaa-poc"
    exponent: int = 6
    cap_micro: AmountView
    settled_micro: AmountView
    active_holds_micro: AmountView
    carry_buffers_micro: AmountView | None
    fees_micro: AmountView | None
    unknown_reserved_micro: AmountView
    remaining_micro: AmountView


class MandateView(BaseModel):
    """Active mandate summary reported by GET /agent/v1/principal."""

    model_config = ConfigDict(frozen=True)

    mandate_id: str
    policy_epoch: int
    delegate_key_id: str
    allowed_actions: list[str]
    denied_actions: list[str]
    allowed_purposes: list[str]
    allowed_data_scopes: list[str]
    max_budget_micro: AmountView | None
    max_dispute_slice_micro: AmountView | None = None
    asset_id: str = "knc:fixture:wwaa-poc"
    exponent: int = 6
    expires_at: str
    status: str = "ACTIVE"


class PrincipalState(BaseModel):
    """Response shape for GET /agent/v1/principal."""

    model_config = ConfigDict(frozen=True)

    account_id: str
    owner_label: str
    delegate_key_id: str
    kem_key_id: str
    policy_epoch: int
    watermark_seq: int
    writer_fence_active: bool | None
    previous_client_fenced: bool | None
    previous_delegate_key_id: str | None = None
    mandates: list[MandateView]
    budget: BudgetBreakdown | None
    node_id: str | None = None


class BalanceView(BaseModel):
    """Account balance entry from GET /agent/v1/balances."""

    model_config = ConfigDict(frozen=True)

    kind: str
    asset_id: str = "knc:fixture:wwaa-poc"
    exponent: int = 6
    booked_micro: AmountView
    ref_epoch: int
    live_micro: AmountView


class OpenClaimView(BaseModel):
    """What one account is still owed after a coverage breach."""

    model_config = ConfigDict(frozen=True)

    owed_to: str
    amount_micro: AmountView
    secured_micro: AmountView


class HoldView(BaseModel):
    """Escrow hold entry from GET /agent/v1/holds."""

    model_config = ConfigDict(frozen=True)

    hold_id: str
    term_cid: str
    counterparty_id: str | None
    asset_id: str = "knc:fixture:wwaa-poc"
    exponent: int = 6
    principal_micro: AmountView
    carry_buffer_micro: AmountView
    total_locked_micro: AmountView
    live_value_micro: AmountView
    undisputed_micro: AmountView | None
    frozen_slice_micro: AmountView | None
    lien_micro: AmountView | None
    state: str
    max_hold_epochs: int
    dispute_id: str | None = None
    open_claims: list[OpenClaimView] = Field(default_factory=list)

    @property
    def breached(self) -> bool:
        """The hold closed with less than it owed. It is neither settled nor returned."""
        return self.state == COVERAGE_BREACH


class ApprovalHandoff(BaseModel):
    """Link-only handoff to the owner's trusted approval console (port 8088)."""

    model_config = ConfigDict(frozen=True)

    approval_request_digest: str
    approval_url: str
    kind: str
    expires_at: str


class DraftIntentInput(BaseModel):
    """Unsigned DraftIntent submitted to POST /agent/v1/drafts."""

    model_config = ConfigDict(frozen=True)

    suggested_action: str
    purpose: str
    data_scope: list[str] = Field(default_factory=list)
    counterparty_authority_id: str | None = None
    proposed_params: dict[str, object] = Field(default_factory=dict)


class DraftOutcome(BaseModel):
    """Broker evaluation result from POST /agent/v1/drafts."""

    model_config = ConfigDict(frozen=True)

    operation_id: str
    decision: DecisionKind
    sub_state: DecisionSubState = "NONE"
    reason_codes: list[str] = Field(default_factory=list)
    stage: OperationStage
    action_intent_digest: str | None
    approval: ApprovalHandoff | None = None
    signer_invoked: bool
    signer_call_count: int | None
    summary: str = ""


class OperationView(BaseModel):
    """Operation state returned by GET /agent/v1/operations/{id} and reconcile."""

    model_config = ConfigDict(frozen=True)

    operation_id: str
    original_operation_id: str
    action_kind: str
    stage: OperationStage
    decision: DecisionKind
    sub_state: DecisionSubState = "NONE"
    reason_codes: list[str] = Field(default_factory=list)
    term_cid: str | None = None
    action_intent_digest: str | None
    exposure_micro: AmountView | None = None
    asset_id: str = "knc:fixture:wwaa-poc"
    exponent: int = 6
    receipt_digests: list[str] = Field(default_factory=list)
    summary: str = ""
    reconcilable: bool = False


class NamedAmount(BaseModel):
    """One node-written amount with a plain name beside it."""

    model_config = ConfigDict(frozen=True)

    label: str
    amount_micro: AmountView


class EventItem(BaseModel):
    """Single item from GET /agent/v1/events."""

    model_config = ConfigDict(frozen=True)

    seq: int
    event_id: str
    kind: str
    operation_id: str | None = None
    episode_id: str | None = None
    verification: str = "VERIFIED"
    recorded_at: str | None
    summary: str
    counterparty_text: str | None = None
    counterparty_label: str = "from host, unverified"
    amounts: list[NamedAmount] = Field(default_factory=list)
    reason: str | None = None
    hold_id: str | None = None
    term_cid: str | None = None


class EventFeedPage(BaseModel):
    """Durable-cursor event page from GET /agent/v1/events."""

    model_config = ConfigDict(frozen=True)

    events: list[EventItem]
    next_cursor: str
    has_more: bool = False
    stream_complete: bool = False


class VerifierCheckItem(BaseModel):
    """One check line inside a bundle import verification report."""

    model_config = ConfigDict(frozen=True)

    check_name: str
    passed: bool
    detail: str


class VerifierReportView(BaseModel):
    """Independent verification report from either nomad-node or nomad-verify2."""

    model_config = ConfigDict(frozen=True)

    verifier_name: str
    implementation_note: str
    verdict: Literal["ALLOW", "DENY"]
    canonical_report_digest: str
    active_state_summary_digest: str
    checked_signatures: int
    checked_merkle_roots: int
    completeness_label: CompletenessLabel
    reason_codes: list[str] = Field(default_factory=list)
    checks: list[VerifierCheckItem] = Field(default_factory=list)


class LiabilityView(BaseModel):
    """Liability or unresolved effect carried over in an imported active-state bundle."""

    model_config = ConfigDict(frozen=True)

    label: str
    kind: str
    reference_id: str
    amount_micro: AmountView | None = None
    asset_id: str = "knc:fixture:wwaa-poc"
    exponent: int = 6
    status: str
    note: str = ""


class BundleImportView(BaseModel):
    """Bundle status; detailed dual-report fields exist only in the sample fixture."""

    model_config = ConfigDict(frozen=True)

    bundle_id: str
    state: Literal[
        "NONE",
        "PENDING",
        "NEEDS_APPROVAL",
        "IMPORTED",
        "REJECTED",
        "REFUSED_MISMATCH",
        "REFUSED_INVALID",
    ]
    read_only_mode: bool
    writer_fence_active: bool | None
    previous_client_fenced: bool | None = None
    previous_client_name: str | None = None
    previous_delegate_key_id: str | None = None
    new_delegate_key_id: str | None = None
    rebind_block_seq: int | None = None
    rebind_policy_epoch: int | None = None
    previous_policy_epoch: int | None = None
    watermark_seq: int | None = None
    unresolved_effects_digest: str | None = None
    manifest_digest: str | None = None
    items_verified: str | None = None
    writer_fence_digest: str | None = None
    report_primary: VerifierReportView | None = None
    report_secondary: VerifierReportView | None = None
    reports_byte_identical: bool
    carried_budget: BudgetBreakdown | None = None
    carried_holds: list[HoldView] = Field(default_factory=list)
    carried_liabilities: list[LiabilityView] = Field(default_factory=list)
    carried_unknown_ops: list[str] = Field(default_factory=list)
    residual_notes: list[str] = Field(default_factory=list)
    honesty_disclosure: str = ""


class SealedDeliveryRef(BaseModel):
    """Metadata reference for a sealed delivery (plaintext is never stored in lists)."""

    model_config = ConfigDict(frozen=True)

    sealed_id: str
    term_cid: str
    sender_authority_id: str
    status: Literal["READABLE", "RECEIVED", "UNREADABLE_OLD_KEY", "REVOKED"]
    access_label: str = "static, not person-bound"
    note: str
    received_at: str


class SealedPlaintext(BaseModel):
    """Plaintext returned by POST /agent/v1/sealed/{id}/open (no-store)."""

    model_config = ConfigDict(frozen=True)

    sealed_id: str
    term_cid: str
    plaintext: str
    access_label: str = "static, not person-bound"
    valid_window: str | None
    note: str = ""


class SpineBomView(BaseModel):
    """SPINE-BOM manifest from GET /agent/v1/spine/boms/{bom_revision_digest}."""

    model_config = ConfigDict(frozen=True)

    bom_revision_cid: str
    answer_digest: str
    manifest_digest: str
    observer_policy_digest: str
    evidence_graph_root: str
    evidence_timestamp: str
    depth_limit: int
    node_limit: int
    edge_limit: int
    unknown_dependencies: list[str] = Field(default_factory=list)
    revoked_dependencies: list[str] = Field(default_factory=list)
    completeness_label: CompletenessLabel
    royalty_policy_digest: str | None = None
    use_receipt_digests: list[str] = Field(default_factory=list)
    cited_revisions: list[str] = Field(default_factory=list)


class ReceiptLineItem(BaseModel):
    """One settlement posting line returned by the node."""

    model_config = ConfigDict(frozen=True)

    label: str
    party: str
    amount_micro: AmountView
    asset_id: str = "knc:fixture:wwaa-poc"
    exponent: int = 6


class ReceiptView(BaseModel):
    """Finalised or partial settlement receipt plus its SPINE-BOM."""

    model_config = ConfigDict(frozen=True)

    receipt_id: str
    stay_id: str | None
    term_cid: str
    block_seq: int | None
    finalized: bool
    status_label: str
    asset_id: str = "knc:fixture:wwaa-poc"
    exponent: int = 6
    total_locked_micro: AmountView
    payout_to_host_micro: AmountView | None
    refund_to_guest_micro: AmountView | None
    demurrage_to_commons_micro: AmountView | None
    net_guest_cost_micro: AmountView
    line_items: list[ReceiptLineItem]
    breached: bool = False
    breached_holds: list[HoldView] = Field(default_factory=list)
    bom: SpineBomView


class StayView(BaseModel):
    """Active stay view assembled from node holds, SPINE Episodes/State, and operations."""

    model_config = ConfigDict(frozen=True)

    stay_id: str | None
    source_kind: Literal["IMPORTED", "DIRECT_BOOKING"]
    term_cid: str
    hold_id: str | None
    host_authority_id: str
    host_fingerprint: str | None
    listing_title_untrusted: str
    listing_notes_untrusted: str | None
    region_coarse: str
    check_in: str | None
    check_out: str | None
    nights_label: str | None
    status_label: str
    undisputed_settled: bool
    dispute_open: bool
    asset_id: str = "knc:fixture:wwaa-poc"
    exponent: int = 6
    principal_micro: AmountView
    carry_buffer_micro: AmountView | None
    total_locked_micro: AmountView
    undisputed_micro: AmountView | None
    frozen_slice_micro: AmountView | None
    remaining_hold_after_checkout_micro: AmountView | None = None
    checkout_demurrage_micro: AmountView | None = None
    checkout_block_seq: int | None = None
    sealed_id: str | None = None
    receipt_id: str | None = None
    breached_holds: list[HoldView] = Field(default_factory=list)


class DisputeView(BaseModel):
    """Partial dispute state bound to pinned terms."""

    model_config = ConfigDict(frozen=True)

    dispute_id: str
    stay_id: str | None
    hold_id: str
    term_cid: str
    reason: str
    asset_id: str = "knc:fixture:wwaa-poc"
    exponent: int = 6
    total_hold_micro: AmountView | None
    undisputed_micro: AmountView | None
    frozen_slice_micro: AmountView
    pinned_rule_summary: str
    pinned_min_refund_micro: AmountView | None
    pinned_max_refund_micro: AmountView | None
    proposed_refund_principal_micro: AmountView | None
    proposed_refund_live_micro: AmountView | None
    proposed_host_award_micro: AmountView | None
    proposed_demurrage_micro: AmountView | None
    within_pinned_limits: bool | None
    counterparty_statement_untrusted: str
    status: Literal[
        "OPEN",
        "PROPOSED",
        "ACCEPTED_DRAFT_SUBMITTED",
        "RESOLVED",
        "PROVISIONAL_HOLD",
        "REVIEW_READY",
        "DECIDED",
        "DISPOSED",
        "CLOSED",
    ]
    resolved_block_seq: int | None = None
    last_draft: DraftOutcome | None = None


class OfferView(BaseModel):
    """Unverified listing offer discovered from a host node Episode."""

    model_config = ConfigDict(frozen=True)

    offer_id: str
    term_cid: str
    host_authority_id: str
    host_fingerprint: str | None
    region_coarse: str
    listing_title_untrusted: str
    listing_description_untrusted: str | None
    check_in: str | None
    check_out: str | None
    nights_label: str | None
    asset_id: str = "knc:fixture:wwaa-poc"
    exponent: int = 6
    stay_price_micro: AmountView
    damage_hold_micro: AmountView | None
    carry_buffer_micro: AmountView | None
    all_in_total_micro: AmountView
    lien_micro: AmountView | None
    release_rule_summary: str | None
    expires_at: str


class SearchResultView(BaseModel):
    """Discovery draft outcome and matching unverified offers."""

    model_config = ConfigDict(frozen=True)

    region_coarse: str
    check_in: str
    check_out: str
    shared_scope_chip: str = "shared: region only"
    draft_outcome: DraftOutcome
    offers: list[OfferView]


class MandateRequestInput(BaseModel):
    """Request shape for POST /agent/v1/mandate-requests."""

    model_config = ConfigDict(frozen=True)

    actions: list[str]
    purposes: list[str]
    data_scope: list[str]
    max_budget_micro: str
    duration_days: int
    deny_ai_training: bool = True


class TermsDraftInput(BaseModel):
    """Request shape for POST /agent/v1/terms-drafts."""

    model_config = ConfigDict(frozen=True)

    protocol_terms: dict[str, object]
    app_schema_cid: str
    app_terms: dict[str, object]


class TermsDraftResult(BaseModel):
    """Response shape for POST /agent/v1/terms-drafts."""

    model_config = ConfigDict(frozen=True)

    term_cid: str
    all_in_total_micro: AmountView
    asset_id: str = "knc:fixture:wwaa-poc"
    exponent: int = 6


@runtime_checkable
class NomadNodePort(Protocol):
    """Minimal data port of Local Agent API calls needed by Nomad's screens.

    Implementations:
    - `InMemoryNomadPort` (`fixture_port.py`): stateful fixture for tests and
      standalone demo mode.
    - `SdkNomadPort` (`sdk_port.py`): adapter over the frozen Local Agent API SDK.
    """

    def get_meta(self) -> NodeMeta: ...

    def get_principal(self) -> PrincipalState: ...

    def get_balances(self) -> list[BalanceView]: ...

    def list_holds(self) -> list[HoldView]: ...

    def request_mandate(
        self, req: MandateRequestInput, *, idempotency_key: str
    ) -> ApprovalHandoff: ...

    def create_terms_draft(
        self, req: TermsDraftInput, *, idempotency_key: str
    ) -> TermsDraftResult: ...

    def submit_draft(
        self, draft: DraftIntentInput, *, idempotency_key: str
    ) -> DraftOutcome: ...

    def list_operations(self) -> list[OperationView]: ...

    def get_operation(self, operation_id: str) -> OperationView | None: ...

    def reconcile_operation(
        self, operation_id: str, *, idempotency_key: str
    ) -> OperationView: ...

    def get_events(self, *, cursor: str | None = None) -> EventFeedPage: ...

    def submit_bundle_import(
        self, bundle_payload: str, *, idempotency_key: str
    ) -> BundleImportView: ...

    def get_latest_bundle_import(self) -> BundleImportView | None: ...

    def list_sealed_deliveries(self) -> list[SealedDeliveryRef]: ...

    def open_sealed(self, sealed_id: str, *, idempotency_key: str) -> SealedPlaintext: ...

    def get_bom(self, bom_revision_cid: str) -> SpineBomView | None: ...

    def get_active_stay(self) -> StayView | None: ...

    def get_active_dispute(self) -> DisputeView | None: ...

    def get_receipt(self, receipt_id: str | None = None) -> ReceiptView | None: ...

    def search_offers(
        self,
        *,
        region_coarse: str,
        check_in: str,
        check_out: str,
        idempotency_key: str,
    ) -> SearchResultView: ...

    def get_offer(self, offer_id: str) -> OfferView | None: ...

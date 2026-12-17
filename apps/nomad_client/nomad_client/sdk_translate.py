"""Pure translations from frozen Local Agent API models to Nomad view models.

The node owns identifiers, decisions and integer amount strings. These helpers
only copy, select and type-check those values; they never calculate money.
"""

from __future__ import annotations

from wwaa_app_sdk import (
    AgentEvent,
    BalanceEntry,
    BomResponse,
    BundleResponse,
    DraftDecisionResponse,
    HealthResponse,
    HoldEntry,
    MetaResponse,
    OperationResponse,
    PinnedTermsResponse,
    PrincipalResponse,
    SealedOpenResponse,
    SpineRevisionView,
)
from wwaa_app_sdk import ApprovalHandoff as SdkApprovalHandoff

from nomad_client.port import (
    ApprovalHandoff,
    BalanceView,
    BudgetBreakdown,
    BundleImportView,
    DraftOutcome,
    EventItem,
    HoldView,
    MandateView,
    NodeMeta,
    OfferView,
    OperationView,
    PrincipalState,
    SealedDeliveryRef,
    SealedPlaintext,
    SpineBomView,
)


def approval_view(value: SdkApprovalHandoff | None) -> ApprovalHandoff | None:
    """Copy an owner-console handoff without changing its node-issued link."""
    if value is None:
        return None
    return ApprovalHandoff(
        approval_request_digest=value.approval_request_digest,
        approval_url=value.url,
        kind=value.kind,
        expires_at=value.expires_at,
    )


def node_meta_view(meta: MetaResponse, health: HealthResponse) -> NodeMeta:
    """Combine API metadata with the node identity returned by health."""
    return NodeMeta(
        api_version=meta.api_version,
        runtime_id=health.node_id,
        openapi_digest=meta.openapi_digest,
        action_kinds=[item.value for item in meta.action_kinds],
        capabilities=list(meta.capabilities),
    )


def principal_view(value: PrincipalResponse) -> PrincipalState:
    """Project principal, active mandates and the first node-reported budget."""
    if not value.budgets:
        raise ValueError("node returned no mandate budget")
    budget = value.budgets[0]
    mandates = []
    for mandate in value.mandates:
        mandate_budget = next(
            (
                item
                for item in value.budgets
                if item.budget_authority_id == mandate.budget_authority_id
            ),
            budget,
        )
        mandates.append(
            MandateView(
                mandate_id=mandate.mandate_id,
                policy_epoch=int(value.policy_epoch),
                delegate_key_id=mandate.delegate_id,
                allowed_actions=[item.value for item in mandate.allowed_actions],
                denied_actions=[],
                allowed_purposes=list(mandate.purpose_rules),
                allowed_data_scopes=list(mandate.data_scope),
                max_budget_micro=mandate_budget.limit_amount,
                asset_id=mandate_budget.asset_id,
                exponent=mandate_budget.exponent,
                expires_at=mandate.expires_at,
            )
        )
    return PrincipalState(
        account_id=value.account_id,
        owner_label=value.account_id,
        delegate_key_id=value.mandates[0].delegate_id if value.mandates else "",
        kem_key_id="",
        policy_epoch=int(value.policy_epoch),
        watermark_seq=int(value.watermark),
        writer_fence_active=None,
        previous_client_fenced=None,
        mandates=mandates,
        budget=BudgetBreakdown(
            asset_id=budget.asset_id,
            exponent=budget.exponent,
            cap_micro=budget.limit_amount,
            settled_micro=budget.spent_amount,
            active_holds_micro=budget.held_amount,
            carry_buffers_micro=None,
            fees_micro=None,
            unknown_reserved_micro=budget.unknown_amount,
            remaining_micro=budget.remaining_amount,
        ),
        node_id=value.node_id,
    )


def balance_view(value: BalanceEntry) -> BalanceView:
    """Copy one node balance row."""
    return BalanceView(
        kind=value.kind,
        asset_id=value.asset_id,
        exponent=value.exponent,
        booked_micro=value.booked,
        ref_epoch=int(value.ref_epoch),
        live_micro=value.live,
    )


def hold_view(value: HoldEntry, *, counterparty_id: str | None = None) -> HoldView:
    """Copy one hold; API-absent dispute and lien fields stay absent."""
    return HoldView(
        hold_id=value.hold_id,
        term_cid=value.term_cid,
        counterparty_id=counterparty_id,
        asset_id=value.asset_id,
        exponent=value.exponent,
        principal_micro=value.principal_amount,
        carry_buffer_micro=value.carry_amount,
        total_locked_micro=value.locked_amount,
        live_value_micro=value.live_amount,
        undisputed_micro=None if value.frozen_slices else value.principal_amount,
        frozen_slice_micro=value.frozen_slices[0].amount if value.frozen_slices else None,
        lien_micro=None,
        state=value.state,
        max_hold_epochs=int(value.max_hold_epochs),
    )


def draft_view(value: DraftDecisionResponse) -> DraftOutcome:
    """Copy a gate outcome, preserving UNKNOWN and all reason codes."""
    return DraftOutcome(
        operation_id=value.operation_id,
        decision=value.decision.value,
        sub_state=value.sub_state.value if value.sub_state else "NONE",
        reason_codes=[item.value for item in value.reason_codes],
        stage=value.stage.value,
        action_intent_digest=value.action_intent_digest,
        approval=approval_view(value.approval),
        signer_invoked=value.signer_invoked,
        signer_call_count=None,
    )


def operation_view(value: OperationResponse) -> OperationView:
    """Copy an operation and mark only UNKNOWN operations as reconcilable."""
    return OperationView(
        operation_id=value.operation_id,
        original_operation_id=value.original_operation_id,
        action_kind=value.action_kind.value,
        stage=value.stage.value,
        decision=value.decision.value,
        sub_state=value.sub_state.value if value.sub_state else "NONE",
        reason_codes=[item.value for item in value.reason_codes],
        term_cid=value.term_cid,
        action_intent_digest=value.action_intent_digest,
        exposure_micro=value.exposure[0].amount if value.exposure else None,
        asset_id=value.exposure[0].asset_id if value.exposure else "knc:fixture:wwaa-poc",
        exponent=value.exposure[0].exponent if value.exposure else 6,
        receipt_digests=[item.receipt_digest for item in value.receipts],
        summary=", ".join(item.value for item in value.reason_codes),
        reconcilable=value.stage.value == "UNKNOWN",
    )


def event_view(value: AgentEvent) -> EventItem:
    """Copy feed metadata and expose only event payload text as untrusted text."""
    app_terms = value.payload.get("app_terms")
    counterparty_text = None
    if isinstance(app_terms, dict):
        body = app_terms.get("body")
        if isinstance(body, dict) and isinstance(body.get("title"), str):
            counterparty_text = body["title"]
    stage = value.payload.get("stage")
    return EventItem(
        seq=int(value.seq),
        event_id=value.event_id,
        kind=value.kind,
        operation_id=value.operation_id,
        episode_id=value.episode_id,
        verification="VERIFIED" if value.verification.verified else "UNVERIFIED",
        recorded_at=None,
        summary=stage if isinstance(stage, str) else value.kind,
        counterparty_text=counterparty_text,
    )


def sealed_ref_view(value: AgentEvent) -> SealedDeliveryRef | None:
    """Translate a sealed.received event; plaintext remains absent from lists."""
    if value.kind != "sealed.received" or not value.sealed_id or not value.term_cid:
        return None
    return SealedDeliveryRef(
        sealed_id=value.sealed_id,
        term_cid=value.term_cid,
        sender_authority_id=value.verification.sender_authority_id or "",
        status="RECEIVED",
        note="",
        received_at=value.seq,
    )


def sealed_plaintext_view(value: SealedOpenResponse) -> SealedPlaintext:
    """Copy an opened payload without retaining it in the adapter."""
    code = value.plaintext.get("access_code")
    if not isinstance(code, str):
        raise ValueError("node sealed payload has no access_code string")
    code_kind = value.plaintext.get("code_kind")
    label = "static, not person-bound" if code_kind == "static_not_person_bound" else str(code_kind or "")
    note = value.plaintext.get("note")
    valid_window = value.plaintext.get("valid_window")
    return SealedPlaintext(
        sealed_id=value.sealed_id,
        term_cid=value.term_cid,
        plaintext=code,
        access_label=label,
        valid_window=valid_window if isinstance(valid_window, str) else None,
        note=note if isinstance(note, str) else "",
    )


def bom_view(value: BomResponse) -> SpineBomView:
    """Copy a node-issued immutable SPINE-BOM manifest."""
    return SpineBomView(
        bom_revision_cid=value.bom_revision_digest,
        answer_digest=value.artifact.digest,
        manifest_digest=value.bom_revision_digest,
        observer_policy_digest=value.observer_policy_digest,
        evidence_graph_root=value.evidence_graph_root,
        evidence_timestamp=value.evidence_at,
        depth_limit=int(value.limits.max_depth),
        node_limit=int(value.limits.max_nodes),
        edge_limit=int(value.limits.max_edges),
        unknown_dependencies=[item.hint_digest for item in value.unknown_dependencies],
        revoked_dependencies=[item.withdrawal_digest for item in value.revoked_dependencies],
        completeness_label=value.completeness_label,
        royalty_policy_digest=value.royalty_policy_digest,
        use_receipt_digests=list(value.use_receipt_digests),
        cited_revisions=[item.ref.digest for item in value.dependencies],
    )


def offer_view(
    offer: SpineRevisionView,
    quote: SpineRevisionView,
    terms: PinnedTermsResponse,
) -> OfferView:
    """Join node returned offer and quote revisions without constructing ids."""
    term_cid = quote.payload.get("term_cid")
    if term_cid != terms.term_cid:
        raise ValueError("quote and pinned terms refer to different term_cid values")
    damage_hold = terms.hold_previews[1].principal_amount if len(terms.hold_previews) > 1 else None
    nights = offer.payload.get("nights")
    return OfferView(
        offer_id=offer.object_id,
        term_cid=terms.term_cid,
        host_authority_id=offer.author_principal,
        host_fingerprint=None,
        region_coarse=str(offer.payload.get("region_coarse", "")),
        listing_title_untrusted=str(offer.payload.get("title", "")),
        listing_description_untrusted=(
            offer.payload.get("description")
            if isinstance(offer.payload.get("description"), str)
            else None
        ),
        check_in=offer.payload.get("check_in") if isinstance(offer.payload.get("check_in"), str) else None,
        check_out=offer.payload.get("check_out") if isinstance(offer.payload.get("check_out"), str) else None,
        nights_label=f"{nights} nights" if isinstance(nights, int) else None,
        asset_id=terms.all_in_total.asset_id,
        exponent=terms.all_in_total.exponent,
        stay_price_micro=terms.protocol_terms.price,
        damage_hold_micro=damage_hold,
        carry_buffer_micro=None,
        all_in_total_micro=terms.all_in_total.amount,
        lien_micro=None,
        release_rule_summary=None,
        expires_at=quote.valid_to or "",
    )


def bundle_view(value: BundleResponse) -> BundleImportView:
    """Map only the bundle status and verification fields present in API v1."""
    report = value.import_report
    return BundleImportView(
        bundle_id=value.bundle_id,
        state=value.status,
        read_only_mode=value.status == "REJECTED",
        writer_fence_active=report.writer_fence is not None if report else None,
        manifest_digest=report.manifest_digest if report else None,
        items_verified=report.items_verified if report else None,
        writer_fence_digest=report.writer_fence if report else None,
        reports_byte_identical=report.verify2_equal if report else False,
    )

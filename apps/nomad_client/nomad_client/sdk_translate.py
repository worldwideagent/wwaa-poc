"""Pure translations from frozen Local Agent API models to Nomad view models.

Every display amount is copied from its required SDK ``*_display`` twin and
carries the response route and RFC 6901 pointer from which it was read.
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
    COVERAGE_BREACH,
    AmountView,
    ApprovalHandoff,
    BalanceView,
    BudgetBreakdown,
    BundleImportView,
    DisputeView,
    DraftOutcome,
    EventItem,
    HoldView,
    MandateView,
    NamedAmount,
    NodeMeta,
    OfferView,
    OpenClaimView,
    OperationView,
    PrincipalState,
    SealedDeliveryRef,
    SealedPlaintext,
    SpineBomView,
)

PRINCIPAL_ROUTE = "GET /agent/v1/principal"
BALANCES_ROUTE = "GET /agent/v1/balances"
HOLDS_ROUTE = "GET /agent/v1/holds"
EVENTS_ROUTE = "GET /agent/v1/events"
HOLD_FIGURE_LABELS = {
    "payee_amount": "Paid to host",
    "returned": "Paid back to guest",
    "rebate": "Unused carry paid back to guest",
    "demurrage": "Demurrage to commons",
    "breach_open": "Still owed",
    "breach_secured": "Of that, secured",
}


def terms_route(term_cid: str) -> str:
    """Concrete Local Agent route for one node-issued term id.

    The cid is the node's string, copied verbatim. A template such as
    ``{term_cid}`` is not a path the amount probe can fetch.
    """
    return f"GET /agent/v1/terms/{term_cid}"


def amount_view(amount: str, display: str, route: str, pointer: str) -> AmountView:
    """Carry an opaque integer and its node-written display with provenance."""
    return AmountView(amount=amount, display=display, node_route=route, node_pointer=pointer)


def event_amount(event: AgentEvent, index: int, field: str) -> AmountView | None:
    """Read one event display twin and preserve its exact response pointer."""
    amount = event.payload.get(field)
    display = event.payload.get(f"{field}_display")
    if not isinstance(amount, str) or not isinstance(display, str):
        return None
    return amount_view(amount, display, EVENTS_ROUTE, f"/events/{index}/payload/{field}_display")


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
    """Project principal data, including the valid no-mandate/no-budget state."""
    budget = value.budgets[0] if value.budgets else None
    mandates = []
    for mandate in value.mandates:
        mandate_budget = next(
            (
                item
                for item in value.budgets
                if item.budget_authority_id == mandate.budget_authority_id
            ),
            None,
        )
        max_budget = None
        if mandate_budget is not None:
            budget_index = value.budgets.index(mandate_budget)
            max_budget = amount_view(
                mandate_budget.limit_amount,
                mandate_budget.limit_amount_display,
                PRINCIPAL_ROUTE,
                f"/budgets/{budget_index}/limit_amount_display",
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
                max_budget_micro=max_budget,
                asset_id=mandate_budget.asset_id if mandate_budget else "knc:fixture:wwaa-poc",
                exponent=mandate_budget.exponent if mandate_budget else 6,
                expires_at=mandate.expires_at,
            )
        )
    budget_view = None
    if budget is not None:
        budget_view = BudgetBreakdown(
            asset_id=budget.asset_id,
            exponent=budget.exponent,
            cap_micro=amount_view(
                budget.limit_amount,
                budget.limit_amount_display,
                PRINCIPAL_ROUTE,
                "/budgets/0/limit_amount_display",
            ),
            settled_micro=amount_view(
                budget.spent_amount,
                budget.spent_amount_display,
                PRINCIPAL_ROUTE,
                "/budgets/0/spent_amount_display",
            ),
            active_holds_micro=amount_view(
                budget.held_amount,
                budget.held_amount_display,
                PRINCIPAL_ROUTE,
                "/budgets/0/held_amount_display",
            ),
            carry_buffers_micro=None,
            fees_micro=None,
            unknown_reserved_micro=amount_view(
                budget.unknown_amount,
                budget.unknown_amount_display,
                PRINCIPAL_ROUTE,
                "/budgets/0/unknown_amount_display",
            ),
            remaining_micro=amount_view(
                budget.remaining_amount,
                budget.remaining_amount_display,
                PRINCIPAL_ROUTE,
                "/budgets/0/remaining_amount_display",
            ),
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
        budget=budget_view,
        node_id=value.node_id,
    )


def balance_view(value: BalanceEntry, index: int = 0) -> BalanceView:
    """Copy one node balance row and its display provenance."""
    return BalanceView(
        kind=value.kind,
        asset_id=value.asset_id,
        exponent=value.exponent,
        booked_micro=amount_view(
            value.booked,
            value.booked_display,
            BALANCES_ROUTE,
            f"/balances/{index}/booked_display",
        ),
        ref_epoch=int(value.ref_epoch),
        live_micro=amount_view(
            value.live,
            value.live_display,
            BALANCES_ROUTE,
            f"/balances/{index}/live_display",
        ),
    )


def hold_view(
    value: HoldEntry,
    *,
    index: int = 0,
    counterparty_id: str | None = None,
) -> HoldView:
    """Copy one hold; API-absent dispute and lien fields stay absent."""
    return HoldView(
        hold_id=value.hold_id,
        term_cid=value.term_cid,
        counterparty_id=counterparty_id,
        asset_id=value.asset_id,
        exponent=value.exponent,
        principal_micro=amount_view(
            value.principal_amount,
            value.principal_amount_display,
            HOLDS_ROUTE,
            f"/holds/{index}/principal_amount_display",
        ),
        carry_buffer_micro=amount_view(
            value.carry_amount,
            value.carry_amount_display,
            HOLDS_ROUTE,
            f"/holds/{index}/carry_amount_display",
        ),
        total_locked_micro=amount_view(
            value.locked_amount,
            value.locked_amount_display,
            HOLDS_ROUTE,
            f"/holds/{index}/locked_amount_display",
        ),
        live_value_micro=amount_view(
            value.live_amount,
            value.live_amount_display,
            HOLDS_ROUTE,
            f"/holds/{index}/live_amount_display",
        ),
        undisputed_micro=None
        if value.frozen_slices or value.state == COVERAGE_BREACH
        else amount_view(
            value.principal_amount,
            value.principal_amount_display,
            HOLDS_ROUTE,
            f"/holds/{index}/principal_amount_display",
        ),
        frozen_slice_micro=(
            amount_view(
                value.frozen_slices[0].amount,
                value.frozen_slices[0].amount_display,
                HOLDS_ROUTE,
                f"/holds/{index}/frozen_slices/0/amount_display",
            )
            if value.frozen_slices
            else None
        ),
        lien_micro=None,
        state=value.state,
        max_hold_epochs=int(value.max_hold_epochs),
        open_claims=[
            OpenClaimView(
                owed_to=claim.account_ref.removeprefix("spendable:"),
                amount_micro=amount_view(
                    claim.amount,
                    claim.amount_display,
                    HOLDS_ROUTE,
                    f"/holds/{index}/open_claims/{number}/amount_display",
                ),
                secured_micro=amount_view(
                    claim.secured_amount,
                    claim.secured_amount_display,
                    HOLDS_ROUTE,
                    f"/holds/{index}/open_claims/{number}/secured_amount_display",
                ),
            )
            for number, claim in enumerate(value.open_claims)
        ],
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


def operation_view(value: OperationResponse, *, index: int = 0) -> OperationView:
    """Copy an operation and mark only UNKNOWN operations as reconcilable."""
    exposure = None
    if value.exposure:
        exposure = amount_view(
            value.exposure[0].amount,
            value.exposure[0].amount_display,
            "GET /agent/v1/operations",
            f"/operations/{index}/exposure/0/amount_display",
        )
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
        exposure_micro=exposure,
        asset_id=value.exposure[0].asset_id if value.exposure else "knc:fixture:wwaa-poc",
        exponent=value.exposure[0].exponent if value.exposure else 6,
        receipt_digests=[item.receipt_digest for item in value.receipts],
        summary=", ".join(item.value for item in value.reason_codes),
        reconcilable=value.stage.value == "UNKNOWN",
    )


def is_breach(event: AgentEvent) -> bool:
    """Whether the event reports a hold that closed with less than it owed."""
    return event.kind == "hold.updated" and event.payload.get("state") == COVERAGE_BREACH


def _hold_ending(event: AgentEvent) -> tuple[str, tuple[str, ...]] | None:
    """Name a hold that did not simply settle or go back, and the figures that tell the rest."""
    if event.kind != "hold.updated":
        return None
    if is_breach(event):
        return (
            "Coverage breach: the hold closed with less than it owed.",
            ("payee_amount", "returned", "breach_open", "breach_secured"),
        )
    other = {"RELEASED": "payee_amount", "SETTLED": "returned"}.get(str(event.payload.get("state")), "")
    if event.payload.get(other) not in (None, "0"):
        return "The hold was divided between host and guest.", ("payee_amount", "returned")
    return None


def event_view(value: AgentEvent, index: int = 0) -> EventItem:
    """Copy feed metadata and expose only event payload text as untrusted text."""
    app_terms = value.payload.get("app_terms")
    counterparty_text = None
    if isinstance(app_terms, dict):
        body = app_terms.get("body")
        if isinstance(body, dict) and isinstance(body.get("title"), str):
            counterparty_text = body["title"]
    stage = value.payload.get("stage")
    summary, fields = _hold_ending(value) or (stage if isinstance(stage, str) else value.kind, ())
    reason, hold_id = value.payload.get("reason"), value.payload.get("hold_id")
    return EventItem(
        seq=int(value.seq),
        event_id=value.event_id,
        kind=value.kind,
        operation_id=value.operation_id,
        episode_id=value.episode_id,
        verification="VERIFIED" if value.verification.verified else "UNVERIFIED",
        recorded_at=None,
        summary=summary,
        counterparty_text=counterparty_text,
        reason=reason if isinstance(reason, str) else None,
        hold_id=hold_id if isinstance(hold_id, str) else None,
        term_cid=value.term_cid,
        amounts=[
            NamedAmount(label=HOLD_FIGURE_LABELS[field], amount_micro=amount)
            for field in fields
            if (amount := event_amount(value, index, field)) is not None
        ],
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
    damage_hold = None
    if len(terms.hold_previews) > 1:
        damage_hold = amount_view(
            terms.hold_previews[1].principal_amount,
            terms.hold_previews[1].principal_amount_display,
            terms_route(terms.term_cid),
            "/hold_previews/1/principal_amount_display",
        )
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
        stay_price_micro=amount_view(
            terms.protocol_terms.price,
            terms.protocol_terms.price_display,
            terms_route(terms.term_cid),
            "/protocol_terms/price_display",
        ),
        damage_hold_micro=damage_hold,
        carry_buffer_micro=None,
        all_in_total_micro=amount_view(
            terms.all_in_total.amount,
            terms.all_in_total.amount_display,
            terms_route(terms.term_cid),
            "/all_in_total/amount_display",
        ),
        lien_micro=None,
        release_rule_summary=None,
        expires_at=quote.valid_to or "",
    )


def dispute_view(event: AgentEvent) -> DisputeView | None:
    """Map the structured notice.dispute projection without inventing totals."""
    dispute = event.dispute
    if dispute is None or not event.term_cid:
        return None
    return DisputeView(
        dispute_id=dispute.case_id,
        stay_id=None,
        hold_id=dispute.hold_id,
        term_cid=event.term_cid,
        reason=dispute.alleged_rule or dispute.state,
        asset_id=dispute.asset_id,
        exponent=dispute.exponent,
        total_hold_micro=None,
        undisputed_micro=None,
        frozen_slice_micro=amount_view(
            dispute.disputed_amount,
            dispute.disputed_amount_display,
            EVENTS_ROUTE,
            f"/events/{int(event.seq) - 1}/dispute/disputed_amount_display",
        ),
        pinned_rule_summary="",
        pinned_min_refund_micro=None,
        pinned_max_refund_micro=None,
        proposed_refund_principal_micro=None,
        proposed_refund_live_micro=None,
        proposed_host_award_micro=None,
        proposed_demurrage_micro=None,
        within_pinned_limits=None,
        counterparty_statement_untrusted="",
        status=dispute.state,
        resolved_block_seq=(
            int(event.verification.checkpoint_seq) if event.verification.checkpoint_seq else None
        ),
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

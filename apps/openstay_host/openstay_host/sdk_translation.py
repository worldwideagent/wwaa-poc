"""Lossless translations between frozen SDK models and host screen models."""

from typing import Any

from wwaa_app_sdk import (
    AgentEvent,
    AppTermsObject,
    DraftDecisionResponse,
    OperationResponse,
    PinnedTermsResponse,
    SealedCreateResponse,
    SpineRevisionView,
    TermsHoldLine,
)

from .models import (
    AppTerms,
    Decision,
    DisplayAmount,
    Event,
    EventFigure,
    HoldTerms,
    Listing,
    OfferTerms,
    Operation,
    OperationStage,
    Terms,
    TermsDraft,
    TermsValue,
)

_EVENT_LABELS = {
    "request.quote": "Quote request received",
    "request.sealed_delivery": "Sealed-delivery request received",
    "request.observation": "Observation request received",
    "notice.acceptance": "Accepted quote",
    "hold.updated": "Hold update",
    "operation.updated": "Operation update",
    "receipt.final": "Final receipt",
    "sealed.received": "Sealed delivery received",
}
_TERMS_ROUTE = "GET /agent/v1/terms"
_EVENTS_ROUTE = "GET /agent/v1/events"
_EVENT_DISPLAY_LABELS = {
    "principal_amount_display": "Hold principal",
    "locked_amount_display": "Locked total",
    "max_total_display": "Accepted maximum total",
}


def display_amount(display: str, route: str, pointer: str) -> DisplayAmount:
    """Bind one verbatim node display string to its response location."""
    return DisplayAmount(display=display, route=route, pointer=pointer)


def terms_from_sdk(pinned: PinnedTermsResponse) -> Terms:
    """Copy the node-issued terms reference and all-in display string."""
    return Terms(
        term_cid=pinned.term_cid,
        all_in_total=display_amount(
            pinned.all_in_total.amount_display,
            f"{_TERMS_ROUTE}/{pinned.term_cid}",
            "/all_in_total/amount_display",
        ),
    )


def offer_terms_from_sdk(pinned: PinnedTermsResponse) -> OfferTerms:
    """Copy typed terms inputs and their parallel display strings."""
    source = pinned.protocol_terms
    route = f"{_TERMS_ROUTE}/{pinned.term_cid}"
    return OfferTerms(
        price=TermsValue(asset_id=source.asset_id, exponent=source.exponent, amount=source.price),
        price_display=display_amount(source.price_display, route, "/protocol_terms/price_display"),
        holds=tuple(
            HoldTerms(
                hold_id=hold.hold_id,
                amount=TermsValue(
                    asset_id=source.asset_id,
                    exponent=source.exponent,
                    amount=hold.amount,
                ),
                amount_display=display_amount(
                    hold.amount_display,
                    route,
                    f"/protocol_terms/holds/{index}/amount_display",
                ),
                release_rule_digest=hold.release_rule_digest,
                max_hold_epochs=hold.max_hold_epochs,
                default_action=hold.default_action,
                claim_window_epochs=hold.claim_window_epochs,
                settle_slot=hold.settle_slot,
            )
            for index, hold in enumerate(source.holds)
        ),
        observation_slots=tuple(source.observation_slots),
        completion_predicate_digest=source.completion_predicate_digest,
        dispute_policy_digest=source.dispute_policy_digest,
        bond_ref=source.bond_ref,
    )


def listing_from_sdk(
    pinned: PinnedTermsResponse,
    *,
    revision: SpineRevisionView | None,
    published: bool,
    has_mandate: bool = True,
) -> Listing:
    """Project an offer and its node memory metadata for the listing editor."""
    body: dict[str, Any] = dict(pinned.app_terms.body)
    return Listing(
        title=str(body.get("title", "")),
        description=str(body.get("description", "")),
        coarse_region=str(body.get("coarse_region", body.get("region_coarse", ""))),
        terms_draft=TermsDraft(
            protocol_terms=offer_terms_from_sdk(pinned),
            app_terms=_app_terms(pinned.app_terms),
        ),
        revision=revision.revision_digest if revision else "No memory revision returned",
        memory_status=revision.status if revision else None,
        term_cid=pinned.term_cid,
        all_in_total=terms_from_sdk(pinned).all_in_total,
        published=published,
        has_mandate=has_mandate,
    )


def hold_line_to_sdk(hold: HoldTerms) -> TermsHoldLine:
    """Copy one hold line into the generated request model."""
    return TermsHoldLine(
        hold_id=hold.hold_id,
        amount=hold.amount.amount,
        release_rule_digest=hold.release_rule_digest,
        max_hold_epochs=hold.max_hold_epochs,
        default_action=hold.default_action,
        claim_window_epochs=hold.claim_window_epochs,
        settle_slot=hold.settle_slot,
    )


def app_terms_to_sdk(app_terms: AppTerms, app_schema_cid: str) -> AppTermsObject:
    """Put all application-domain fields in the opaque app-terms body."""
    return AppTermsObject(app_schema_cid=app_schema_cid, body=dict(app_terms.body))


def operation_from_draft(response: DraftDecisionResponse) -> Operation:
    """Copy the evaluated draft outcome returned by the node."""
    return Operation(
        operation_id=response.operation_id,
        stage=OperationStage(response.stage.value),
        decision=Decision(response.decision.value),
        sub_state=response.sub_state.value if response.sub_state else None,
        reason_codes=tuple(reason.value for reason in response.reason_codes),
        original_operation_id=response.original_operation_id,
        action_intent_digest=response.action_intent_digest,
        term_cid=response.term_cid,
        exposure=None,
        receipts=(),
        next_poll_ms=response.next_poll_ms,
    )


def operation_from_sdk(response: OperationResponse) -> Operation:
    """Copy a full operation read, including display provenance and receipt identifiers."""
    exposure = response.exposure[0] if response.exposure else None
    return Operation(
        operation_id=response.operation_id,
        stage=OperationStage(response.stage.value),
        decision=Decision(response.decision.value),
        sub_state=response.sub_state.value if response.sub_state else None,
        reason_codes=tuple(reason.value for reason in response.reason_codes),
        original_operation_id=response.original_operation_id,
        action_intent_digest=response.action_intent_digest,
        term_cid=response.term_cid,
        exposure=display_amount(
            exposure.amount_display,
            f"GET /agent/v1/operations/{response.operation_id}",
            "/exposure/0/amount_display",
        )
        if exposure
        else None,
        receipts=tuple(receipt.receipt_digest for receipt in response.receipts),
        next_poll_ms=response.next_poll_ms,
    )


def operation_from_sealed(response: SealedCreateResponse) -> Operation:
    """Copy the sealed-delivery outcome without inventing a missing operation read."""
    return Operation(
        operation_id=response.operation_id,
        stage=OperationStage(response.stage.value),
        decision=Decision(response.decision.value),
        sub_state=response.sub_state.value if response.sub_state else None,
        reason_codes=tuple(reason.value for reason in response.reason_codes),
        original_operation_id=response.operation_id,
        action_intent_digest=None,
        term_cid=None,
        exposure=None,
        receipts=(),
        next_poll_ms=None,
    )


def event_from_sdk(event: AgentEvent, app_schema_cid: str) -> Event:
    """Copy one polled event and keep its node-issued references verbatim."""
    payload = dict(event.payload)
    app_terms = payload.get("app_terms")
    if isinstance(app_terms, dict) and isinstance(app_terms.get("body"), dict):
        body = app_terms["body"]
        app_schema = str(app_terms.get("app_schema_cid", app_schema_cid))
    else:
        body = payload
        app_schema = app_schema_cid
    text = (
        payload.get("counterparty_text")
        or payload.get("summary")
        or body.get("title")
        or _EVENT_LABELS.get(event.kind, "Node event")
    )
    sequence = int(event.seq)
    response_index = sequence - 1
    figures = tuple(
        EventFigure(
            label=label,
            amount=display_amount(
                payload[key],
                _EVENTS_ROUTE,
                f"/events/{response_index}/payload/{key}",
            ),
        )
        for key, label in _EVENT_DISPLAY_LABELS.items()
        if isinstance(payload.get(key), str)
    )
    return Event(
        seq=sequence,
        event_id=event.event_id,
        kind=event.kind,
        operation_id=event.operation_id,
        episode_id=event.episode_id,
        verification="VERIFIED" if event.verification.verified else "UNVERIFIED",
        app_schema_cid=app_schema,
        deadline=event.deadline,
        counterparty_authority_id=event.verification.sender_authority_id,
        counterparty_text=str(text),
        term_cid=event.term_cid,
        sealed_id=event.sealed_id,
        payload=payload,
        response_index=response_index,
        display_amounts=figures,
    )


def _app_terms(value: AppTermsObject) -> AppTerms:
    return AppTerms(app_schema_cid=value.app_schema_cid, body=dict(value.body))


__all__ = [
    "app_terms_to_sdk",
    "display_amount",
    "event_from_sdk",
    "hold_line_to_sdk",
    "listing_from_sdk",
    "operation_from_draft",
    "operation_from_sealed",
    "operation_from_sdk",
    "terms_from_sdk",
]

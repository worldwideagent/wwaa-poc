"""Project a payee node's event feed into one stay story."""

from collections.abc import Mapping, Sequence
from dataclasses import dataclass

from .models import (
    Decision,
    DisplayAmount,
    Event,
    EventFigure,
    HoldView,
    Listing,
    Operation,
    OperationStage,
    event_label,
)

_LEDGER_ISSUER = "ledger-sequencer"
_CONFIRMED_STAGES = frozenset({OperationStage.CONFIRMED.value, OperationStage.SETTLED.value})
_FINAL_HOLD_STATES = frozenset({"OPEN", "FROZEN", "SETTLED", "RELEASED"})
_ACCEPTED_TOTAL = "Accepted maximum total"
_PAYEE = "Stay settlement to Alex"
_DEMURRAGE = "Demurrage to commons"
_STORY_ROLES = frozenset(
    {
        "quote_request",
        "quote_issued",
        "accepted",
        "booking",
        "door",
        "checkout",
        "settled",
        "released",
        "observation",
    }
)

Pair = tuple[Event, Operation | None]


@dataclass(frozen=True, slots=True)
class LinePart:
    """One piece of a story line. An amount is rendered by the shared amount template."""

    text: str = ""
    amount: DisplayAmount | None = None


@dataclass(frozen=True, slots=True)
class StoryLine:
    """One step the node has actually reported, in story order."""

    step: str
    parts: tuple[LinePart, ...] = ()
    state_word: str | None = None
    guest: str = ""


@dataclass(frozen=True, slots=True)
class QuotePanel:
    """A quote request the host can answer once the offer is published."""

    event: Event
    can_issue: bool


@dataclass(frozen=True, slots=True)
class ObservationPanel:
    """A co-signature draft. Hidden by the caller once the stay is already co-signed."""

    event: Event
    slot: str


@dataclass(frozen=True, slots=True)
class UnknownPanel:
    """An operation whose effect the node has not resolved. It stays outside the collapse."""

    event: Event
    operation: Operation
    figures: tuple[EventFigure, ...]


@dataclass(frozen=True, slots=True)
class ActivityItem:
    """A node event that is not one of the stay's story steps."""

    label: str
    provenance: str
    decision: str | None
    stage: str | None
    status_missing: bool
    figures: tuple[EventFigure, ...]
    untrusted: str | None
    kind: str


@dataclass(frozen=True, slots=True)
class StayView:
    """The stay card: story lines, the actions they unlock, and collapsed noise."""

    term_cid: str
    title: str
    guest: str
    lines: tuple[StoryLine, ...]
    untrusted: tuple[str, ...]
    quotes: tuple[QuotePanel, ...]
    access_event_id: str | None
    access_episode_id: str
    access_recipient: str
    access_sent: bool
    access_another: bool
    observations: tuple[ObservationPanel, ...]
    unknowns: tuple[UnknownPanel, ...]
    figures: tuple[EventFigure, ...]
    activity: tuple[ActivityItem, ...]


def _payload_text(event: Event, key: str) -> str | None:
    value = event.payload.get(key)
    return value if isinstance(value, str) and value else None


def _figure(event: Event, label: str) -> DisplayAmount | None:
    for figure in event.display_amounts:
        if figure.label == label:
            return figure.amount
    return None


def _provenance(event: Event, account_id: str | None) -> str:
    sender = event.sender_authority_id or event.counterparty_authority_id
    if sender == _LEDGER_ISSUER:
        return "from ledger, verified"
    if sender is None or (account_id is not None and sender == account_id):
        return "your node"
    status = "verified" if event.verified else "unverified"
    return f"from {sender}, {status}"


def _confirmed_action(event: Event, operation: Operation | None, action_kind: str) -> bool:
    """True when this operation update is a confirmed, non-denied action of one kind."""
    if event.kind != "operation.updated" or _payload_text(event, "action_kind") != action_kind:
        return False
    stage = _payload_text(event, "stage")
    if stage is None and operation is not None:
        stage = operation.stage.value
    decision = _payload_text(event, "decision")
    if decision is None and operation is not None:
        decision = operation.decision.value
    return stage in _CONFIRMED_STAGES and decision != Decision.DENY.value


def _term_allows_another_delivery(
    term_cid: str,
    holds: Sequence[HoldView],
    events: Sequence[Event],
) -> bool:
    """A second sealed delivery is signed only while a hold for the term is finalized."""
    if any(hold.term_cid == term_cid and hold.state in _FINAL_HOLD_STATES for hold in holds):
        return True
    for event in events:
        if event.kind != "hold.updated" or event.term_cid != term_cid:
            continue
        if _payload_text(event, "state") in _FINAL_HOLD_STATES:
            return True
    return False


def _visible_text(event: Event) -> str | None:
    text = event.counterparty_text.strip()
    if not text or text in {event_label(event.kind), "Node event"}:
        return None
    return text


def _status_missing(event: Event, operation: Operation | None) -> bool:
    """Operation updates are the only events that are expected to carry a status."""
    if event.kind != "operation.updated" or operation is not None:
        return False
    return _payload_text(event, "stage") is None and _payload_text(event, "decision") is None


def _decision(event: Event, operation: Operation | None) -> str | None:
    if operation is not None:
        return operation.decision.value
    return _payload_text(event, "decision")


def _stage(event: Event, operation: Operation | None) -> str | None:
    if operation is not None:
        return operation.stage.value
    return _payload_text(event, "stage")


def _observation_slot(event: Event, listing: Listing) -> str:
    slot = event.payload.get("slot")
    if isinstance(slot, str) and slot:
        return slot
    draft = listing.terms_draft
    if draft is None or not draft.protocol_terms.observation_slots:
        return ""
    return draft.protocol_terms.observation_slots[0]


def _role(event: Event, operation: Operation | None, listing: Listing, *, fixture_mode: bool) -> str:
    if event.kind == "request.quote":
        return "quote_request"
    if event.kind == "notice.acceptance":
        return "accepted"
    if event.kind == "request.observation":
        return "observation"
    if fixture_mode and event.kind == "sealed.received" and listing.terms_draft is not None:
        return "observation"
    if _confirmed_action(event, operation, "QUOTE_OFFER") or _confirmed_action(event, operation, "QUOTE"):
        return "quote_issued"
    if _confirmed_action(event, operation, "DELIVER_SEALED"):
        return "door"
    if _confirmed_action(event, operation, "OBSERVE"):
        return "checkout"
    if event.kind == "hold.updated":
        state = _payload_text(event, "state")
        if state == "OPEN":
            return "booking"
        if state == "SETTLED":
            return "settled"
        if state == "RELEASED":
            return "released"
    return "other"


def _hold_tokens(event: Event) -> tuple[str, ...]:
    raw = event.payload.get("hold_ids")
    if isinstance(raw, list):
        found = tuple(item for item in raw if isinstance(item, str) and item)
        if found:
            return found
    one = _payload_text(event, "hold_id")
    if one:
        return (one,)
    return ()


def _shared_provenance(events: Sequence[Event], account_id: str | None) -> str:
    provenances = [_provenance(event, account_id) for event in events]
    unique = list(dict.fromkeys(provenances))
    if len(unique) == 1:
        return unique[0]
    if provenances and all(item == "from ledger, verified" for item in provenances):
        return "from ledger, verified"
    return unique[0]


def _booking_text(events: Sequence[Event], account_id: str | None) -> str:
    tokens: list[str] = []
    anonymous = 0
    for event in events:
        found = _hold_tokens(event)
        if not found:
            anonymous += 1
        for hold_id in found:
            if hold_id not in tokens:
                tokens.append(hold_id)
    provenance = _shared_provenance(events, account_id)
    if len(tokens) + anonymous >= 2:
        return f"Booking paid (both holds, {provenance})"
    return f"Booking paid ({provenance})"


def _stay_settled(term_cid: str | None, holds: Sequence[HoldView], pairs: Sequence[Pair]) -> bool:
    """True once the stay hold is SETTLED on the hold list or on a hold event."""
    for hold in holds:
        if hold.state != "SETTLED":
            continue
        if term_cid is None or hold.term_cid == term_cid:
            return True
    for event, _operation in pairs:
        if event.kind != "hold.updated" or _payload_text(event, "state") != "SETTLED":
            continue
        if term_cid is None or event.term_cid == term_cid:
            return True
    return False


def _guest_name(acceptance: Event | None, pairs: Sequence[Pair]) -> str:
    if acceptance is not None and acceptance.counterparty_authority_id:
        return acceptance.counterparty_authority_id
    for event, _operation in pairs:
        if event.kind == "request.quote" and event.counterparty_authority_id:
            return event.counterparty_authority_id
    return ""


def _title(listing: Listing, acceptance: Event | None) -> str:
    term_cid = acceptance.term_cid if acceptance is not None else None
    if term_cid and listing.term_cid == term_cid and listing.title:
        return listing.title
    return "Stay"


def _settlement_event(events: Sequence[Event]) -> Event | None:
    for event in events:
        if _figure(event, _PAYEE) is not None and _figure(event, _DEMURRAGE) is not None:
            return event
    return events[0] if events else None


def _activity_item(event: Event, operation: Operation | None, account_id: str | None) -> ActivityItem:
    return ActivityItem(
        label=event_label(event.kind),
        provenance=_provenance(event, account_id),
        decision=_decision(event, operation),
        stage=_stage(event, operation),
        status_missing=_status_missing(event, operation),
        figures=event.display_amounts,
        untrusted=_visible_text(event),
        kind=event.kind,
    )


def _build(
    pairs: Sequence[Pair],
    acceptance: Event | None,
    listing: Listing,
    holds: Sequence[HoldView],
    account_id: str | None,
    *,
    fixture_mode: bool,
) -> StayView:
    quote_requests: list[Event] = []
    issued = False
    booking_events: list[Event] = []
    door = False
    checkout = False
    settled_events: list[Event] = []
    released_events: list[Event] = []
    observation_events: list[Event] = []
    unknowns: list[UnknownPanel] = []
    activity: list[ActivityItem] = []
    figure_events: list[Event] = []
    for event, operation in pairs:
        role = _role(event, operation, listing, fixture_mode=fixture_mode)
        if role == "quote_request":
            quote_requests.append(event)
        elif role == "quote_issued":
            issued = True
        elif role == "booking":
            booking_events.append(event)
        elif role == "door":
            door = True
        elif role == "checkout":
            checkout = True
        elif role == "settled":
            settled_events.append(event)
        elif role == "released":
            released_events.append(event)
        elif role == "observation":
            observation_events.append(event)
        unknown = operation is not None and operation.stage == OperationStage.UNKNOWN
        if unknown and operation is not None:
            unknowns.append(UnknownPanel(event=event, operation=operation, figures=event.display_amounts))
        elif role not in _STORY_ROLES:
            activity.append(_activity_item(event, operation, account_id))
        else:
            figure_events.append(event)

    guest = _guest_name(acceptance, pairs)
    named = guest or "the guest"
    lines: list[StoryLine] = []
    if quote_requests:
        latest = quote_requests[-1]
        lines.append(
            StoryLine(
                "quote_request",
                (LinePart(f"Quote request received ({_provenance(latest, account_id)})"),),
            )
        )
    if issued:
        lines.append(StoryLine("quote_issued", (LinePart("Quote issued"),)))
    consumed: set[tuple[str, str]] = set()
    if acceptance is not None:
        total = _figure(acceptance, _ACCEPTED_TOTAL)
        if total is None:
            lines.append(StoryLine("accepted", (LinePart("Accepted quote"),)))
        else:
            consumed.add((acceptance.event_id, _ACCEPTED_TOTAL))
            lines.append(
                StoryLine(
                    "accepted",
                    (LinePart("Accepted quote ("), LinePart(amount=total), LinePart(")")),
                )
            )
    if booking_events:
        lines.append(StoryLine("booking", (LinePart(_booking_text(booking_events, account_id)),)))
    if door and acceptance is not None:
        lines.append(StoryLine("door", guest=named))
    if checkout:
        lines.append(StoryLine("checkout", (LinePart("Checkout co-signed"),)))
    settlement = _settlement_event(settled_events)
    if settlement is not None:
        payee = _figure(settlement, _PAYEE)
        demurrage = _figure(settlement, _DEMURRAGE)
        if payee is not None and demurrage is not None:
            consumed.add((settlement.event_id, _PAYEE))
            consumed.add((settlement.event_id, _DEMURRAGE))
            parts = (
                LinePart("Stay hold settled: "),
                LinePart(amount=payee),
                LinePart(" to you · demurrage "),
                LinePart(amount=demurrage),
                LinePart(" to commons"),
            )
        else:
            parts = (LinePart("Stay hold settled"),)
        lines.append(StoryLine("settled", parts, state_word="SETTLED"))
    if released_events:
        lines.append(
            StoryLine(
                "released",
                (LinePart(f"Refundable hold returned to {named}"),),
                state_word="RELEASED",
            )
        )
    figures = tuple(
        figure
        for event in figure_events
        for figure in event.display_amounts
        if (event.event_id, figure.label) not in consumed
    )
    term_cid = acceptance.term_cid if acceptance is not None and acceptance.term_cid else ""
    sent = door and acceptance is not None
    hide_observation = checkout or _stay_settled(term_cid or None, holds, pairs)
    if hide_observation:
        observation_events.clear()
    return StayView(
        term_cid=term_cid,
        title=_title(listing, acceptance),
        guest=guest,
        lines=tuple(lines),
        untrusted=tuple(
            text for event in quote_requests if (text := _visible_text(event)) is not None
        ),
        quotes=tuple(QuotePanel(event=event, can_issue=listing.term_cid is not None) for event in quote_requests),
        access_event_id=acceptance.event_id if acceptance is not None else None,
        access_episode_id=(acceptance.episode_id or "") if acceptance is not None else "",
        access_recipient=guest,
        access_sent=sent,
        access_another=sent and _term_allows_another_delivery(term_cid, holds, tuple(event for event, _ in pairs)),
        observations=tuple(
            ObservationPanel(event=event, slot=_observation_slot(event, listing)) for event in observation_events
        ),
        unknowns=tuple(unknowns),
        figures=figures,
        activity=tuple(activity),
    )


def _quiet(stay: StayView) -> bool:
    return not any(
        (
            stay.lines,
            stay.untrusted,
            stay.quotes,
            stay.observations,
            stay.unknowns,
            stay.figures,
            stay.access_event_id,
        )
    )


def project_inbox(
    events: Sequence[Event],
    operations: Mapping[str, Operation | None],
    listing: Listing,
    holds: Sequence[HoldView],
    account_id: str | None,
    *,
    fixture_mode: bool,
) -> tuple[tuple[StayView, ...], tuple[ActivityItem, ...]]:
    """Group the feed by accepted term. One stay absorbs otherwise loose events."""
    paired: list[Pair] = [(event, operations.get(event.event_id)) for event in events]
    acceptances: dict[str, Event] = {}
    for event, _operation in paired:
        if event.kind == "notice.acceptance" and event.term_cid and event.term_cid not in acceptances:
            acceptances[event.term_cid] = event
    buckets: dict[str, list[Pair]] = {term: [] for term in acceptances}
    unbound: list[Pair] = []
    for pair in paired:
        term = pair[0].term_cid
        if term in buckets:
            buckets[term].append(pair)
        else:
            unbound.append(pair)
    stays: list[StayView] = []
    page_activity: list[ActivityItem] = []
    if len(acceptances) == 1:
        term, acceptance = next(iter(acceptances.items()))
        stays.append(
            _build(buckets[term] + unbound, acceptance, listing, holds, account_id, fixture_mode=fixture_mode)
        )
    else:
        for term, acceptance in acceptances.items():
            stays.append(
                _build(buckets[term], acceptance, listing, holds, account_id, fixture_mode=fixture_mode)
            )
        if unbound:
            extra = _build(unbound, None, listing, holds, account_id, fixture_mode=fixture_mode)
            if _quiet(extra):
                page_activity.extend(extra.activity)
            else:
                stays.append(extra)
    return tuple(stays), tuple(page_activity)

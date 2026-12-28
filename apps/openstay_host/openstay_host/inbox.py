"""Project a payee node's event feed into one stay story."""

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, replace

from .equivocation import EQUIVOCATION, DoubleStatement, announces_it
from .models import (
    COVERAGE_BREACH,
    Decision,
    DisplayAmount,
    Event,
    EventFigure,
    HoldView,
    Listing,
    OpenClaimView,
    Operation,
    OperationStage,
    event_label,
    hold_role,
)

_LEDGER_ISSUER = "ledger-sequencer"
_LEDGER_UNCHECKED = "reported by the ledger, not checked yet"
_CONFIRMED_STAGES = frozenset({OperationStage.CONFIRMED.value, OperationStage.SETTLED.value})
# Hold states are OPEN, FROZEN, SETTLED, RELEASED, COVERAGE_BREACH. A live booking
# is anything not yet terminal: the brief calls that "still CONFIRMED".
_TERMINAL_HOLD_STATES = frozenset({"SETTLED", "RELEASED", COVERAGE_BREACH})
_ACCEPTED_TOTAL = "Accepted maximum total"
_PRINCIPAL = "Hold principal"
_LOCKED = "Locked total"
_PAYEE = "Stay settlement to Alex"
_DEMURRAGE = "Demurrage to commons"
_REBATE = "Carry returned to guest"
_BOND = "Bond lien released"
_RETURNED = "Refundable hold returned"
_STILL_OWED = "Still owed in total"
_SECURED = "Secured part of what is owed"
_PAID_TO_YOU = "Paid to you"
_NAME_ORDER = {"Stay hold": 0, "Refundable hold": 1, "Hold": 2}
# Settled-table order. The returned row is named for the guest at render time.
# Demurrage from two holds would otherwise share one label.
_SETTLED_FIELDS = (_PAYEE, _DEMURRAGE, _REBATE, _BOND, _RETURNED)
_BREACH_FIELDS = (_STILL_OWED, _SECURED, _PAYEE, _RETURNED, _DEMURRAGE, _BOND)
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
        "breach",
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
class HoldRow:
    """One hold on the stay card. Amounts are the node's own display strings."""

    name: str
    state: str
    principal: DisplayAmount | None
    locked: DisplayAmount | None


@dataclass(frozen=True, slots=True)
class SettledRow:
    """One settled figure. Demurrage names its hold; the amount string stays verbatim."""

    label: str
    amount: DisplayAmount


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
    hold_rows: tuple[HoldRow, ...]
    settled_rows: tuple[SettledRow, ...]
    breach_rows: tuple[SettledRow, ...]
    activity: tuple[ActivityItem, ...]
    finished: bool
    double_statements: tuple[DoubleStatement, ...] = ()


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
        return "from ledger, verified" if event.verified else _LEDGER_UNCHECKED
    if sender is None or (account_id is not None and sender == account_id):
        return "your node"
    status = "verified" if event.verified else "unverified"
    return f"from {sender}, {status}"


def _confirmed_action(event: Event, operation: Operation | None, action_kind: str) -> bool:
    """True when this operation update is a confirmed, non-denied action of one kind."""
    if event.kind != "operation.updated" or _payload_text(event, "action_kind") != action_kind:
        return False
    if operation is not None and EQUIVOCATION in operation.reason_codes:
        return False
    stage = _payload_text(event, "stage")
    if stage is None and operation is not None:
        stage = operation.stage.value
    decision = _payload_text(event, "decision")
    if decision is None and operation is not None:
        decision = operation.decision.value
    return stage in _CONFIRMED_STAGES and decision != Decision.DENY.value


def _hold_states(
    term_cid: str,
    holds: Sequence[HoldView],
    events: Sequence[Event],
) -> dict[str, str]:
    """Latest state of each hold on this stay. A terminal report from either source wins."""
    listed: dict[str, str] = {}
    if term_cid:
        for hold in holds:
            if hold.term_cid == term_cid:
                listed[hold.hold_id] = hold.state
    reported: dict[str, str] = {}
    for event in events:
        if event.kind != "hold.updated":
            continue
        if term_cid and event.term_cid not in {None, "", term_cid}:
            continue
        state = _payload_text(event, "state")
        if state is None:
            continue
        for hold_id in _hold_tokens(event):
            reported[hold_id] = state
    states: dict[str, str] = {}
    hold_ids = set(listed)
    hold_ids.update(reported)
    for hold_id in hold_ids:
        event_state = reported.get(hold_id)
        list_state = listed.get(hold_id)
        if event_state in _TERMINAL_HOLD_STATES:
            states[hold_id] = event_state
        elif list_state in _TERMINAL_HOLD_STATES:
            states[hold_id] = list_state
        else:
            states[hold_id] = event_state or list_state or ""
    return states


def _live_hold(states: Mapping[str, str]) -> bool:
    """True while some hold for the term is still open or frozen."""
    return any(state not in _TERMINAL_HOLD_STATES for state in states.values())


def _terminal_holds(states: Mapping[str, str]) -> bool:
    """A single-hold offer finishes on its own terminal receipt."""
    if len(states) < 2 and not {"h3", "h4"}.intersection(states):
        return False
    return all(state in _TERMINAL_HOLD_STATES for state in states.values())


def _open_quote_requests(requests: Sequence[Event], offers: Sequence[Event]) -> tuple[Event, ...]:
    """Keep a quote request only until a confirmed quote follows it.

    A ``QUOTE_OFFER`` event names the terms, not the request episode, so the
    feed pairs them by order: one issued quote answers the requests that
    preceded it. A request that arrives later still needs its own quote.
    """
    # Repeating discovery before a quote arrives can create several interests
    # from the same verified guest. Reply to the latest matching Episode once.
    latest: dict[tuple[str, str | None, str | None, str | None], Event] = {}
    for request in requests:
        if any(offer.seq > request.seq for offer in offers):
            continue
        peer = request.counterparty_authority_id if request.verified else None
        key = (
            peer or request.event_id, request.term_cid,
            _payload_text(request, "topic_prefix"), _payload_text(request, "coarse_scope"),
        )
        latest[key] = request
    return tuple(latest.values())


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
        if state == COVERAGE_BREACH:
            return "breach"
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
    """One text for several events. It never says more than the weakest of them."""
    provenances = [_provenance(event, account_id) for event in events]
    return _LEDGER_UNCHECKED if _LEDGER_UNCHECKED in provenances else provenances[0]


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


class _HoldAccum:
    """Latest figures for one hold, or for one legacy event that names several holds."""

    def __init__(self, hold_ids: tuple[str, ...]) -> None:
        self.hold_ids = hold_ids
        self.state = ""
        self.principal: DisplayAmount | None = None
        self.locked: DisplayAmount | None = None
        self.fields: dict[str, DisplayAmount] = {}


def _divided(state: str, fields: Mapping[str, DisplayAmount]) -> bool:
    """Both parties got a part of this hold, or a refund closed it.

    A plain release names no payee amount, and a plain settlement returns nothing but unused carry.
    """
    return (state == "RELEASED" and _PAYEE in fields) or (state == "SETTLED" and _RETURNED in fields)


def _role_for(hold_id: str, listing: Listing, state: str, fields: Mapping[str, DisplayAmount]) -> str:
    draft = listing.terms_draft
    if draft is not None:
        for line in draft.protocol_terms.holds:
            if line.hold_id == hold_id:
                return hold_role(line.default_action, line.settle_slot)
    if state == COVERAGE_BREACH or _divided(state, fields):
        # Both parties can be paid from either hold, so the figures do not tell which one it is.
        return "Hold"
    if state == "SETTLED" or _PAYEE in fields:
        return "Stay hold"
    if state == "RELEASED" or _RETURNED in fields:
        return "Refundable hold"
    return "Hold"


def _hold_label(label: str, hold_name: str) -> str:
    """Name the hold a figure came from. The amount string is not changed."""
    qualifier = " ".join(hold_name.casefold().split())
    if not qualifier:
        return label
    return f"{label} ({qualifier})"


def _hold_name(accum: _HoldAccum, listing: Listing) -> str:
    names: list[str] = []
    for hold_id in accum.hold_ids:
        role = _role_for(hold_id, listing, accum.state, accum.fields)
        if role not in names:
            names.append(role)
    if len(names) == 1:
        return names[0]
    return " / ".join(sorted(names, key=lambda name: _NAME_ORDER.get(name, 9)))


def _ended_hold_name(event: Event, listing: Listing) -> str:
    accum = _HoldAccum(_hold_tokens(event))
    accum.state = _payload_text(event, "state") or ""
    accum.fields = {figure.label: figure.amount for figure in event.display_amounts}
    return _hold_name(accum, listing) or "Hold"


def _released_text(event: Event, listing: Listing, guest: str) -> str:
    """Say who got the released hold. The whole of it went back only when the payee got nothing."""
    payee_amount = _payload_text(event, "payee_amount")
    if payee_amount is None:
        return f"Refundable hold returned to {guest}"
    name = _ended_hold_name(event, listing)
    if payee_amount == "0":
        return f"{name} returned to {guest}"
    if _payload_text(event, "returned") == "0":
        return f"{name} paid to you"
    return f"{name} divided between you and {guest}"


def _listed_claims(holds: Sequence[HoldView], term_cid: str, hold_id: str) -> tuple[OpenClaimView, ...]:
    for hold in holds:
        if hold.hold_id == hold_id and (not term_cid or hold.term_cid == term_cid):
            return hold.open_claims
    return ()


def _breach_rows(
    named: Sequence[tuple[str, _HoldAccum]],
    holds: Sequence[HoldView],
    term_cid: str,
    guest: str,
) -> tuple[SettledRow, ...]:
    """What a breached hold still owes, and to whom, before what it did pay."""
    labels = {_PAYEE: _PAID_TO_YOU, _RETURNED: f"Returned to {guest}"}
    rows: list[SettledRow] = []
    for hold_name, accum in named:
        if accum.state != COVERAGE_BREACH:
            continue
        claims = [claim for hold_id in accum.hold_ids for claim in _listed_claims(holds, term_cid, hold_id)]
        rows.extend(
            SettledRow(_hold_label(f"Still owed to {claim.owed_to}", hold_name), claim.amount) for claim in claims
        )
        if _SECURED not in accum.fields:
            # The hold list can report the breach before the event names the totals.
            rows.extend(
                SettledRow(_hold_label(f"Secured part owed to {claim.owed_to}", hold_name), claim.secured)
                for claim in claims
            )
        rows.extend(
            SettledRow(_hold_label(labels.get(field_label, field_label), hold_name), accum.fields[field_label])
            for field_label in _BREACH_FIELDS
            if field_label in accum.fields
        )
    return tuple(rows)


def _listed_locked(holds: Sequence[HoldView], term_cid: str, hold_id: str) -> DisplayAmount | None:
    for hold in holds:
        if hold.hold_id != hold_id:
            continue
        if term_cid and hold.term_cid != term_cid:
            continue
        return hold.amount
    return None


def _ledger(
    pairs: Sequence[Pair],
    listing: Listing,
    holds: Sequence[HoldView],
    states: Mapping[str, str],
    term_cid: str,
    guest: str,
) -> tuple[tuple[HoldRow, ...], tuple[SettledRow, ...], tuple[SettledRow, ...]]:
    """One row per hold. A later ``hold.updated`` replaces that hold's earlier figures.

    A legacy event that names several holds carries one principal and one locked
    total, so those amounts stay on a single row instead of being copied per id.
    """
    accums: dict[str, _HoldAccum] = {}
    order: list[str] = []
    for event, _operation in pairs:
        if event.kind != "hold.updated":
            continue
        hold_ids = _hold_tokens(event)
        if not hold_ids:
            continue
        key = hold_ids[0] if len(hold_ids) == 1 else " ".join(hold_ids)
        accum = accums.get(key)
        if accum is None:
            accum = _HoldAccum(hold_ids)
            accums[key] = accum
            order.append(key)
        state = _payload_text(event, "state")
        if state:
            accum.state = state
        for figure in event.display_amounts:
            if figure.label == _PRINCIPAL:
                accum.principal = figure.amount
            elif figure.label == _LOCKED:
                accum.locked = figure.amount
            elif figure.label in _SETTLED_FIELDS or figure.label in _BREACH_FIELDS:
                accum.fields[figure.label] = figure.amount
    named: list[tuple[str, _HoldAccum]] = []
    for key in order:
        accum = accums[key]
        if len(accum.hold_ids) == 1:
            merged = states.get(accum.hold_ids[0])
            if merged:
                accum.state = merged
            if accum.locked is None:
                accum.locked = _listed_locked(holds, term_cid, accum.hold_ids[0])
        named.append((_hold_name(accum, listing), accum))
    named.sort(key=lambda item: _NAME_ORDER.get(item[0].split(" / ", 1)[0], 9))
    rows = tuple(
        HoldRow(name=name, state=accum.state, principal=accum.principal, locked=accum.locked)
        for name, accum in named
    )
    settled: list[SettledRow] = []
    for field_label in _SETTLED_FIELDS:
        for hold_name, accum in named:
            amount = accum.fields.get(field_label)
            if amount is None or accum.state == COVERAGE_BREACH:
                continue
            divided = _divided(accum.state, accum.fields)
            if field_label == _PAYEE:
                label = _hold_label(_PAID_TO_YOU, hold_name) if divided else _PAID_TO_YOU
            elif field_label == _RETURNED and divided:
                label = _hold_label(f"Returned to {guest}", hold_name)
            elif field_label == _RETURNED:
                label = f"Refundable hold returned to {guest}"
            elif field_label == _DEMURRAGE:
                label = _hold_label(_DEMURRAGE, hold_name)
            else:
                label = _hold_label(field_label, hold_name) if divided else field_label
            settled.append(SettledRow(label=label, amount=amount))
    return rows, tuple(settled), _breach_rows(named, holds, term_cid, guest)


def _without_shown(figures: tuple[EventFigure, ...], shown: set[str]) -> tuple[EventFigure, ...]:
    """Drop figures whose display string is already on the card."""
    return tuple(figure for figure in figures if figure.amount.display not in shown)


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
    breach_events: list[Event] = []
    observation_events: list[Event] = []
    unknowns: list[UnknownPanel] = []
    activity: list[ActivityItem] = []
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
        elif role == "breach":
            breach_events.append(event)
        elif role == "observation":
            observation_events.append(event)
        unknown = operation is not None and operation.stage == OperationStage.UNKNOWN
        if unknown and operation is not None:
            unknowns.append(UnknownPanel(event=event, operation=operation, figures=event.display_amounts))
        elif role not in _STORY_ROLES:
            activity.append(_activity_item(event, operation, account_id))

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
    accepted_total = _figure(acceptance, _ACCEPTED_TOTAL) if acceptance is not None else None
    if acceptance is not None:
        if accepted_total is None:
            lines.append(StoryLine("accepted", (LinePart("Accepted quote"),)))
        else:
            lines.append(
                StoryLine(
                    "accepted",
                    (LinePart("Accepted quote ("), LinePart(amount=accepted_total), LinePart(")")),
                )
            )
    if booking_events:
        lines.append(StoryLine("booking", (LinePart(_booking_text(booking_events, account_id)),)))
    if door and acceptance is not None:
        lines.append(StoryLine("door", guest=named))
    if checkout:
        lines.append(StoryLine("checkout", (LinePart("Checkout co-signed"),)))
    if settled_events:
        lines.append(StoryLine("settled", (LinePart("Stay hold settled"),), state_word="SETTLED"))
    for text in dict.fromkeys(_released_text(event, listing, named) for event in released_events):
        lines.append(StoryLine("released", (LinePart(text),), state_word="RELEASED"))
    for name in dict.fromkeys(_ended_hold_name(event, listing) for event in breach_events):
        lines.append(
            StoryLine(
                "breach",
                (LinePart(f"{name} closed, but part of what it owed was not paid"),),
                state_word=COVERAGE_BREACH,
            )
        )
    term_cid = acceptance.term_cid if acceptance is not None and acceptance.term_cid else ""
    stay_events = tuple(event for event, _operation in pairs)
    states = _hold_states(term_cid, holds, stay_events)
    hold_rows, settled_rows, breach_rows = _ledger(pairs, listing, holds, states, term_cid, named)
    shown = {
        amount.display
        for row in hold_rows
        for amount in (row.principal, row.locked)
        if amount is not None
    }
    shown.update(row.amount.display for row in (*settled_rows, *breach_rows))
    if accepted_total is not None:
        shown.add(accepted_total.display)
    activity_items = tuple(
        replace(item, figures=_without_shown(item.figures, shown))
        if any(figure.amount.display in shown for figure in item.figures)
        else item
        for item in activity
    )
    finished = _terminal_holds(states)
    sent = door and acceptance is not None
    hide_observation = finished or checkout or _stay_settled(term_cid or None, holds, pairs)
    if hide_observation:
        observation_events.clear()
    offers = [
        event
        for event, operation in pairs
        if _confirmed_action(event, operation, "QUOTE_OFFER") or _confirmed_action(event, operation, "QUOTE")
    ]
    open_quotes = () if finished else _open_quote_requests(quote_requests, offers)
    return StayView(
        term_cid=term_cid,
        title=_title(listing, acceptance),
        guest=guest,
        lines=tuple(lines),
        untrusted=tuple(
            text for event in quote_requests if (text := _visible_text(event)) is not None
        ),
        quotes=tuple(QuotePanel(event=event, can_issue=listing.term_cid is not None) for event in open_quotes),
        access_event_id=acceptance.event_id if acceptance is not None else None,
        access_episode_id=(acceptance.episode_id or "") if acceptance is not None else "",
        access_recipient=guest,
        access_sent=sent,
        access_another=sent and _live_hold(states) and not finished,
        observations=tuple(
            ObservationPanel(event=event, slot=_observation_slot(event, listing)) for event in observation_events
        ),
        unknowns=(
            ()
            if finished
            else tuple(
                replace(panel, figures=_without_shown(panel.figures, shown))
                if any(figure.amount.display in shown for figure in panel.figures)
                else panel
                for panel in unknowns
            )
        ),
        figures=(),
        hold_rows=hold_rows,
        settled_rows=settled_rows,
        breach_rows=breach_rows,
        activity=activity_items,
        finished=finished,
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
            stay.hold_rows,
            stay.settled_rows,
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
    flagged: Sequence[DoubleStatement] = (),
) -> tuple[tuple[StayView, ...], tuple[ActivityItem, ...]]:
    """Group the feed by accepted term, leaving fresh requests on the current offer."""
    paired: list[Pair] = [(event, operations.get(event.event_id)) for event in events]
    # An affected operation is never a finished step. Its unknown outcome still needs the reconcile panel.
    flagged_ids = {item.operation_id for item in flagged}
    paired = [
        (event, operation)
        for event, operation in paired
        if not announces_it(event)
        and not (
            event.kind == "operation.updated"
            and event.operation_id in flagged_ids
            and _stage(event, operation) != OperationStage.UNKNOWN.value
        )
    ]
    acceptances: dict[str, Event] = {}
    for event, _operation in paired:
        if event.kind == "notice.acceptance" and event.term_cid and event.term_cid not in acceptances:
            acceptances[event.term_cid] = event
    buckets: dict[str, list[Pair]] = {term: [] for term in acceptances}
    offers = [
        event for event, operation in paired
        if _confirmed_action(event, operation, "QUOTE_OFFER") or _confirmed_action(event, operation, "QUOTE")
    ]
    unbound: list[Pair] = []
    for pair in paired:
        event = pair[0]
        term = event.term_cid
        if not term and event.kind == "request.quote":
            # Interests have no term reference. Pair each with the next
            # confirmed quote, just as _open_quote_requests does.
            term = next((quote.term_cid for quote in offers if quote.seq > event.seq), None)
        if term in buckets:
            buckets[term].append(pair)
        else:
            unbound.append(pair)
    stays: list[StayView] = []
    page_activity: list[ActivityItem] = []
    if len(acceptances) == 1 and (listing.term_cid is None or listing.term_cid in acceptances):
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
    return tuple(_with_double_statements(stay, flagged) for stay in stays), tuple(page_activity)


def _with_double_statements(stay: StayView, flagged: Sequence[DoubleStatement]) -> StayView:
    """Put the warning on its booking without removing the observation co-sign form."""
    own = tuple(item for item in flagged if stay.term_cid and item.term_cid == stay.term_cid)
    return replace(stay, double_statements=own)

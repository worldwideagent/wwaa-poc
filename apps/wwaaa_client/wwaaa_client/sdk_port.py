"""Local Agent adapter. One SDK call per screen read, no arithmetic.

Domain words stay in the opaque ``app_terms`` body. The wire fields are
protocol tokens (action kind, ``action:<kind>`` purpose, ``action:unspecified``
scope). Amounts, decisions, stages, reason codes, digests and ids are copied
off the models the node returned. This module does not add hold figures, does
not format amounts, and does not hash a draft.

A deadline on an inbound event is not an acceptance. The poller answers
``request.*`` with one unsigned draft and never submits a hold because a
deadline is present.
"""

from __future__ import annotations

import copy
import json
import re
import secrets
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

import httpx
from wwaa_app_sdk import (
    ActionKind,
    AgentClient,
    AgentEvent,
    AppSchemaRegisterRequest,
    AppTermsObject,
    AssetLimitView,
    DraftDecisionResponse,
    DraftIntentRequest,
    DraftProposedParams,
    MandateRequestInput,
    OperationResponse,
)
from wwaa_app_sdk.errors import (
    AgentApiError,
    CapabilityMissingError,
    IdempotencyKeyReusedError,
    NotFoundError,
    TokenInvalidError,
)
from wwaa_app_sdk.models import BomResponse, PinnedTermsResponse

from wwaaa_client.money import ASSET_ID
from wwaaa_client.port import (
    BalanceView,
    BillOfMaterials,
    EventPage,
    EventView,
    HoldView,
    LabelledMoney,
    MandateHandoff,
    MemoryEntry,
    Money,
    OfferView,
    OperationView,
    PortConflict,
    PrincipalView,
    QuoteView,
    ReceiptView,
    SealedView,
)

# The node refused the call. The page says so and does not switch to sample data.
UNREACHABLE = "The node is unreachable."
REFUSED_TOKEN = "The node refused the app token (401)."
REFUSED_APP = "The node refused this app (403)."
MISSING_CONFIG = "This app is pointed at a node, and the node URL or the app token is missing."

_DIGEST = re.compile(r"^s512:[0-9a-f]{128}$")
_RECIPIENT = re.compile(r"^[a-z0-9][a-z0-9._:-]{0,127}$")
_PROPOSAL = re.compile(r"^[a-z0-9][a-z0-9._:-]{0,127}$")
_PATH_ID = re.compile(r"^[A-Za-z0-9_-]{1,80}$")


def _copied(asset_id: str, exponent: int, amount: str, display: str, route: str, pointer: str) -> Money:
    """Copy one integer and the display string the node wrote beside it."""
    return Money(
        asset_id=asset_id,
        exponent=exponent,
        amount=amount,
        display=display,
        route=route,
        pointer=pointer,
    )
_PURPOSE_SUFFIX = re.compile(r"^[a-z][a-z0-9_-]{0,63}$")

# Answers to inbound work. A hold is never the answer to a deadline.
_REPLY_ACTIONS = {
    "request.quote": "QUOTE_ACCEPT",
    "request.observation": "OBSERVE",
    "request.evaluation": "OBSERVE",
    "request.sealed_delivery": "OBSERVE",
}

_SCHEMA_DOCUMENT = {"type": "object", "additionalProperties": True}


class NodeAccessError(Exception):
    """The node could not be used. Sample data is not a substitute."""

    def __init__(self, status_code: int, message: str) -> None:
        self.status_code = status_code
        self.message = message
        super().__init__(message)


def _txt(value: object) -> str:
    """Enum value or text, copied. ``None`` becomes an empty string."""
    if value is None:
        return ""
    raw = getattr(value, "value", value)
    return str(raw)


def _action_purpose(action: str) -> str:
    """Protocol purpose. The app's own purpose string stays in ``app_terms``."""
    suffix = action.lower()
    if _PURPOSE_SUFFIX.fullmatch(suffix) is None:
        suffix = "unspecified"
    return "action:" + suffix


def _payload_text(payload: dict[str, Any], key: str) -> str | None:
    """A string the node put in an event payload. Numbers are not coerced."""
    value = payload.get(key)
    if isinstance(value, str):
        return value
    return None


_EVENT_ROUTE = "GET /agent/v1/events"
# Principal and locked on hold.updated are the same figures as the hold row
# from GET /agent/v1/holds. The receipt shows each once, from that row, so
# the marker keeps the hold route and pointer. Payee, demurrage, rebate and
# returned exist only on the event.
_HOLD_EVENT_FIELDS = (
    "payee_amount",
    "demurrage",
    "rebate",
    "returned",
)


def _event_digits(payload: dict[str, Any], field: str) -> tuple[str, str] | None:
    """The integer string and its display twin, when the payload has both."""
    digits = payload.get(field)
    shown = payload.get(field + "_display")
    if isinstance(digits, str) and isinstance(shown, str) and shown != "":
        return digits, shown
    return None


def _asset_of(payload: dict[str, Any], holds: list[Any], operation: OperationResponse) -> tuple[str, int] | None:
    """Asset id and exponent copied from the hold row, or from this operation."""
    hold_id = payload.get("hold_id")
    if isinstance(hold_id, str):
        for row in holds:
            if row.hold_id == hold_id:
                return row.asset_id, row.exponent
    if holds:
        return holds[0].asset_id, holds[0].exponent
    if operation.exposure:
        first = operation.exposure[0]
        return first.asset_id, first.exponent
    return None


def _event_money(
    payload: dict[str, Any],
    field: str,
    index: int,
    holds: list[Any],
    operation: OperationResponse,
) -> Money | None:
    """One event-payload figure, pointed at its place in ``GET /agent/v1/events``."""
    pair = _event_digits(payload, field)
    if pair is None:
        return None
    asset = _asset_of(payload, holds, operation)
    if asset is None:
        return None
    digits, shown = pair
    asset_id, exponent = asset
    return _copied(
        asset_id,
        exponent,
        digits,
        shown,
        _EVENT_ROUTE,
        f"/events/{index}/payload/{field}_display",
    )


def _allocation_lines(client: AgentClient, operation_id: str | None) -> list[LabelledMoney]:
    """Gross and leg display strings from the receipt's allocation, when the node has it."""
    if not operation_id:
        return []
    try:
        settled = client.get_operation(operation_id)
    except NotFoundError:
        return []
    if not settled.receipts:
        return []
    allocation_digest = settled.receipts[0].allocation_digest
    try:
        allocation = client.get_allocation(allocation_digest)
    except NotFoundError:
        return []
    route = "GET /agent/v1/allocations/" + allocation_digest
    lines = [
        LabelledMoney(
            "gross_amount",
            _copied(
                allocation.asset_id,
                allocation.exponent,
                allocation.gross_amount,
                allocation.gross_amount_display,
                route,
                "/gross_amount_display",
            ),
        )
    ]
    for index, leg in enumerate(allocation.legs):
        role = leg.role_label if isinstance(leg.role_label, str) and leg.role_label else leg.payee_account_id
        lines.append(
            LabelledMoney(
                role,
                _copied(
                    allocation.asset_id,
                    allocation.exponent,
                    leg.amount,
                    leg.amount_display,
                    route,
                    f"/legs/{index}/amount_display",
                ),
            )
        )
    return lines


def _offer_fields(payload: dict[str, Any]) -> dict[str, Any] | None:
    """Listing fields the node stored, either at the top or under ``app_terms``."""
    if _looks_like_offer(payload):
        return payload
    wrapped = payload.get("app_terms")
    if isinstance(wrapped, dict):
        body = wrapped.get("body")
        if isinstance(body, dict) and _looks_like_offer(body):
            return body
    return None


def _looks_like_offer(payload: dict[str, Any]) -> bool:
    return isinstance(payload.get("title"), str) or isinstance(payload.get("listing_id"), str)


def _offer_id(fields: dict[str, Any], object_id: str) -> str | None:
    """An id the node already assigned, and that a path can carry."""
    listing = fields.get("listing_id")
    if isinstance(listing, str) and _PATH_ID.fullmatch(listing):
        return listing
    if object_id and _PATH_ID.fullmatch(object_id):
        return object_id
    return None


class _EpisodeRef:
    """Stand-in revision when the quote episode is not on the spine page."""

    def __init__(self, revision_digest: str, author_principal: str) -> None:
        self.revision_digest = revision_digest
        self.author_principal = author_principal
        self.valid_to = None


def _advert_term(event: AgentEvent) -> str | None:
    """Term id on a captured advert. Other envelopes are not offers."""
    if str(event.kind) != "episode.captured":
        return None
    payload = event.payload if isinstance(event.payload, dict) else {}
    if payload.get("envelope_type") != "route.advert":
        return None
    cid = event.term_cid if isinstance(event.term_cid, str) else None
    if cid is None:
        nested = payload.get("term_cid")
        cid = nested if isinstance(nested, str) else None
    if isinstance(cid, str) and _DIGEST.fullmatch(cid):
        return cid
    return None


def _body_text(fields: dict[str, Any]) -> str:
    """The node's own keys and values, title excluded. Nothing is added."""
    lines: list[str] = []
    for key, value in fields.items():
        if key == "title":
            continue
        if isinstance(value, str):
            lines.append(f"{key}={value}")
        elif isinstance(value, bool):
            lines.append(f"{key}={'true' if value else 'false'}")
        elif isinstance(value, int):
            lines.append(f"{key}={value}")
    return "\n".join(lines)


class NodeInbox:
    """Background long-poll. Starts and stops with the app.

    The node never calls in. ``request.*`` events are answered with an
    unsigned draft that carries ``in_reply_to`` when the episode id is a
    digest the API accepts. The loop has no branch that accepts a draft
    because ``deadline`` is set.
    """

    def __init__(self, port: SdkLocalAgentPort) -> None:
        self._port = port
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    @property
    def running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def start(self) -> None:
        """Begin polling. A second start does nothing while the thread is alive."""
        if self.running:
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, name="wwaaa-events", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        """Ask the loop to leave and wait for it. The HTTP client stays open."""
        self._stop.set()
        thread = self._thread
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout=2.0)

    def close(self) -> None:
        """Stop the loop, then close the client this port owns."""
        self.stop()
        self._port.close()

    def _loop(self) -> None:
        client = self._port._client
        if client is None:
            return
        poller = client.poller(wait_ms=0, limit=50)
        while not self._stop.is_set():
            try:
                with self._port._lock:
                    if self._port._client is None:
                        return
                    page = poller.poll_once()
                    self._port._node_contact_succeeded = True
            except (AgentApiError, httpx.HTTPError):
                with self._port._lock:
                    self._port._node_contact_succeeded = False
                if self._stop.wait(0.05):
                    return
                continue
            for event in page.events:
                if not str(event.kind).startswith("request."):
                    continue
                try:
                    self._port.answer_request(event)
                except (AgentApiError, httpx.HTTPError, NodeAccessError, PortConflict, ValueError):
                    continue
            if not page.events and self._stop.wait(0.05):
                return


class SdkLocalAgentPort:
    """Screen port backed by ``AgentClient``. Display strings are copied verbatim."""

    def __init__(
        self,
        node_url: str,
        token: str,
        *,
        transport: httpx.BaseTransport | None = None,
        unconfigured: str | None = None,
        mandate_limit: str = "600000000",
        mandate_duration_epochs: str = "168",
    ) -> None:
        self.node_url = node_url
        self._token = token
        self._unconfigured = unconfigured
        self._mandate_limit = mandate_limit
        self._mandate_duration_epochs = mandate_duration_epochs
        self._lock = threading.Lock()
        self._schema_cid: str | None = None
        self._node_contact_succeeded = False
        self._drafts: dict[str, dict[str, Any]] = {}
        self._opened: dict[str, str] = {}
        self._client: AgentClient | None
        if unconfigured:
            self._client = None
            self.inbox: NodeInbox | None = None
            return
        self._client = AgentClient(node_url, token, transport=transport, timeout=5.0)
        self.inbox = NodeInbox(self)

    @property
    def node_contact_succeeded(self) -> bool:
        """Whether the latest guarded call or poll completed without a node error."""
        with self._lock:
            return self._node_contact_succeeded

    def close(self) -> None:
        """Close the owned client. Safe to call more than once."""
        client = self._client
        self._client = None
        if client is not None:
            client.close()

    @contextmanager
    def _guard(self) -> Iterator[None]:
        """One lock around a node call, and no silent fall-back to sample data."""
        if self._unconfigured:
            raise NodeAccessError(503, self._unconfigured)
        with self._lock:
            try:
                yield
            except NodeAccessError:
                self._node_contact_succeeded = False
                raise
            except TokenInvalidError as exc:
                self._node_contact_succeeded = False
                raise NodeAccessError(401, REFUSED_TOKEN) from exc
            except CapabilityMissingError as exc:
                self._node_contact_succeeded = False
                raise NodeAccessError(403, REFUSED_APP) from exc
            except IdempotencyKeyReusedError as exc:
                self._node_contact_succeeded = False
                raise PortConflict(exc.detail) from exc
            except httpx.HTTPError as exc:
                self._node_contact_succeeded = False
                raise NodeAccessError(503, UNREACHABLE) from exc
            else:
                self._node_contact_succeeded = True

    def _api(self) -> AgentClient:
        if self._client is None:
            raise NodeAccessError(503, UNREACHABLE)
        return self._client

    def principal(self) -> PrincipalView:
        with self._guard():
            return self._principal()

    def balances(self) -> tuple[BalanceView, ...]:
        with self._guard():
            return self._balances()

    def holds(self) -> tuple[HoldView, ...]:
        with self._guard():
            return self._holds()

    def events(self, cursor: str | None = None) -> EventPage:
        with self._guard():
            return self._events(cursor)

    def offers(self) -> tuple[OfferView, ...]:
        with self._guard():
            return self._offers()

    def quote(self, offer_id: str) -> QuoteView | None:
        with self._guard():
            return self._quote(offer_id)

    def submit_draft(self, draft: dict[str, Any], *, idempotency_key: str) -> OperationView:
        with self._guard():
            return self._submit(draft, idempotency_key)

    def submit_raw_draft(self, raw: bytes, *, idempotency_key: str) -> OperationView:
        """Pass raw draft bytes to the SDK when its pending raw-submission method exists."""
        with self._guard():
            return self._submit_raw(raw, idempotency_key)

    def operation(self, operation_id: str) -> OperationView | None:
        with self._guard():
            return self._operation(operation_id)

    def reconcile(self, operation_id: str, *, idempotency_key: str) -> OperationView:
        with self._guard():
            return self._reconcile(operation_id, idempotency_key)

    def sealed(self, sealed_id: str) -> SealedView | None:
        with self._guard():
            return self._sealed(sealed_id)

    def open_sealed(self, sealed_id: str, *, idempotency_key: str) -> SealedView:
        with self._guard():
            return self._open_sealed(sealed_id, idempotency_key)

    def receipt(self, operation_id: str) -> ReceiptView | None:
        with self._guard():
            return self._receipt(operation_id)

    def request_mandate(self, *, idempotency_key: str) -> MandateHandoff:
        with self._guard():
            return self._request_mandate(idempotency_key)

    def answer_request(self, event: AgentEvent) -> OperationView:
        """Unsigned reply to one ``request.*`` event. Deadline does not choose the action."""
        with self._guard():
            return self._answer(event)

    def _principal(self) -> PrincipalView:
        response = self._api().get_principal()
        # An empty start is a state. A mandate with no budget is not.
        if not response.mandates and not response.budgets:
            return PrincipalView(
                account_id=response.account_id,
                policy_epoch=response.policy_epoch,
                watermark=response.watermark,
                mandate_id="",
                limit=None,
                remaining=None,
                actions=(),
                expiry_label="",
                ai_training="",
                recipients=(),
            )
        if not response.budgets:
            raise NodeAccessError(503, "The node returned no budget.")
        # The page has one limit line. It is the first budget object, not a sum.
        budget = response.budgets[0]
        route = "GET /agent/v1/principal"
        limit = _copied(
            budget.asset_id,
            budget.exponent,
            budget.limit_amount,
            budget.limit_amount_display,
            route,
            "/budgets/0/limit_amount_display",
        )
        remaining = _copied(
            budget.asset_id,
            budget.exponent,
            budget.remaining_amount,
            budget.remaining_amount_display,
            route,
            "/budgets/0/remaining_amount_display",
        )
        if not response.mandates:
            return PrincipalView(
                account_id=response.account_id,
                policy_epoch=response.policy_epoch,
                watermark=response.watermark,
                mandate_id="",
                limit=limit,
                remaining=remaining,
                actions=(),
                expiry_label="",
                ai_training="",
                recipients=(),
            )
        mandate = response.mandates[0]
        actions = tuple(_txt(action) for action in mandate.allowed_actions)
        # The mandate builder leaves AI training out unless the owner added it.
        training = "permitted" if "AI_TRAINING" in actions else "denied"
        recipients = tuple(
            rule for rule in mandate.recipient_rules if isinstance(rule, str) and _RECIPIENT.fullmatch(rule)
        )
        return PrincipalView(
            account_id=response.account_id,
            policy_epoch=response.policy_epoch,
            watermark=response.watermark,
            mandate_id=mandate.mandate_id,
            limit=limit,
            remaining=remaining,
            actions=actions,
            expiry_label=mandate.expires_at,
            ai_training=training,
            recipients=recipients,
        )

    def _balances(self) -> tuple[BalanceView, ...]:
        response = self._api().get_balances()
        route = "GET /agent/v1/balances"
        return tuple(
            BalanceView(
                kind=row.kind,
                booked=_copied(
                    row.asset_id,
                    row.exponent,
                    row.booked,
                    row.booked_display,
                    route,
                    f"/balances/{index}/booked_display",
                ),
                ref_epoch=row.ref_epoch,
                live=_copied(
                    row.asset_id,
                    row.exponent,
                    row.live,
                    row.live_display,
                    route,
                    f"/balances/{index}/live_display",
                ),
            )
            for index, row in enumerate(response.balances)
        )

    def _holds(self) -> tuple[HoldView, ...]:
        response = self._api().list_holds()
        route = "GET /agent/v1/holds"
        rows: list[HoldView] = []
        for index, row in enumerate(response.holds):
            # The wallet shows live_amount_display. Principal and carry stay on the row.
            rows.append(
                HoldView(
                    hold_id=row.hold_id,
                    term_cid=row.term_cid,
                    amount=_copied(
                        row.asset_id,
                        row.exponent,
                        row.live_amount,
                        row.live_amount_display,
                        route,
                        f"/holds/{index}/live_amount_display",
                    ),
                    state=row.state,
                    window_label=row.max_hold_epochs,
                    note=row.hold_id,
                )
            )
        return tuple(rows)

    def _raw_events(self, cursor: str | None) -> tuple[AgentEvent, ...]:
        client = self._api()
        found: list[AgentEvent] = []
        current = cursor or None
        while True:
            page = client.get_events(cursor=current, wait_ms=0, limit=50)
            found.extend(page.events)
            if not page.has_more or not page.events or page.next_cursor == current:
                break
            current = page.next_cursor
        return tuple(found)

    def _events(self, cursor: str | None) -> EventPage:
        rows = self._raw_events(cursor)
        if not rows:
            return EventPage((), cursor or "")
        return EventPage(tuple(self._event_view(row) for row in rows), rows[-1].seq)

    def _event_view(self, event: AgentEvent) -> EventView:
        payload = event.payload if isinstance(event.payload, dict) else {}
        stage = payload.get("stage")
        stage_text = stage if isinstance(stage, str) else None
        reason = payload.get("reason")
        summary = stage_text or (reason if isinstance(reason, str) else "")
        return EventView(
            seq_label=event.seq,
            event_id=event.event_id,
            kind=str(event.kind),
            operation_id=event.operation_id,
            episode_id=event.episode_id,
            stage=stage_text,
            sealed_id=event.sealed_id,
            summary=summary,
        )

    def _offers(self) -> tuple[OfferView, ...]:
        client = self._api()
        revisions = {
            row.revision_digest: row
            for row in client.query_spine(spine_class="EPISODES", limit=50).revisions
        }
        found: list[OfferView] = []
        seen: set[str] = set()
        for event in self._raw_events(None):
            if str(event.kind) != "episode.captured" or not event.episode_id:
                continue
            cid = _advert_term(event)
            if cid is not None:
                offer = self._advert_offer(event, cid, revisions)
                if offer is not None and offer.offer_id not in seen:
                    seen.add(offer.offer_id)
                    found.append(offer)
                continue
            revision = revisions.get(event.episode_id)
            payload: dict[str, Any] = {}
            object_id = ""
            author = ""
            if revision is not None:
                payload = dict(revision.payload)
                object_id = revision.object_id
                author = revision.author_principal
            fields = _offer_fields(payload)
            if fields is None:
                fields = _offer_fields(event.payload if isinstance(event.payload, dict) else {})
            if fields is None:
                continue
            offer_id = _offer_id(fields, object_id)
            if offer_id is None or offer_id in seen:
                continue
            seen.add(offer_id)
            if not author and event.verification.sender_authority_id:
                author = event.verification.sender_authority_id
            region = fields.get("region_coarse")
            title = fields.get("title")
            found.append(
                OfferView(
                    offer_id=offer_id,
                    episode_id=event.episode_id,
                    region_label=region if isinstance(region, str) else "",
                    title=title if isinstance(title, str) else "",
                    body=_body_text(fields),
                    counterparty_id=author,
                )
            )
        return tuple(found)

    def _advert_offer(
        self,
        event: AgentEvent,
        term_cid: str,
        revisions: dict[str, Any],
    ) -> OfferView | None:
        """Title and region come from the pinned terms. The id is the advert's object id."""
        revision = revisions.get(event.episode_id or "")
        if revision is None:
            return None
        object_id = revision.object_id
        if not isinstance(object_id, str) or _PATH_ID.fullmatch(object_id) is None:
            return None
        try:
            pinned = self._api().get_terms(term_cid)
        except NotFoundError:
            return None
        body = pinned.app_terms.body if isinstance(pinned.app_terms.body, dict) else {}
        title = body.get("title")
        region = body.get("region_coarse")
        sender = event.verification.sender_authority_id
        return OfferView(
            offer_id=object_id,
            episode_id=event.episode_id or "",
            region_label=region if isinstance(region, str) else "",
            title=title if isinstance(title, str) else "",
            body=_body_text(body),
            counterparty_id=sender if isinstance(sender, str) else "",
            term_cid=term_cid,
        )

    def _quote(self, offer_id: str) -> QuoteView | None:
        offers = {row.offer_id: row for row in self._offers()}
        offer = offers.get(offer_id)
        if offer is None:
            return None
        if offer.term_cid and _DIGEST.fullmatch(offer.term_cid):
            return self._pinned_quote(offer)
        client = self._api()
        revisions = client.query_spine(spine_class="EPISODES", limit=50).revisions
        seen: list[str] = []
        carrier: dict[str, Any] = {}
        for revision in revisions:
            payload = revision.payload or {}
            cid = payload.get("term_cid")
            if isinstance(cid, str) and _DIGEST.fullmatch(cid) and cid not in carrier:
                seen.append(cid)
                carrier[cid] = revision
        for cid in seen:
            try:
                pinned = client.get_terms(cid)
            except NotFoundError:
                continue
            body = pinned.app_terms.body
            listing = body.get("listing_id") if isinstance(body, dict) else None
            if listing != offer.offer_id:
                continue
            return self._quote_view(offer, pinned, carrier[cid])
        return None

    def _pinned_quote(self, offer: OfferView) -> QuoteView | None:
        """Fresh advert: the quote is GET /terms/{term_cid}, not a listing-id scan."""
        try:
            pinned = self._api().get_terms(offer.term_cid)
        except NotFoundError:
            return None
        return self._quote_view(offer, pinned, self._commerce_revision(offer))

    def _commerce_revision(self, offer: OfferView) -> Any:
        """The commerce.quote episode from this counterparty for this term."""
        revisions = {
            row.revision_digest: row
            for row in self._api().query_spine(spine_class="EPISODES", limit=50).revisions
        }
        for event in self._raw_events(None):
            if str(event.kind) != "episode.captured" or not event.episode_id:
                continue
            payload = event.payload if isinstance(event.payload, dict) else {}
            if payload.get("envelope_type") != "commerce.quote":
                continue
            event_cid = event.term_cid if isinstance(event.term_cid, str) else ""
            sender = event.verification.sender_authority_id or ""
            if event_cid != offer.term_cid or sender != offer.counterparty_id:
                continue
            found = revisions.get(event.episode_id)
            if found is not None:
                return found
            return _EpisodeRef(event.episode_id, sender)
        return _EpisodeRef("", offer.counterparty_id)

    def _quote_view(self, offer: OfferView, pinned: PinnedTermsResponse, revision: Any) -> QuoteView:
        protocol = pinned.protocol_terms
        # Hold previews omit asset_id. Both fields below are on this same
        # pinned-terms object. Display strings are copied, not added.
        asset = protocol.asset_id
        exponent = protocol.exponent
        route = f"GET /agent/v1/terms/{pinned.term_cid}"
        lines: list[LabelledMoney] = []
        for index, preview in enumerate(pinned.hold_previews):
            lines.append(
                LabelledMoney(
                    f"{preview.hold_id} principal",
                    _copied(
                        asset,
                        exponent,
                        preview.principal_amount,
                        preview.principal_amount_display,
                        route,
                        f"/hold_previews/{index}/principal_amount_display",
                    ),
                )
            )
            lines.append(
                LabelledMoney(
                    f"{preview.hold_id} carry",
                    _copied(
                        asset,
                        exponent,
                        preview.carry_amount,
                        preview.carry_amount_display,
                        route,
                        f"/hold_previews/{index}/carry_amount_display",
                    ),
                )
            )
            lines.append(
                LabelledMoney(
                    f"{preview.hold_id} locked",
                    _copied(
                        asset,
                        exponent,
                        preview.locked_amount,
                        preview.locked_amount_display,
                        route,
                        f"/hold_previews/{index}/locked_amount_display",
                    ),
                )
            )
        author = _txt(getattr(revision, "author_principal", "")) or offer.counterparty_id
        if _RECIPIENT.fullmatch(author) is None:
            author = offer.counterparty_id
        valid_to = getattr(revision, "valid_to", None)
        expiry = valid_to if isinstance(valid_to, str) else ""
        # The pinned-terms object has no fingerprint field. The quote episode
        # digest is the node's own id for that episode.
        fingerprint = _txt(getattr(revision, "revision_digest", "")) or pinned.term_cid
        total = pinned.all_in_total
        return QuoteView(
            offer_id=offer.offer_id,
            episode_id=fingerprint,
            term_cid=pinned.term_cid,
            price=_copied(
                asset,
                exponent,
                protocol.price,
                protocol.price_display,
                route,
                "/protocol_terms/price_display",
            ),
            refundable_hold=None,
            carry_buffer=None,
            total_to_lock=_copied(
                total.asset_id,
                total.exponent,
                total.amount,
                total.amount_display,
                route,
                "/all_in_total/amount_display",
            ),
            lock_lines=tuple(lines),
            counterparty_fingerprint=fingerprint,
            expiry_label=expiry,
            recipient_authority_id=author,
            accepted=bool(pinned.signed),
        )

    def _ensure_schema(self) -> str:
        """Register once. The cid is whatever the node returns."""
        if self._schema_cid:
            return self._schema_cid
        # token_hex is a fresh label, not a digest of the document (ruling 3).
        response = self._api().register_app_schema(
            AppSchemaRegisterRequest(schema_document=dict(_SCHEMA_DOCUMENT)),
            idempotency_key="schema-" + secrets.token_hex(8),
        )
        self._schema_cid = response.app_schema_cid
        return self._schema_cid

    def _submit(self, draft: dict[str, Any], idempotency_key: str) -> OperationView:
        client = self._api()
        cid = self._ensure_schema()
        action = draft.get("suggested_action")
        if not isinstance(action, str) or action == "":
            action = "OBSERVE"
        principal = client.get_principal()
        expires = "0"
        recipient_rule = ""
        if principal.mandates:
            expires = principal.mandates[0].expires_at
            if principal.mandates[0].recipient_rules:
                recipient_rule = principal.mandates[0].recipient_rules[0]
        params = draft.get("proposed_params")
        if not isinstance(params, dict):
            params = {}
        term = params.get("term_cid")
        reply = params.get("in_reply_to")
        term_cid = term if isinstance(term, str) and _DIGEST.fullmatch(term) else None
        in_reply = reply if isinstance(reply, str) and _DIGEST.fullmatch(reply) else None
        body: dict[str, Any] = {}
        for key in ("schema", "proposal_id", "purpose", "data_scope", "amount"):
            if draft.get(key) is not None:
                body[key] = draft[key]
        if params.get("app_terms") is not None:
            body["app_terms"] = params["app_terms"]
        if isinstance(term, str) and term_cid is None:
            body["term_cid"] = term
        if isinstance(reply, str) and in_reply is None:
            body["in_reply_to"] = reply
        recipient = draft.get("proposed_recipient")
        if not isinstance(recipient, str) or _RECIPIENT.fullmatch(recipient) is None:
            if isinstance(recipient, str) and recipient:
                body["proposed_recipient"] = recipient
            recipient = recipient_rule
        if not isinstance(recipient, str) or _RECIPIENT.fullmatch(recipient) is None:
            raise NodeAccessError(503, "The node did not name a recipient for this draft.")
        proposal = "p" + idempotency_key.lower()
        if len(proposal) > 128:
            proposal = proposal[:128]
        if _PROPOSAL.fullmatch(proposal) is None:
            proposal = "p" + secrets.token_hex(8)
        request = DraftIntentRequest(
            proposal_id=proposal,
            action_kind=ActionKind(action),
            purpose=_action_purpose(action),
            data_scope=["action:unspecified"],
            recipient_authority_id=recipient,
            proposed_params=DraftProposedParams(
                app_terms=AppTermsObject(app_schema_cid=cid, body=body),
                in_reply_to=in_reply,
                term_cid=term_cid,
            ),
            expires_at=expires,
            source_manifest_digest=None,
        )
        decision = client.submit_draft(request, idempotency_key=idempotency_key)
        stored = copy.deepcopy(draft)
        self._drafts[decision.operation_id] = stored
        try:
            operation = client.get_operation(decision.operation_id)
        except NotFoundError:
            return self._from_decision(decision, stored)
        return self._from_operation(operation, stored)

    def _submit_raw(self, raw: bytes, idempotency_key: str) -> OperationView:
        client = self._api()
        submit_raw = getattr(client, "submit_raw_draft", None)
        if not callable(submit_raw):
            raise NodeAccessError(
                503,
                "The installed SDK has no raw draft submission method (A2-RAW-DRAFT).",
            )
        stored = {"raw_draft": raw.decode("utf-8")}
        decision = submit_raw(raw, idempotency_key=idempotency_key)
        self._drafts[decision.operation_id] = stored
        try:
            operation = client.get_operation(decision.operation_id)
        except NotFoundError:
            return self._from_decision(decision, stored)
        return self._from_operation(operation, stored)

    def _answer(self, event: AgentEvent) -> OperationView:
        # ``deadline`` is stored in the opaque body and is not read again.
        # There is no path that turns a passed deadline into PAY_HOLD or ALLOW.
        action = _REPLY_ACTIONS.get(str(event.kind), "OBSERVE")
        reply = event.episode_id if isinstance(event.episode_id, str) else None
        term = event.term_cid if isinstance(event.term_cid, str) else None
        opaque: dict[str, Any] = {"kind": str(event.kind), "event_id": event.event_id}
        if event.deadline is not None:
            opaque["deadline"] = event.deadline
        draft = {
            "suggested_action": action,
            "purpose": "action:reply",
            "data_scope": ["action:unspecified"],
            "proposed_recipient": self._reply_recipient(event),
            "proposal_id": "reply-" + event.event_id,
            "proposed_params": {"term_cid": term, "in_reply_to": reply, "app_terms": opaque},
        }
        return self._submit(draft, "reply-" + event.event_id)

    def _reply_recipient(self, event: AgentEvent) -> str | None:
        sender = event.verification.sender_authority_id
        if isinstance(sender, str) and _RECIPIENT.fullmatch(sender):
            return sender
        principal = self._api().get_principal()
        if principal.mandates and principal.mandates[0].recipient_rules:
            return principal.mandates[0].recipient_rules[0]
        return None

    def _operation(self, operation_id: str) -> OperationView | None:
        try:
            operation = self._api().get_operation(operation_id)
        except NotFoundError:
            return None
        return self._from_operation(operation, self._drafts.get(operation_id))

    def _reconcile(self, operation_id: str, idempotency_key: str) -> OperationView:
        # Reconcile names the same operation. It does not submit a draft.
        operation = self._api().reconcile_operation(operation_id, idempotency_key=idempotency_key)
        return self._from_operation(operation, self._drafts.get(operation_id))

    def _from_operation(self, operation: OperationResponse, draft: dict[str, Any] | None) -> OperationView:
        amount = None
        if operation.exposure:
            first = operation.exposure[0]
            amount = _copied(
                first.asset_id,
                first.exponent,
                first.amount,
                first.amount_display,
                f"GET /agent/v1/operations/{operation.operation_id}",
                "/exposure/0/amount_display",
            )
        approval = operation.approval.url if operation.approval is not None else None
        # signer_invoked is a bool. The operation object has no call count.
        invoked = "true" if operation.signer_invoked else "false"
        return OperationView(
            operation_id=operation.operation_id,
            decision=_txt(operation.decision),
            sub_state=_txt(operation.sub_state) or None,
            reason_codes=tuple(_txt(code) for code in operation.reason_codes),
            stage=_txt(operation.stage),
            action=_txt(operation.action_kind),
            term_cid=operation.term_cid,
            amount=amount,
            signer_invoked=bool(operation.signer_invoked),
            signer_call_count=invoked,
            approval_url=approval,
            unsigned_draft=copy.deepcopy(draft or {}),
            replayed=False,
            intent_ref=operation.action_intent_digest or "",
            recipient=None,
            purpose="",
        )

    def _from_decision(self, decision: DraftDecisionResponse, draft: dict[str, Any]) -> OperationView:
        approval = decision.approval.url if decision.approval is not None else None
        invoked = "true" if decision.signer_invoked else "false"
        return OperationView(
            operation_id=decision.operation_id,
            decision=_txt(decision.decision),
            sub_state=_txt(decision.sub_state) or None,
            reason_codes=tuple(_txt(code) for code in decision.reason_codes),
            stage=_txt(decision.stage),
            action="",
            term_cid=decision.term_cid,
            amount=None,
            signer_invoked=bool(decision.signer_invoked),
            signer_call_count=invoked,
            approval_url=approval,
            unsigned_draft=copy.deepcopy(draft),
            replayed=False,
            intent_ref=decision.action_intent_digest or "",
            recipient=None,
            purpose="",
        )

    def _sealed(self, sealed_id: str) -> SealedView | None:
        remembered = self._opened.get(sealed_id)
        if remembered is not None:
            return SealedView(sealed_id=sealed_id, opened=True, plaintext=remembered)
        for event in self._raw_events(None):
            payload = event.payload if isinstance(event.payload, dict) else {}
            named = event.sealed_id or _payload_text(payload, "sealed_id")
            if named == sealed_id:
                return SealedView(sealed_id=sealed_id, opened=False, plaintext=None)
        return None

    def _open_sealed(self, sealed_id: str, idempotency_key: str) -> SealedView:
        # ``action:sealed`` is a protocol purpose. The app's words are not in it.
        opened = self._api().open_sealed(sealed_id, purpose="action:sealed", idempotency_key=idempotency_key)
        # Display text of the node's object. Not a canonical form and not hashed.
        text = json.dumps(opened.plaintext, ensure_ascii=True)
        self._opened[opened.sealed_id] = text
        return SealedView(sealed_id=opened.sealed_id, opened=True, plaintext=text)

    def _receipt(self, operation_id: str) -> ReceiptView | None:
        client = self._api()
        try:
            operation = client.get_operation(operation_id)
        except NotFoundError:
            return None
        # Pointers name an index in the default events page. Act 1 fits in one page.
        events = list(client.get_events(wait_ms=0, limit=50).events)
        finals = [
            (index, event)
            for index, event in enumerate(events)
            if str(event.kind) == "receipt.final"
            and (
                event.operation_id == operation_id
                or (operation.term_cid is not None and event.term_cid == operation.term_cid)
            )
        ]
        # A bom digest on the booking, before receipt.final, is not the settlement.
        if not finals:
            return None
        # The inbox answers request.observation with one OBSERVE, and checkout
        # submits another. Each appends receipt.final for the same term. The
        # page shows the latest final and the hold.updated rows of that operation.
        named = [item for item in finals if item[1].operation_id == operation_id]
        final_index, final = named[-1] if named else finals[-1]
        source_id = final.operation_id or operation_id
        payload = final.payload if isinstance(final.payload, dict) else {}
        digest = _payload_text(payload, "bom_revision_digest") or operation.bom_revision_digest
        if not digest:
            return None
        try:
            bom = client.get_bom(digest)
        except NotFoundError:
            return None
        listed = list(client.list_holds().holds)
        amounts: list[LabelledMoney] = []
        hold_route = "GET /agent/v1/holds"
        for index, row in enumerate(listed):
            if operation.term_cid is None or row.term_cid != operation.term_cid:
                continue
            for name, digits, shown in (
                ("principal_amount", row.principal_amount, row.principal_amount_display),
                ("carry_amount", row.carry_amount, row.carry_amount_display),
                ("locked_amount", row.locked_amount, row.locked_amount_display),
                ("live_amount", row.live_amount, row.live_amount_display),
            ):
                amounts.append(
                    LabelledMoney(
                        f"{name} {row.hold_id}",
                        _copied(
                            row.asset_id,
                            row.exponent,
                            digits,
                            shown,
                            hold_route,
                            f"/holds/{index}/{name}_display",
                        ),
                    )
                )
        net_cost: Money | None = None
        settlement_id = final.operation_id
        for index, event in enumerate(events):
            body = event.payload if isinstance(event.payload, dict) else {}
            kind = str(event.kind)
            if kind == "hold.updated" and settlement_id is not None and event.operation_id == settlement_id:
                for field in _HOLD_EVENT_FIELDS:
                    money = _event_money(body, field, index, listed, operation)
                    if money is None:
                        continue
                    hold_id = body.get("hold_id")
                    label = f"{field} {hold_id}" if isinstance(hold_id, str) else field
                    amounts.append(LabelledMoney(label, money))
            elif kind == "receipt.final" and index == final_index:
                payee = _event_money(body, "payee_amount", index, listed, operation)
                if payee is not None:
                    amounts.append(LabelledMoney("payee_amount", payee))
                net_cost = _event_money(body, "payer_net_cost", index, listed, operation)
            elif (
                kind == "notice.acceptance"
                and operation.term_cid is not None
                and event.term_cid == operation.term_cid
            ):
                cap = _event_money(body, "max_total", index, listed, operation)
                if cap is not None:
                    amounts.append(LabelledMoney("max_total", cap))
        fee_lines = _allocation_lines(client, settlement_id)
        held: list[LabelledMoney] = []
        if operation.exposure:
            first = operation.exposure[0]
            held.append(
                LabelledMoney(
                    "exposure",
                    _copied(
                        first.asset_id,
                        first.exponent,
                        first.amount,
                        first.amount_display,
                        f"GET /agent/v1/operations/{operation.operation_id}",
                        "/exposure/0/amount_display",
                    ),
                )
            )
        return ReceiptView(
            operation_id=source_id,
            amounts=tuple(amounts),
            fee_lines=tuple(fee_lines),
            held=tuple(held),
            net_cost=net_cost,
            bom=self._bom_view(bom, operation),
        )

    def _bom_view(self, bom: BomResponse, operation: OperationResponse) -> BillOfMaterials:
        entries = tuple(
            MemoryEntry(
                memory_class=dep.edge_type,
                revision_id=dep.ref.revision_id,
                role=dep.materiality,
            )
            for dep in bom.dependencies
        )
        mandate_id = ""
        principal = self._api().get_principal()
        if len(principal.mandates) == 1:
            mandate_id = principal.mandates[0].mandate_id
        term = operation.term_cid or bom.artifact.digest
        return BillOfMaterials(
            bom_revision_digest=bom.bom_revision_digest,
            completeness_label=bom.completeness_label,
            memory_entries=entries,
            term_cid=term,
            mandate_id=mandate_id,
        )

    def _request_mandate(self, idempotency_key: str) -> MandateHandoff:
        client = self._api()
        principal = client.get_principal()
        # Peers are account ids. Each later booking gets its own budget, so this
        # request names none. Expiry is the watermark plus the window, as text.
        peers = client.list_peers()
        recipients = [peer.account_id for peer in peers.peers if _RECIPIENT.fullmatch(peer.account_id)]
        window = self._mandate_duration_epochs
        expires_at = f"{int(principal.watermark) + int(window)}"
        response = client.request_mandate(
            MandateRequestInput(
                allowed_actions=[
                    ActionKind.DISCOVER,
                    ActionKind.QUOTE_ACCEPT,
                    ActionKind.PAY_HOLD,
                    ActionKind.OBSERVE,
                ],
                data_scope=["action:unspecified"],
                expires_at=expires_at,
                per_asset_limits=[AssetLimitView(asset_id=ASSET_ID, max_amount=self._mandate_limit)],
                purpose_rules=[
                    "action:discover",
                    "action:quote_accept",
                    "action:pay_hold",
                    "action:observe",
                ],
                recipient_rules=recipients,
                window_epochs=window,
                budget_authority_id=None,
            ),
            idempotency_key=idempotency_key,
        )
        return MandateHandoff(
            decision=_txt(response.decision),
            sub_state=_txt(response.sub_state),
            reason_codes=tuple(_txt(code) for code in response.reason_codes),
            approval_url=response.approval.url,
        )

"""AgentClient-backed HostDataPort with lifecycle-managed EventPoller ingestion."""

from collections.abc import Callable
from threading import Event as ThreadEvent
from threading import Lock, Thread
from typing import TypeVar

import httpx
from pydantic import ValidationError
from wwaa_app_sdk import (
    AgentApiError,
    AgentClient,
    AppSchemaRegisterRequest,
    CapabilityMissingError,
    DraftIntentRequest,
    DraftProposedParams,
    EventPoller,
    ProtocolTermsInput,
    SealedCreateRequest,
    TermsDraftRequest,
    TokenInvalidError,
)

from .models import (
    Calendar,
    CalendarEntry,
    DraftIntent,
    Earnings,
    Event,
    EventFeed,
    HoldView,
    LienView,
    Listing,
    Operation,
    PostingView,
    SealedDeliveryRequest,
    Terms,
    TermsDraft,
)
from .sdk_translation import (
    app_terms_to_sdk,
    display_amount,
    event_from_sdk,
    hold_line_to_sdk,
    listing_from_sdk,
    operation_from_draft,
    operation_from_sdk,
    operation_from_sealed,
    terms_from_sdk,
)

_Result = TypeVar("_Result")
_POSTING_LABELS = {
    "payee_amount": "Stay settlement to Alex",
    "demurrage": "Demurrage to commons",
    "rebate": "Carry rebate",
    "returned": "Refundable hold returned",
    "payer_net_cost": "Payer net cost",
}


class NodeAdapterError(Exception):
    """A node failure suitable for a retryable application error page."""

    def __init__(self, message: str, *, status_code: int | None = None) -> None:
        self.status_code = status_code
        super().__init__(message)


class SdkHostDataPort:
    """Implement every screen read and mutation through one owner-node client."""

    def __init__(
        self,
        node_url: str,
        app_token: str,
        *,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self.node_url = node_url
        self._client = AgentClient(node_url, app_token, timeout=5.0, transport=transport)
        self._poller: EventPoller = self._client.poller(wait_ms=1000)
        self._node_id: str | None = None
        self._schema_cid: str | None = None
        self._cursor: str | None = None
        self._events: dict[str, Event] = {}
        self._error: str | None = None
        self._last_contact_succeeded = False
        self._lock = Lock()
        self._stop = ThreadEvent()
        self._thread: Thread | None = None

    @property
    def node_label(self) -> str:
        """Return the node-reported identity, or its configured URL before first contact."""
        return self._node_id or self.node_url

    @property
    def error_message(self) -> str | None:
        """Return the latest connection or authentication failure for the page banner."""
        with self._lock:
            return self._error

    @property
    def last_contact_succeeded(self) -> bool:
        """Report the last attempted node call without performing another call."""
        return self._last_contact_succeeded

    @property
    def is_polling(self) -> bool:
        """Report whether the lifecycle-managed event worker is running."""
        return self._thread is not None and self._thread.is_alive()

    def _record_error(self, message: str | None) -> None:
        with self._lock:
            self._error = message
            self._last_contact_succeeded = message is None

    def _call(self, call: Callable[[], _Result]) -> _Result:
        try:
            result = call()
        except (TokenInvalidError, CapabilityMissingError) as exc:
            message = (
                f"Node authentication or capability check failed (HTTP {exc.status_code}). "
                "Check the app token and capabilities, then retry."
            )
            self._record_error(message)
            raise NodeAdapterError(message, status_code=exc.status_code) from exc
        except AgentApiError as exc:
            message = f"Node request failed (HTTP {exc.status_code}): {exc.detail} Retry when the node is ready."
            self._record_error(message)
            raise NodeAdapterError(message, status_code=exc.status_code) from exc
        except httpx.HTTPError as exc:
            message = f"Node unreachable at {self.node_url}. Check the node connection, then retry."
            self._record_error(message)
            raise NodeAdapterError(message) from exc
        except ValidationError as exc:
            message = "Node returned data that does not match the frozen API contract. Retry after fixing the node."
            self._record_error(message)
            raise NodeAdapterError(message) from exc
        self._record_error(None)
        return result

    def start(self) -> None:
        """Register the opaque schema, perform an initial poll, and start long-polling."""
        if self.is_polling:
            return
        self._stop.clear()
        try:
            self._connect_and_poll()
        except NodeAdapterError:
            pass
        self._thread = Thread(target=self._run, name="openstay-host-events", daemon=True)
        self._thread.start()

    def _run(self) -> None:
        while not self._stop.is_set():
            try:
                self._connect_and_poll()
            except NodeAdapterError:
                pass
            self._stop.wait(0.05)

    def _connect_and_poll(self) -> None:
        if self._node_id is None:
            health = self._call(self._client.get_health)
            self._node_id = health.node_id
        self._ensure_schema()
        self._poll_once()

    def _ensure_schema(self) -> str:
        if self._schema_cid is None:
            response = self._call(
                lambda: self._client.register_app_schema(
                    AppSchemaRegisterRequest(
                        schema_document={
                            "type": "object",
                            "title": "OpaqueApplicationTerms",
                            "additionalProperties": True,
                        }
                    ),
                    idempotency_key="app-schema-v1",
                )
            )
            self._schema_cid = response.app_schema_cid
        return self._schema_cid

    def _poll_once(self) -> None:
        page = self._call(lambda: self._poller.poll_once(cursor=self._cursor))
        schema_cid = self._schema_cid
        if schema_cid is None:
            raise NodeAdapterError("Node has not issued an application schema reference")
        with self._lock:
            for event in page.events:
                self._events[event.event_id] = event_from_sdk(event, schema_cid)
            self._cursor = page.next_cursor

    def close(self) -> None:
        """Stop event ingestion and close the SDK transport at application shutdown."""
        self._stop.set()
        self._client.close()
        if self._thread is not None:
            self._thread.join()
            self._thread = None

    def get_events(self, cursor: str | None = None) -> EventFeed:
        """Read only the cache populated by EventPoller, never a foreground event request."""
        with self._lock:
            events = tuple(sorted(self._events.values(), key=lambda event: event.seq))
            next_cursor = self._cursor or "0"
        if cursor is None:
            return EventFeed(events=events, next_cursor=next_cursor)
        try:
            after = int(cursor)
        except ValueError as exc:
            raise NodeAdapterError("Invalid event cursor", status_code=400) from exc
        return EventFeed(events=tuple(event for event in events if event.seq > after), next_cursor=next_cursor)

    def _get_listing(self) -> Listing:
        revisions = self._client.query_spine(spine_class="STATE").revisions
        episodes = self._client.query_spine(spine_class="EPISODES").revisions
        revisions = [*revisions, *episodes]
        offer = next((item for item in reversed(revisions) if "title" in item.payload), None)
        term_cid = offer.payload.get("term_cid") if offer else None
        if term_cid is None:
            term_revision = next((item for item in reversed(revisions) if "term_cid" in item.payload), None)
            term_cid = term_revision.payload["term_cid"] if term_revision else None
        operations = self._client.list_operations().operations
        if term_cid is None:
            operation = next((item for item in reversed(operations) if item.term_cid), None)
            term_cid = operation.term_cid if operation else None
        if not isinstance(term_cid, str):
            return Listing(
                title="",
                description="",
                coarse_region="",
                terms_draft=None,
                revision="No offer returned by node",
                memory_status=None,
                term_cid=None,
                all_in_total=None,
                published=False,
            )
        pinned = self._client.get_terms(term_cid)
        published = any(
            item.spine_class == "STATE" and item.status == "PROMOTED" and "title" in item.payload
            for item in revisions
        )
        return listing_from_sdk(pinned, revision=offer, published=published)

    def get_listing(self) -> Listing:
        """Read the current offer from node terms and memory, with no local defaults."""
        return self._call(self._get_listing)

    def create_terms_draft(self, draft: TermsDraft, *, operation_key: str) -> Terms:
        """Register and pin terms using only integer strings and node-issued references."""
        schema_cid = self._ensure_schema()
        source = draft.protocol_terms
        request = TermsDraftRequest(
            protocol_terms=ProtocolTermsInput(
                asset_id=source.price.asset_id,
                exponent=source.price.exponent,
                price=source.price.amount,
                holds=[hold_line_to_sdk(hold) for hold in source.holds],
                completion_predicate_digest=source.completion_predicate_digest,
                dispute_policy_digest=source.dispute_policy_digest,
                observation_slots=list(source.observation_slots),
                bond_ref=source.bond_ref,
            ),
            app_terms=app_terms_to_sdk(draft.app_terms, schema_cid),
        )
        return terms_from_sdk(
            self._call(lambda: self._client.submit_terms_draft(request, idempotency_key=operation_key))
        )

    def _default_expiry(self) -> str:
        principal = self._client.get_principal()
        if not principal.mandates:
            raise NodeAdapterError("Node returned no mandate validity for the unsigned draft")
        return principal.mandates[0].expires_at

    def _submit_draft(self, draft: DraftIntent, operation_key: str) -> Operation:
        schema_cid = self._ensure_schema()
        action_kind = draft.action_kind
        recipient = draft.recipient_authority_id
        if recipient is None:
            if action_kind != "PUBLISH":
                raise NodeAdapterError("The node event supplied no counterparty for this draft")
            recipient = self._client.get_health().account_id
        request = DraftIntentRequest(
            action_kind=action_kind,
            proposal_id=operation_key,
            purpose="app:draft",
            data_scope=["app:opaque_terms"],
            recipient_authority_id=recipient,
            expires_at=draft.expires_at or self._default_expiry(),
            proposed_params=DraftProposedParams(
                term_cid=draft.term_cid,
                in_reply_to=draft.in_reply_to,
                app_terms=app_terms_to_sdk(draft.app_terms, schema_cid),
            ),
        )
        return operation_from_draft(self._client.submit_draft(request, idempotency_key=operation_key))

    def submit_draft(self, draft: DraftIntent, *, operation_key: str) -> Operation:
        """Submit an unsigned draft with generic metadata and an optional node reply reference."""
        return self._call(lambda: self._submit_draft(draft, operation_key))

    def get_operation(self, operation_id: str) -> Operation:
        """Read one original operation from the node."""
        try:
            return self._call(lambda: operation_from_sdk(self._client.get_operation(operation_id)))
        except NodeAdapterError as exc:
            if exc.status_code == 404:
                self._record_error(None)
            raise

    def reconcile_operation(self, operation_id: str, *, operation_key: str) -> Operation:
        """Reconcile the original operation without another draft or reservation."""
        return self._call(
            lambda: operation_from_sdk(
                self._client.reconcile_operation(operation_id, idempotency_key=operation_key)
            )
        )

    def _seal_delivery(self, request: SealedDeliveryRequest, operation_key: str) -> Operation:
        health = self._client.get_health()
        sdk_request = SealedCreateRequest(
            recipient_authority_id=request.recipient_authority_id,
            term_cid=request.term_cid,
            in_reply_to=request.in_reply_to,
            valid_not_before=request.valid_not_before or health.watermark,
            valid_expires_at=request.valid_expires_at or self._default_expiry(),
            plaintext={
                "secret": request.plaintext,
                "disclosure": "static_not_person_bound",
            },
        )
        return operation_from_sealed(
            self._client.create_sealed(sdk_request, idempotency_key=operation_key)
        )

    def seal_delivery(self, request: SealedDeliveryRequest, *, operation_key: str) -> Operation:
        """Pass opaque plaintext and node-valid intervals to the sealed-delivery endpoint."""
        return self._call(lambda: self._seal_delivery(request, operation_key))

    def _get_calendar(self) -> Calendar:
        entries: dict[str, CalendarEntry] = {}
        operations = self._client.list_operations().operations
        for operation in operations:
            if operation.action_kind.value != "PAY_HOLD" or operation.stage.value != "CONFIRMED":
                continue
            if operation.original_operation_id in entries or not operation.term_cid:
                continue
            pinned = self._client.get_terms(operation.term_cid)
            body = pinned.app_terms.body
            entries[operation.original_operation_id] = CalendarEntry(
                calendar_entry_id=operation.original_operation_id,
                operation_id=operation.original_operation_id,
                title=str(body.get("title", "Offer")),
                starts_at=str(body.get("starts_at", "Not supplied by node")),
                ends_at=str(body.get("ends_at", "Not supplied by node")),
                status=operation.stage.value + (" · reconciled" if operation.reconciled else ""),
            )
        return Calendar(entries=tuple(entries.values()))

    def get_calendar(self) -> Calendar:
        """Project one calendar entry per node-confirmed original hold operation."""
        return self._call(self._get_calendar)

    def _get_earnings(self) -> Earnings:
        balances = self._client.get_balances().balances
        holds = list(self._client.list_holds().holds)
        spendable = next(((index, row) for index, row in enumerate(balances) if row.kind == "spendable"), None)
        bond = next(
            ((index, row) for index, row in enumerate(balances) if row.kind in {"bond_free", "bond_frozen"}),
            None,
        )
        with self._lock:
            events = tuple(sorted(self._events.values(), key=lambda event: event.seq))
        settled_total = None
        postings: list[PostingView] = []
        seen_labels: set[str] = set()
        for event in sorted(events, key=lambda event: event.kind != "receipt.final"):
            for key, label in _POSTING_LABELS.items():
                if key in seen_labels:
                    continue
                display = event.payload.get(f"{key}_display")
                if not isinstance(display, str):
                    continue
                seen_labels.add(key)
                amount = display_amount(
                    display,
                    "GET /agent/v1/events",
                    f"/events/{event.response_index}/payload/{key}_display",
                )
                postings.append(
                    PostingView(
                        label=label,
                        amount=amount,
                        state=str(event.payload.get("state", event.kind)),
                    )
                )
                if key == "payee_amount":
                    settled_total = amount
        return Earnings(
            spendable=display_amount(
                spendable[1].live_display,
                "GET /agent/v1/balances",
                f"/balances/{spendable[0]}/live_display",
            )
            if spendable
            else None,
            bond=display_amount(
                bond[1].live_display,
                "GET /agent/v1/balances",
                f"/balances/{bond[0]}/live_display",
            )
            if bond
            else None,
            settled_total=settled_total,
            holds=tuple(
                HoldView(
                    hold_id=hold.hold_id,
                    term_cid=hold.term_cid,
                    amount=display_amount(
                        hold.locked_amount_display,
                        "GET /agent/v1/holds",
                        f"/holds/{index}/locked_amount_display",
                    ),
                    state=hold.state,
                    release_label=f"Maximum hold epochs: {hold.max_hold_epochs}",
                )
                for index, hold in enumerate(holds)
            ),
            liens=tuple(
                LienView(
                    lien_id=row.account_ref,
                    hold_id=row.account_ref,
                    amount=display_amount(
                        row.live_display,
                        "GET /agent/v1/balances",
                        f"/balances/{index}/live_display",
                    ),
                    state=row.kind,
                )
                for index, row in enumerate(balances)
                if row.kind == "lien"
            ),
            postings=tuple(postings),
        )

    def get_earnings(self) -> Earnings:
        """Copy balances, holds, liens and event-posted amounts from the node."""
        return self._call(self._get_earnings)

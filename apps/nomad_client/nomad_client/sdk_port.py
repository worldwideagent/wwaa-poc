"""Local Agent API v1 adapter for Nomad, backed by the frozen application SDK.

Application vocabulary is carried in registered ``app_terms`` bodies. The adapter
performs no signing, hashing, identifier construction or monetary arithmetic.
Latest-import resume uses the node's newest-first bundle-import list.
"""

from __future__ import annotations

import asyncio
import base64
import logging
import threading
from collections.abc import Callable
from typing import TypeVar

import httpx
from pydantic import ValidationError
from wwaa_app_sdk import (
    ActionKind,
    ActionLimitView,
    AgentApiError,
    AgentClient,
    AgentEvent,
    AppSchemaRegisterRequest,
    AppTermsObject,
    AssetLimitView,
    BundleImportRequest,
    BundleResponse,
    DraftIntentRequest,
    DraftProposedParams,
    EventPoller,
    NodeUnreachable,
    OutcomeUnknown,
    ProtocolTermsInput,
    TermsDraftRequest,
)
from wwaa_app_sdk import MandateRequestInput as SdkMandateRequestInput

from nomad_client.port import (
    EQUIVOCATION_PROVEN,
    ApprovalHandoff,
    BalanceView,
    BundleImportView,
    DisputeView,
    DraftIntentInput,
    DraftOutcome,
    EventFeedPage,
    HoldView,
    MandateRequestInput,
    NodeMeta,
    OfferView,
    OperationView,
    PrincipalState,
    ReceiptLineItem,
    ReceiptView,
    SealedDeliveryRef,
    SealedPlaintext,
    SearchResultView,
    SpineBomView,
    StayView,
    TermsDraftInput,
    TermsDraftResult,
)
from nomad_client.sdk_translate import (
    HOLD_FIGURE_LABELS,
    PRINCIPAL_ROUTE,
    amount_view,
    approval_view,
    balance_view,
    bom_view,
    bundle_view,
    dispute_view,
    draft_view,
    event_amount,
    event_view,
    hold_view,
    is_breach,
    node_meta_view,
    offer_view,
    operation_view,
    principal_view,
    sealed_plaintext_view,
    sealed_ref_view,
    terms_route,
)

APP_SCHEMA_DOCUMENT = {
    "type": "object",
    "title": "NomadAppTermsV1",
    "additionalProperties": True,
}
GENERIC_PURPOSE = "nomad:draft"
TRANSFER_RECIPIENT = "alex"
TRANSFER_ACTIONS = (ActionKind.OBSERVE, ActionKind.DISPUTE_SUBMIT)
TRANSFER_CAP = "600000000"
DISPUTE_CAP = "50000000"
_ACTION_ALIASES = {
    "SEALED_DELIVER": "DELIVER_SEALED",
    "HOLD_INSTRUCT": "HOLD_RELEASE",
}
T = TypeVar("T")


class NodeConnectionError(Exception):
    """A node request failed and should be shown with an explicit retry action."""

    def __init__(self, message: str, *, status_code: int | None = None) -> None:
        self.status_code = status_code
        super().__init__(message)


class SdkNomadPort:
    """Translate Nomad's data port to synchronous ``AgentClient`` calls."""

    standalone = False

    def __init__(
        self,
        *,
        node_url: str,
        app_token: str,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        if not node_url:
            raise ValueError("WWAA_NODE_URL is required for SdkNomadPort")
        if not app_token:
            raise ValueError("WWAA_APP_TOKEN or WWAA_APP_TOKEN_FILE is required for SdkNomadPort")
        self.node_url = node_url.rstrip("/")
        self._client = AgentClient(self.node_url, app_token, transport=transport, timeout=180.0)
        self._schema_cid: str | None = None
        self._schema_lock = threading.Lock()
        self._poll_lock = threading.Lock()
        self._poller: EventPoller = self._client.poller(wait_ms=5000)
        self._poll_task: asyncio.Task[None] | None = None
        self._offers: dict[str, OfferView] = {}
        self._receipt_final_seen = False
        self._breach_seen = False
        self._history_cut_short = False

    @property
    def notices(self) -> list[str]:
        """What the owner should know about events this app did not read or did not answer."""
        found = []
        if self._poller.parked:
            names = ", ".join(sorted({item.event.kind for item in self._poller.parked}))
            found.append(
                f"Requests from your node without an answer: {len(self._poller.parked)} ({names}). "
                "Restart Nomad to try again."
            )
        if self._history_cut_short:
            found.append("Your node holds more events than Nomad reads. The newest ones are not shown.")
        return found

    @property
    def polling(self) -> bool:
        """Whether the application-lifespan event task is currently running."""
        return self._poll_task is not None and not self._poll_task.done()

    async def start(self) -> None:
        """Start long-polling node events when the FastAPI app starts."""
        if self._poll_task is None or self._poll_task.done():
            self._poll_task = asyncio.create_task(self._poll_loop())

    async def stop(self) -> None:
        """Stop event polling and close the SDK client when the app stops."""
        if self._poll_task is not None:
            self._poll_task.cancel()
            try:
                await self._poll_task
            except asyncio.CancelledError:
                pass
            self._poll_task = None
        self._client.close()

    def _call(self, operation: str, call: Callable[[], T]) -> T:
        try:
            return call()
        except NodeUnreachable as exc:
            raise NodeConnectionError(
                f"Not sent: Nomad could not reach the node for {operation}. Nothing was changed."
            ) from exc
        except OutcomeUnknown as exc:
            raise NodeConnectionError(
                f"The node gave no clear answer to {operation}. It may have been carried out. "
                "Check the trip timeline before you do it again."
            ) from exc
        except ValidationError as exc:
            raise NodeConnectionError(f"The node returned data that Nomad cannot read during {operation}.") from exc
        except AgentApiError as exc:
            if exc.status_code in {401, 403}:
                message = (
                    f"Node authentication failed (HTTP {exc.status_code}). "
                    "Check the app token and its capabilities."
                )
            else:
                message = f"Node request failed during {operation}: {exc.detail}"
            raise NodeConnectionError(message, status_code=exc.status_code) from exc
        except (httpx.HTTPError, OSError) as exc:
            raise NodeConnectionError(
                f"Node unreachable during {operation}. Check that the node is running and retry."
            ) from exc

    async def _poll_loop(self) -> None:
        while True:
            try:
                await asyncio.to_thread(self.poll_pending_events)
                await asyncio.sleep(0.05)
            except NodeConnectionError:
                await asyncio.sleep(1)
            except Exception:
                # A failing event is tried again. The loop must outlive it.
                logging.getLogger(__name__).exception("event polling failed")
                await asyncio.sleep(1)

    def poll_pending_events(self) -> None:
        """Poll one page and answer safe request events with unsigned drafts.

        An event that cannot be answered comes first in the next poll, and is
        set aside after repeated failures. ``event_id`` is the idempotency key,
        so a second answer to the same event has no further effect.
        """
        with self._poll_lock:
            self._call("event polling", lambda: self._poller.handle_page(self._handle_event))

    def _note_ending(self, event: AgentEvent) -> None:
        if event.kind == "receipt.final":
            self._receipt_final_seen = True
        elif is_breach(event):
            self._breach_seen = True

    def _handle_event(self, event: AgentEvent) -> None:
        self._note_ending(event)
        if event.kind.startswith("request."):
            self._answer_request(event)

    def _answer_request(self, event: AgentEvent) -> None:
        # Payment and acceptance always require a deliberate form submission.
        action = event.payload.get("action_kind")
        if action in {"QUOTE_ACCEPT", "PAY_HOLD", "DISPUTE_SUBMIT"} or not isinstance(action, str):
            return
        if not event.episode_id:
            return
        draft = DraftIntentInput(
            suggested_action=action,
            purpose="nomad:event",
            counterparty_authority_id=event.verification.sender_authority_id,
            proposed_params={
                "in_reply_to": event.episode_id,
                "request_kind": event.kind,
                "request_payload": event.payload,
            },
        )
        self.submit_draft(draft, idempotency_key=event.event_id)

    def _ensure_schema(self) -> str:
        if self._schema_cid is not None:
            return self._schema_cid
        with self._schema_lock:
            if self._schema_cid is None:
                response = self._call(
                    "app schema registration",
                    lambda: self._client.register_app_schema(
                        AppSchemaRegisterRequest(schema_document=APP_SCHEMA_DOCUMENT),
                        idempotency_key="nomad-app-schema-v1",
                    ),
                )
                self._schema_cid = response.app_schema_cid
        return self._schema_cid

    def _active_mandate(self):
        principal = self._call("principal lookup", self._client.get_principal)
        if not principal.mandates:
            raise NodeConnectionError("Node returned no active mandate for this operation.")
        return principal.mandates[0]

    def _submit_draft(self, draft: DraftIntentInput, idempotency_key: str) -> DraftOutcome:
        if (draft.suggested_action in TRANSFER_ACTIONS and draft.proposed_params.get("term_cid")
                and self._has_import()):
            return self._submit_transfer_draft(draft, idempotency_key)
        mandate = self._active_mandate()
        recipient = draft.counterparty_authority_id
        if recipient is None and mandate.recipient_rules:
            recipient = mandate.recipient_rules[0]
        if not recipient:
            raise NodeConnectionError("Node returned no counterparty authority for this draft.")
        action = _ACTION_ALIASES.get(draft.suggested_action, draft.suggested_action)
        body = dict(draft.proposed_params)
        term_cid = body.pop("term_cid", None)
        in_reply_to = body.pop("in_reply_to", None)
        body["app_purpose"] = draft.purpose
        body["app_data_scope"] = draft.data_scope
        request = DraftIntentRequest(
            proposal_id=idempotency_key,
            action_kind=ActionKind(action),
            purpose=GENERIC_PURPOSE,
            data_scope=[],
            recipient_authority_id=recipient,
            proposed_params=DraftProposedParams(
                term_cid=term_cid if isinstance(term_cid, str) else None,
                in_reply_to=in_reply_to if isinstance(in_reply_to, str) else None,
                app_terms=AppTermsObject(app_schema_cid=self._ensure_schema(), body=body),
            ),
            expires_at=mandate.expires_at,
        )
        response = self._call(
            "draft submission",
            lambda: self._client.submit_draft(request, idempotency_key=idempotency_key),
        )
        return draft_view(response)

    def _has_import(self) -> bool:
        history = self._call("bundle import history", lambda: self._client.list_bundle_imports(limit=1))
        return any(
            row.status == "IMPORTED" and row.import_report and row.import_report.verify2_equal
            for row in history.imports
        )

    def _submit_transfer_draft(self, draft: DraftIntentInput, key: str) -> DraftOutcome:
        """The node supplies the hold and value. A form cannot change its recipient or refund."""
        kind = ActionKind(draft.suggested_action)
        purpose = f"action:{kind.value.lower()}"
        principal = self._call("principal lookup", self._client.get_principal)
        mandate = next((m for m in principal.mandates if kind in m.allowed_actions
                        and purpose in m.purpose_rules and TRANSFER_RECIPIENT in m.recipient_rules), None)
        if mandate is None:
            raise NodeConnectionError("Request and approve a Nomad mandate before continuing.")
        hold = next((h for h in self.list_holds() if h.term_cid == draft.proposed_params.get("term_cid")
                     and h.hold_id == draft.proposed_params.get("hold_id") and h.frozen_slice_micro), None)
        if hold is None:
            raise NodeConnectionError("The node no longer reports this frozen hold.")
        params = DraftProposedParams(term_cid=hold.term_cid)
        if kind == ActionKind.DISPUTE_SUBMIT:
            frozen = hold.frozen_slice_micro
            if frozen is None or frozen.amount != DISPUTE_CAP:
                raise NodeConnectionError("The frozen slice differs from the approved refund.")
            params = DraftProposedParams(
                term_cid=hold.term_cid, hold_id=hold.hold_id, amount=frozen.amount, in_reply_to=hold.term_cid,
            )
        request = DraftIntentRequest(
            proposal_id=key, action_kind=kind, purpose=purpose, data_scope=["action:unspecified"],
            recipient_authority_id=TRANSFER_RECIPIENT, proposed_params=params, expires_at=mandate.expires_at,
        )
        response = self._call("draft submission", lambda: self._client.submit_draft(request, idempotency_key=key))
        return draft_view(response)

    def get_meta(self) -> NodeMeta:
        meta = self._call("metadata lookup", self._client.get_meta)
        health = self._call("health lookup", self._client.get_health)
        return node_meta_view(meta, health)

    def get_principal(self) -> PrincipalState:
        return principal_view(self._call("principal lookup", self._client.get_principal))

    def get_balances(self) -> list[BalanceView]:
        response = self._call("balance lookup", self._client.get_balances)
        return [balance_view(item, index) for index, item in enumerate(response.balances)]

    def list_holds(self) -> list[HoldView]:
        response = self._call("hold lookup", self._client.list_holds)
        return [hold_view(item, index=index) for index, item in enumerate(response.holds)]

    def request_mandate(
        self, req: MandateRequestInput, *, idempotency_key: str
    ) -> ApprovalHandoff:
        if self._has_import():
            watermark = self.get_principal().watermark_seq
            hold = next((h for h in self.list_holds() if h.frozen_slice_micro), None)
            if hold is None:
                raise NodeConnectionError("There is no longer an open dispute on this node.")
            if req.max_budget_micro != TRANSFER_CAP or not 1 <= req.duration_days <= 30:
                raise NodeConnectionError("The transfer mandate must keep the original budget and a valid duration.")
            window = req.duration_days * 24
            request = SdkMandateRequestInput(
                allowed_actions=list(TRANSFER_ACTIONS),
                purpose_rules=["action:observe", "action:dispute_submit"],
                recipient_rules=[TRANSFER_RECIPIENT], data_scope=["action:unspecified"],
                per_asset_limits=[AssetLimitView(asset_id=hold.asset_id, max_amount=TRANSFER_CAP)],
                per_action_limits=[ActionLimitView(
                    action_kind=ActionKind.DISPUTE_SUBMIT, asset_id=hold.asset_id, max_amount=DISPUTE_CAP,
                )],
                window_epochs=str(window), expires_at=str(watermark + window),
            )
            response = self._call("mandate request", lambda: self._client.request_mandate(
                request, idempotency_key=idempotency_key,
            ))
            handoff = approval_view(response.approval)
            if handoff is None:
                raise NodeConnectionError("The node did not return an owner approval request.")
            return handoff
        current = self._active_mandate()
        recipients = list(current.recipient_rules)
        response = self._call(
            "mandate request",
            lambda: self._client.request_mandate(
                SdkMandateRequestInput(
                    allowed_actions=[ActionKind(item) for item in req.actions],
                    data_scope=[],
                    expires_at=current.expires_at,
                    per_asset_limits=[
                        AssetLimitView(
                            asset_id=current.per_asset_limits[0].asset_id,
                            max_amount=req.max_budget_micro,
                        )
                    ],
                    purpose_rules=[GENERIC_PURPOSE],
                    recipient_rules=recipients,
                    window_epochs=str(req.duration_days * 24),
                ),
                idempotency_key=idempotency_key,
            ),
        )
        approval = approval_view(response.approval)
        assert approval is not None
        return approval

    def create_terms_draft(
        self, req: TermsDraftInput, *, idempotency_key: str
    ) -> TermsDraftResult:
        self._ensure_schema()
        protocol_terms = ProtocolTermsInput.model_validate(req.protocol_terms)
        app_body = dict(req.app_terms)
        if protocol_terms.observation_slots:
            app_body["observation_slots"] = protocol_terms.observation_slots
            protocol_terms = protocol_terms.model_copy(update={"observation_slots": []})
        response = self._call(
            "terms draft",
            lambda: self._client.submit_terms_draft(
                TermsDraftRequest(
                    protocol_terms=protocol_terms,
                    app_terms=AppTermsObject(
                        app_schema_cid=self._ensure_schema(),
                        body=app_body,
                    ),
                ),
                idempotency_key=idempotency_key,
            ),
        )
        return TermsDraftResult(
            term_cid=response.term_cid,
            all_in_total_micro=amount_view(
                response.all_in_total.amount,
                response.all_in_total.amount_display,
                "POST /agent/v1/terms-drafts",
                "/all_in_total/amount_display",
            ),
            asset_id=response.all_in_total.asset_id,
            exponent=response.all_in_total.exponent,
        )

    def submit_draft(
        self, draft: DraftIntentInput, *, idempotency_key: str
    ) -> DraftOutcome:
        if draft.suggested_action == "PAY_HOLD":
            quote = draft.model_copy(update={"suggested_action": "QUOTE_ACCEPT"})
            self._submit_draft(quote, f"{idempotency_key}:quote")
        return self._submit_draft(draft, idempotency_key)

    def list_operations(self) -> list[OperationView]:
        # 200 is the most the node gives in one answer.
        response = self._call("operation list", lambda: self._client.list_operations(limit=200))
        return [operation_view(item, index=index) for index, item in enumerate(response.operations)]

    def get_operation(self, operation_id: str) -> OperationView | None:
        try:
            response = self._call("operation lookup", lambda: self._client.get_operation(operation_id))
        except NodeConnectionError as exc:
            if exc.status_code == 404:
                return None
            raise
        return operation_view(response)

    def reconcile_operation(
        self, operation_id: str, *, idempotency_key: str
    ) -> OperationView:
        response = self._call(
            "operation reconciliation",
            lambda: self._client.reconcile_operation(
                operation_id,
                idempotency_key=idempotency_key,
            ),
        )
        return operation_view(response)

    def get_events(self, *, cursor: str | None = None) -> EventFeedPage:
        """Read every event after ``cursor``. ``has_more`` is True when reading stopped early."""
        history = self._call("event feed", lambda: self._client.read_events(cursor=cursor))
        for item in history.events:
            self._note_ending(item)
        return EventFeedPage(
            events=[event_view(item, index) for index, item in enumerate(history.events)],
            next_cursor=history.next_cursor or "0",
            has_more=not history.complete,
            # The feed calls a complete stream settled. That is never true beside a coverage breach.
            stream_complete=self._receipt_final_seen and not self._breach_seen,
        )

    def submit_bundle_import(
        self, bundle_payload: str, *, idempotency_key: str
    ) -> BundleImportView:
        encoded = base64.b64encode(bundle_payload.encode("utf-8")).decode("ascii")
        response = self._call(
            "bundle import",
            lambda: self._client.request_bundle_import(
                BundleImportRequest(bundle_b64=encoded),
                idempotency_key=idempotency_key,
            ),
        )
        return self._bundle_import_view(response)

    def _bundle_import_view(self, response: BundleResponse) -> BundleImportView:
        view = bundle_view(response)
        if view.state != "IMPORTED":
            return view
        holds = self.list_holds()
        terms = {hold.term_cid for hold in holds}
        return view.model_copy(
            update={
                "carried_budget": self.get_principal().budget,
                "carried_holds": holds,
                "carried_unknown_ops": [
                    op.original_operation_id for op in self.list_operations()
                    if op.reconcilable and op.action_kind == "PAY_HOLD" and op.term_cid in terms
                ],
            }
        )

    def get_latest_bundle_import(self) -> BundleImportView | None:
        response = self._call(
            "bundle import history",
            lambda: self._client.list_bundle_imports(limit=1),
        )
        return self._bundle_import_view(response.imports[0]) if response.imports else None

    def list_sealed_deliveries(self) -> list[SealedDeliveryRef]:
        events = self._all_events()
        return [item for event in events if (item := sealed_ref_view(event)) is not None]

    def open_sealed(self, sealed_id: str, *, idempotency_key: str) -> SealedPlaintext:
        response = self._call(
            "sealed open",
            lambda: self._client.open_sealed(
                sealed_id,
                purpose=GENERIC_PURPOSE,
                idempotency_key=idempotency_key,
            ),
        )
        return sealed_plaintext_view(response)

    def get_bom(self, bom_revision_cid: str) -> SpineBomView | None:
        try:
            response = self._call("BOM lookup", lambda: self._client.get_bom(bom_revision_cid))
        except NodeConnectionError as exc:
            if exc.status_code == 404:
                return None
            raise
        return bom_view(response)

    def _all_events(self) -> list[AgentEvent]:
        history = self._call("event history", self._client.read_events)
        self._history_cut_short = not history.complete
        return history.events

    _event_amount = staticmethod(event_amount)

    def _find_offer(self, offer_id: str) -> OfferView | None:
        offers = self._call(
            "offer lookup",
            lambda: self._client.query_spine(spine_class="EPISODES", object_id=offer_id),
        )
        if not offers.revisions:
            return None
        revisions = self._call(
            "quote lookup", lambda: self._client.query_spine(spine_class="EPISODES")
        ).revisions
        quotes = [
            item
            for item in revisions
            if isinstance(item.payload.get("term_cid"), str)
            and item.payload.get("offer_id", offer_id) == offer_id
        ]
        if len(quotes) != 1:
            return None
        quote = quotes[0]
        terms = self._call(
            "pinned terms lookup",
            lambda: self._client.get_terms(str(quote.payload["term_cid"])),
        )
        return offer_view(offers.revisions[0], quote, terms)

    def get_offer(self, offer_id: str) -> OfferView | None:
        cached = self._offers.get(offer_id)
        if cached is not None:
            return cached
        offer = self._find_offer(offer_id)
        if offer is not None:
            self._offers[offer_id] = offer
        return offer

    def search_offers(
        self,
        *,
        region_coarse: str,
        check_in: str,
        check_out: str,
        idempotency_key: str,
    ) -> SearchResultView:
        outcome = self.submit_draft(
            DraftIntentInput(
                suggested_action="DISCOVER",
                purpose="nomad:action",
                proposed_params={
                    "region_coarse": region_coarse,
                    "check_in": check_in,
                    "check_out": check_out,
                },
            ),
            idempotency_key=idempotency_key,
        )
        offers = []
        for event in self._all_events():
            if (
                event.kind == "episode.captured"
                and event.operation_id == outcome.operation_id
                and event.episode_id
            ):
                episode_id = event.episode_id
                revision = self._call(
                    "discovered offer",
                    lambda episode_id=episode_id: self._client.get_spine_revision(episode_id),
                )
                offer = self.get_offer(revision.object_id)
                if offer is not None:
                    offers.append(offer)
        return SearchResultView(
            region_coarse=region_coarse,
            check_in=check_in,
            check_out=check_out,
            draft_outcome=outcome,
            offers=offers,
        )

    def get_active_stay(self) -> StayView | None:
        operations = self._call("operation list", self._client.list_operations).operations
        candidates = [
            item
            for item in operations
            if item.term_cid
            and item.action_kind in {ActionKind.PAY_HOLD, ActionKind.OBSERVE}
            and EQUIVOCATION_PROVEN not in {code.value for code in item.reason_codes}
        ]
        if not candidates:
            return None
        imported = self._has_import()
        operation = next((row for row in candidates if row.action_kind == ActionKind.PAY_HOLD),
                         candidates[-1]) if imported else candidates[-1]
        assert operation.term_cid is not None
        terms = self._call("terms lookup", lambda: self._client.get_terms(operation.term_cid))
        matching_holds = [
            (index, item)
            for index, item in enumerate(self._call("hold lookup", self._client.list_holds).holds)
            if item.term_cid == operation.term_cid
        ]
        hold_index, hold = matching_holds[0] if matching_holds else (0, None)
        hold_projection = hold_view(hold, index=hold_index) if hold else None
        breached = [
            view for index, item in matching_holds if (view := hold_view(item, index=index)).breached
        ]
        preview = terms.hold_previews[0] if terms.hold_previews else None
        principal = (
            hold_projection.principal_micro
            if hold_projection
            else amount_view(
                terms.protocol_terms.price,
                terms.protocol_terms.price_display,
                terms_route(terms.term_cid),
                "/protocol_terms/price_display",
            )
        )
        carry = hold_projection.carry_buffer_micro if hold_projection else None
        if carry is None and preview is not None:
            carry = amount_view(
                preview.carry_amount,
                preview.carry_amount_display,
                terms_route(terms.term_cid),
                "/hold_previews/0/carry_amount_display",
            )
        total = hold_projection.total_locked_micro if hold_projection else amount_view(
            terms.all_in_total.amount,
            terms.all_in_total.amount_display,
            terms_route(terms.term_cid),
            "/all_in_total/amount_display",
        )
        body = terms.app_terms.body
        events = self._all_events()
        # The node leaves out a hold that it cannot read just now. Its event still tells the breach.
        in_breach = bool(breached) or any(
            is_breach(item) and item.term_cid == operation.term_cid for item in events
        )
        sealed = next(
            (
                item.sealed_id
                for item in reversed(events)
                if item.kind == "sealed.received" and item.term_cid == operation.term_cid
            ),
            None,
        )
        return StayView(
            stay_id=body.get("stay_id") if isinstance(body.get("stay_id"), str) else None,
            source_kind="IMPORTED" if imported else "DIRECT_BOOKING",
            term_cid=operation.term_cid,
            hold_id=hold.hold_id if hold else None,
            host_authority_id=TRANSFER_RECIPIENT if imported else (
                body.get("host_authority_id") if isinstance(body.get("host_authority_id"), str)
                else self._active_mandate().recipient_rules[0]
            ),
            host_fingerprint=None,
            listing_title_untrusted=str(body.get("title", "")),
            listing_notes_untrusted=body.get("description")
            if isinstance(body.get("description"), str)
            else None,
            region_coarse=str(body.get("region_coarse", "")),
            check_in=body.get("check_in") if isinstance(body.get("check_in"), str) else None,
            check_out=body.get("check_out") if isinstance(body.get("check_out"), str) else None,
            nights_label=None,
            status_label="Coverage breach" if in_breach else operation.stage.value,
            undisputed_settled=any(
                row.term_cid == operation.term_cid and row.action_kind == ActionKind.OBSERVE
                and row.stage.value in {"CONFIRMED", "SETTLED"} for row in candidates
            ) if imported else operation.stage.value == "SETTLED" and not in_breach,
            dispute_open=bool(hold and hold.frozen_slices),
            asset_id=terms.all_in_total.asset_id,
            exponent=terms.all_in_total.exponent,
            principal_micro=principal,
            carry_buffer_micro=carry,
            total_locked_micro=total,
            undisputed_micro=hold_projection.undisputed_micro if hold_projection and not breached else None,
            frozen_slice_micro=hold_projection.frozen_slice_micro if hold_projection else None,
            sealed_id=sealed,
            receipt_id=operation.receipts[0].receipt_digest if operation.receipts else None,
            breached_holds=breached,
        )

    def get_active_dispute(self) -> DisputeView | None:
        if self._has_import():
            for index, row in enumerate(self._call("hold lookup", self._client.list_holds).holds):
                if not row.frozen_slices:
                    continue
                hold = hold_view(row, index=index)
                return DisputeView(
                    dispute_id=row.frozen_slices[0].slice_id, stay_id=None, hold_id=hold.hold_id,
                    term_cid=hold.term_cid, reason="Frozen slice", asset_id=hold.asset_id,
                    exponent=hold.exponent, total_hold_micro=hold.principal_micro,
                    undisputed_micro=hold.undisputed_micro, frozen_slice_micro=hold.frozen_slice_micro,
                    pinned_rule_summary="", pinned_min_refund_micro=None, pinned_max_refund_micro=None,
                    proposed_refund_principal_micro=hold.frozen_slice_micro,
                    proposed_refund_live_micro=None, proposed_host_award_micro=None,
                    proposed_demurrage_micro=None, within_pinned_limits=None,
                    counterparty_statement_untrusted="", status="PROVISIONAL_HOLD",
                )
            return None
        for event in reversed(self._all_events()):
            if event.kind == "notice.dispute" and event.dispute is not None:
                return dispute_view(event)
        return None

    def get_receipt(self, receipt_id: str | None = None) -> ReceiptView | None:
        operations = self._call("operation list", self._client.list_operations).operations
        for operation in reversed(operations):
            for receipt in operation.receipts:
                if receipt_id is not None and receipt.receipt_digest != receipt_id:
                    continue
                if not operation.bom_revision_digest:
                    continue
                bom = self.get_bom(operation.bom_revision_digest)
                if bom is None:
                    continue
                accepted_contract_digest = receipt.accepted_contract_digest
                terms = self._call(
                    "receipt terms",
                    lambda digest=accepted_contract_digest: self._client.get_terms(digest),
                )
                events = self._all_events()
                operation_events = [
                    (index, item)
                    for index, item in enumerate(events)
                    if item.operation_id == operation.operation_id
                ]
                final = next(
                    (item for item in operation_events if item[1].kind == "receipt.final"),
                    None,
                )
                net_cost = None
                payout = None
                if final is not None:
                    final_index, final_event = final
                    net_cost = self._event_amount(final_event, final_index, "payer_net_cost")
                    payout = self._event_amount(final_event, final_index, "payee_amount")
                if net_cost is None:
                    principal = self._call("receipt budget", self._client.get_principal)
                    if not principal.budgets:
                        continue
                    net_cost = amount_view(
                        principal.budgets[0].spent_amount,
                        principal.budgets[0].spent_amount_display,
                        PRINCIPAL_ROUTE,
                        "/budgets/0/spent_amount_display",
                    )
                refund = None
                line_items = []
                breached_holds = [
                    hold for hold in self.list_holds() if hold.term_cid == terms.term_cid and hold.breached
                ]
                # The node leaves out a hold that it cannot read just now. Its event still tells the breach.
                breached = bool(breached_holds) or any(is_breach(event) for _, event in operation_events)
                for event_index, event in operation_events:
                    if event.kind != "hold.updated":
                        continue
                    if payout is None:
                        payout = self._event_amount(event, event_index, "payee_amount")
                    if refund is None and event.payload.get("state") != "SETTLED":
                        refund = self._event_amount(event, event_index, "returned")
                    for field in (
                        "payee_amount", "demurrage", "rebate", "returned", "breach_open", "breach_secured",
                    ):
                        amount = self._event_amount(event, event_index, field)
                        if amount is not None:
                            line_items.append(
                                ReceiptLineItem(
                                    label=HOLD_FIGURE_LABELS[field] if breached else field,
                                    party=event.verification.sender_authority_id or "",
                                    amount_micro=amount,
                                    asset_id=terms.all_in_total.asset_id,
                                    exponent=terms.all_in_total.exponent,
                                )
                            )
                return ReceiptView(
                    receipt_id=receipt.receipt_digest,
                    stay_id=None,
                    term_cid=receipt.accepted_contract_digest,
                    block_seq=int(receipt.checkpoint_seq) if receipt.checkpoint_seq else None,
                    finalized=receipt.status == "ACCEPTED" and not breached,
                    status_label="Coverage breach" if breached else receipt.status,
                    asset_id=terms.all_in_total.asset_id,
                    exponent=terms.all_in_total.exponent,
                    total_locked_micro=amount_view(
                        terms.all_in_total.amount,
                        terms.all_in_total.amount_display,
                        terms_route(terms.term_cid),
                        "/all_in_total/amount_display",
                    ),
                    # The node names no total after a breach. The lines below give what each hold paid.
                    payout_to_host_micro=None if breached else payout,
                    refund_to_guest_micro=None if breached else refund,
                    demurrage_to_commons_micro=None,
                    net_guest_cost_micro=net_cost,
                    line_items=line_items,
                    breached=breached,
                    breached_holds=breached_holds,
                    bom=bom,
                )
        return None

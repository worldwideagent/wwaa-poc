"""AgentClient-backed HostDataPort with lifecycle-managed EventPoller ingestion."""

import logging
import os
from collections.abc import Callable
from dataclasses import replace
from threading import Event as ThreadEvent
from threading import Lock, Thread
from typing import TypeVar

import httpx
from pydantic import ValidationError
from wwaa_app_sdk import (
    ActionKind,
    AgentApiError,
    AgentClient,
    AppSchemaRegisterRequest,
    AssetLimitView,
    DraftIntentRequest,
    DraftProposedParams,
    EpisodeIngestRequest,
    EventPoller,
    MandateRequestInput,
    MandateSummary,
    NodeUnreachable,
    PrincipalResponse,
    PromotionProposalRequest,
    ProtocolTermsInput,
    SealedCreateRequest,
    TermsDraftRequest,
    TermsHoldLine,
)
from wwaa_app_sdk import OutcomeUnknown as SdkOutcomeUnknown

from .equivocation import EQUIVOCATION
from .models import (
    DIVIDED_PAYEE_LABEL,
    ApprovalCard,
    AppTerms,
    Calendar,
    CalendarEntry,
    DraftIntent,
    Earnings,
    Event,
    EventFeed,
    HoldView,
    LienView,
    Listing,
    OpenClaimView,
    Operation,
    PostingView,
    SealedDeliveryRequest,
    Terms,
    TermsDraft,
    hold_role,
    posting_fields,
)
from .modules import MODULE_ID, ModuleStatus, read_module, single_hold_offer
from .offer_terms import (
    DAMAGE_AMOUNT,
    DAMAGE_CLAIM_WINDOW_EPOCHS,
    DAMAGE_DEFAULT_ACTION,
    DAMAGE_HOLD_ID,
    DAMAGE_MAX_HOLD_EPOCHS,
    DEFAULT_PROVIDER_MANDATE_EPOCHS,
    MANDATE_ASSET_CAP,
    OBSERVATION_SLOTS,
    PRICE,
    PROVIDER_ACTIONS,
    RULE_SCHEMAS,
    STAY_AMOUNT,
    STAY_DEFAULT_ACTION,
    STAY_HOLD_ID,
    STAY_MAX_HOLD_EPOCHS,
    STAY_SLOT,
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
_READ_TIMEOUT = 5.0
_WRITE_TIMEOUT = httpx.Timeout(30.0, connect=5.0)
_VERIFIER = "maya"
_CONSULTATION = "rights:consult"


class _SharedTransport(httpx.BaseTransport):
    """Forward calls and leave closing the real transport to its owner."""

    def __init__(self, inner: httpx.BaseTransport) -> None:
        self._inner = inner

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        return self._inner.handle_request(request)

    def close(self) -> None:
        return None


class NodeAdapterError(Exception):
    """A node failure suitable for an application error page."""

    def __init__(self, message: str, *, status_code: int | None = None) -> None:
        self.status_code = status_code
        super().__init__(message)


class OutcomeUnknown(Exception):
    """A write may have reached the node and has no usable answer. The node may still complete it."""

    def __init__(self) -> None:
        super().__init__("Outcome unknown: check the operation")


def provider_mandate_epochs() -> str:
    """Read the provider-mandate duration. ``window_epochs`` is this duration, not a watermark sum."""
    raw = os.environ.get("WWAA_PROVIDER_MANDATE_EPOCHS", DEFAULT_PROVIDER_MANDATE_EPOCHS).strip()
    if not raw.isdecimal():
        raise ValueError("WWAA_PROVIDER_MANDATE_EPOCHS must be a decimal epoch count")
    return raw


def _published_offer(operations: list[object], term_cid: str) -> bool:
    """True when a PUBLISH for this term was allowed or dispatched. Ruling 15 does not promote it."""
    for item in operations:
        action = getattr(item, "action_kind", None)
        if getattr(item, "term_cid", None) != term_cid or getattr(action, "value", action) != "PUBLISH":
            continue
        decision = getattr(item, "decision", None)
        stage = getattr(item, "stage", None)
        if getattr(decision, "value", decision) == "ALLOW" or getattr(stage, "value", stage) in {
            "DISPATCHED",
            "CONFIRMED",
        }:
            return True
    return False


def _epoch_index(value: str) -> int:
    """Validate an epoch from a form before comparing it with a node expiry."""
    if not value.isascii() or not value.isdecimal() or len(value) > 20 or (value.startswith("0") and len(value) > 1):
        raise NodeAdapterError("Invalid validity epoch", status_code=422)
    return int(value)


def _current_mandate(
    principal: PrincipalResponse, action: str, recipient: str | None = None
) -> MandateSummary | None:
    """Use the same action and peer selection as the node, newest first.

    If the peer is known but the action isn't granted, the node still
    receives a bounded unsigned draft and reports the precise denial.
    """
    current = [
        mandate for mandate in reversed(principal.mandates)
        if _epoch_index(mandate.expires_at) > _epoch_index(principal.watermark)
        and (
            recipient in mandate.recipient_rules if recipient is not None else
            len(mandate.recipient_rules) == 1
            and mandate.recipient_rules[0] not in {principal.account_id, _VERIFIER}
        )
    ]
    return next(
        (m for m in current if ActionKind(action) in m.allowed_actions),
        current[0] if current else None,
    )


def _verifier_mandate(principal: PrincipalResponse) -> MandateSummary | None:
    """The publisher only receives the approved consultation, with no spending authority."""
    mandate = _current_mandate(principal, "PUBLISH", _VERIFIER)
    if (
        mandate is not None
        and mandate.recipient_rules == [_VERIFIER]
        and mandate.allowed_actions == [ActionKind.PUBLISH]
        and mandate.purpose_rules == [_CONSULTATION]
        and mandate.data_scope == ["app:opaque_terms"]
        and len(mandate.per_asset_limits) == 1
        and mandate.per_asset_limits[0].max_amount == MANDATE_ASSET_CAP
        and not mandate.fee_limits
    ):
        return mandate
    return None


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
        self._client = AgentClient(node_url, app_token, timeout=_READ_TIMEOUT, transport=transport)
        writer_transport = _SharedTransport(transport) if transport is not None else None
        self._writer = AgentClient(
            node_url,
            app_token,
            timeout=_WRITE_TIMEOUT,
            transport=writer_transport,
        )
        self._poller: EventPoller = self._client.poller(wait_ms=1000)
        self._node_id: str | None = None
        self._account_id: str | None = None
        self._schema_cid: str | None = None
        self._cursor: str | None = None
        self._events: dict[str, Event] = {}
        self._error: str | None = None
        self._last_contact_succeeded = False
        self._lock = Lock()
        self._stop = ThreadEvent()
        self._thread: Thread | None = None
        self._approval: ApprovalCard | None = None
        self._verifier_approval: ApprovalCard | None = None
        self._module_proposal: str | None = None
        self._rule_digest_ids: tuple[str, str, str] | None = None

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
    def account_id(self) -> str | None:
        """Return this node's account once health has been read."""
        return self._account_id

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
        except SdkOutcomeUnknown as exc:
            self._record_error(None)
            raise OutcomeUnknown() from exc
        except NodeUnreachable as exc:
            message = f"Not sent: no connection to the node at {self.node_url}. Nothing was changed."
            self._record_error(message)
            raise NodeAdapterError(message) from exc
        except AgentApiError as exc:
            if 400 <= exc.status_code < 500:
                self._record_error(exc.detail)
                raise NodeAdapterError(exc.detail, status_code=exc.status_code) from exc
            message = (
                f"Node request failed (HTTP {exc.status_code}): {exc.detail} Retry when the node is ready."
            )
            self._record_error(message)
            raise NodeAdapterError(message, status_code=exc.status_code) from exc
        except httpx.HTTPError as exc:
            # Only reads get here. The SDK reports a failed write as not sent or as unknown.
            message = f"Node unreachable at {self.node_url}. Check the node connection, then reload."
            self._record_error(message)
            raise NodeAdapterError(message) from exc
        except ValidationError as exc:
            message = "Node returned data that does not match the frozen API contract. Retry after fixing the node."
            self._record_error(message)
            raise NodeAdapterError(message) from exc
        self._record_error(None)
        return result

    def _write(self, call: Callable[[], _Result]) -> _Result:
        """Run one ledger-bound call on the long-timeout client."""
        try:
            result = call()
        except SdkOutcomeUnknown as exc:
            self._record_error(None)
            raise OutcomeUnknown() from exc
        self._record_error(None)
        return result

    def start(self) -> None:
        """Register the opaque schema, perform an initial poll, and start long-polling."""
        if self.is_polling:
            return
        self._stop.clear()
        self._poll_and_survive()
        self._thread = Thread(target=self._run, name="openstay-host-events", daemon=True)
        self._thread.start()

    def _run(self) -> None:
        while not self._stop.is_set():
            self._stop.wait(0.05 if self._poll_and_survive() else 1.0)

    def _poll_and_survive(self) -> bool:
        """Poll once. The page would show old data for good if a failure ended the worker."""
        try:
            self._connect_and_poll()
        except (NodeAdapterError, OutcomeUnknown):
            return False
        except Exception:
            if not self._stop.is_set():
                self._record_error("The host page could not process the node's events. It tries again.")
                logging.getLogger(__name__).exception("event polling failed")
            return False
        return True

    def _connect_and_poll(self) -> None:
        if self._node_id is None:
            health = self._call(self._client.get_health)
            self._node_id = health.node_id
            self._account_id = health.account_id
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

    def _refresh_events(self) -> None:
        """Pull events emitted by a write. A failed poll leaves the last good cursor."""
        schema_cid = self._schema_cid
        if schema_cid is None:
            return
        try:
            page = self._poller.poll_once(cursor=self._cursor)
        except (AgentApiError, ValidationError, httpx.HTTPError):
            return
        with self._lock:
            for event in page.events:
                self._events[event.event_id] = event_from_sdk(event, schema_cid)
            self._cursor = page.next_cursor

    def close(self) -> None:
        """Stop event ingestion and close the SDK transports at application shutdown."""
        self._stop.set()
        self._writer.close()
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
        principal = self._client.get_principal()
        has_mandate = _current_mandate(principal, "PUBLISH") is not None
        revisions = self._client.query_spine(spine_class="STATE").revisions
        episodes = self._client.query_spine(spine_class="EPISODES").revisions
        revisions = [*revisions, *episodes]
        offer = next((item for item in reversed(revisions) if "title" in item.payload), None)
        term_cid = offer.payload.get("term_cid") if offer else None
        if term_cid is None:
            term_revision = next((item for item in reversed(revisions) if "term_cid" in item.payload), None)
            term_cid = term_revision.payload["term_cid"] if term_revision else None
        operations = self._client.list_operations(limit=200).operations
        double_signed = tuple(
            operation_from_sdk(op) for op in operations if EQUIVOCATION in (code.value for code in op.reason_codes)
        )
        # The last accepted booking remains in State while a newer offer is
        # advertised. A fresh quote must use the latest confirmed publication.
        published = next((
            op for op in reversed(operations)
            if op.action_kind == ActionKind.PUBLISH and op.term_cid
            and op.decision.value == "ALLOW" and op.stage.value == "CONFIRMED"
        ), None)
        if published is not None:
            term_cid = published.term_cid
            if offer and offer.payload.get("term_cid") != term_cid:
                offer = None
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
                has_mandate=has_mandate,
                double_signed=double_signed,
            )
        pinned = self._client.get_terms(term_cid)
        listing = listing_from_sdk(
            pinned,
            revision=offer,
            published=_published_offer(operations, term_cid),
            has_mandate=has_mandate,
        )
        return replace(listing, double_signed=double_signed)

    def get_listing(self) -> Listing:
        """Read the current offer from node terms and memory, with no local defaults."""
        return self._call(self._get_listing)

    def module_status(self) -> ModuleStatus:
        """Read the published module, captured bytes, validation and promotion independently."""
        state = self._call(lambda: read_module(self._client, self._module_proposal))
        if not state.promoted:
            return state
        active = _verifier_mandate(self._call(self._client.get_principal)) is not None
        return replace(state, verifier_active=active, verifier_approval=None if active else self._verifier_approval)

    def module_action(self, action: str, *, operation_key: str) -> Operation | None:
        """Ask the provider's own node to perform one step selected on the Modules page."""
        return self._call(lambda: self._module_action(action, operation_key))

    def _module_action(self, action: str, key: str) -> Operation | None:
        state = self.module_status()
        if action == "ingest":
            if not state.publication or not state.procedure:
                raise NodeAdapterError("Wait for a signed module publication", status_code=409)
            if not state.source:
                self._client.ingest_episode(
                    EpisodeIngestRequest(
                        object_id=MODULE_ID, purpose="rights:module-procedure",
                        app_schema_cid=self._ensure_schema(),
                        payload={
                            "publication_episode_digest": state.publication,
                            "procedure_digest": state.procedure,
                        },
                    ),
                    idempotency_key=key,
                )
            return None
        if action == "promote":
            if not state.source or not state.bom or state.promoted:
                raise NodeAdapterError("Select a captured procedure first", status_code=409)
            # Reopening the same request after a restart retrieves its original handoff.
            proposal = self._client.request_promotion(
                PromotionProposalRequest(
                    source_revision_digest=state.source, target_object_id=MODULE_ID,
                    target_spine_class="PROCEDURES", bom_revision_digest=state.bom,
                ),
                idempotency_key=f"promote-{state.source[5:69]}",
            )
            self._module_proposal = proposal.proposal_id
            return None
        if action not in {"publish", "basic", "consult", "authorize"}:
            raise NodeAdapterError("Unknown module action", status_code=404)
        if action != "basic" and not (state.promoted and state.validation and state.procedure):
            raise NodeAdapterError("Complete validation and owner approval first", status_code=409)
        if action == "authorize":
            if state.verifier_active:
                raise NodeAdapterError("Verifier mandate already active", status_code=409)
            self._verifier_approval = self._request_mandate(key, _VERIFIER, verifier=True)
            return None
        if action in {"publish", "consult"} and not state.verifier_active:
            raise NodeAdapterError("Request a verifier mandate first", status_code=409)
        if action == "consult":
            listing = self._get_listing()
            if not listing.term_cid or not any(
                hold.hold_id == "h3" and hold.state == "OPEN" and hold.term_cid == listing.term_cid
                for hold in self.list_holds()
            ):
                raise NodeAdapterError("The instant checkout hold must be open", status_code=409)
            term_cid = listing.term_cid
        else:
            release, predicate, dispute = self._registered_rule_digests()
            policy = None
            if action == "publish":
                assert state.procedure is not None
                predicate = state.procedure
                policy = self._client.get_royalty_policy(predicate)
                if policy.bom_revision_digest != state.bom:
                    raise NodeAdapterError("The policy names another manifest", status_code=409)
            row = next((
                b for b in self._client.get_balances().balances if b.kind in {"bond_free", "bond_frozen"}
            ), None)
            if row is None:
                raise NodeAdapterError("The offer requires a provider bond", status_code=409)
            request = single_hold_offer(
                schema=self._ensure_schema(), asset=row.asset_id, exponent=row.exponent,
                release_rule=release, predicate=predicate, dispute_policy=dispute, policy=policy,
            )
            term_cid = self._client.submit_terms_draft(request, idempotency_key=f"{key}:terms").term_cid
        return self._submit_draft(
            DraftIntent(
                action_kind="PUBLISH", term_cid=term_cid, in_reply_to=None,
                recipient_authority_id=_VERIFIER if action == "consult" else "sam",
            ),
            operation_key=f"module-{action}-{key}",
            consultation=action == "consult",
        )

    def request_provider_mandate(self, *, operation_key: str, guest_account: str = "sam") -> ApprovalCard:
        """Ask the node for a provider mandate and keep the owner-console hand-off."""
        self._approval = self._call(lambda: self._request_mandate(operation_key, guest_account, verifier=False))
        return self._approval

    def _request_mandate(self, operation_key: str, recipient: str, *, verifier: bool) -> ApprovalCard:
        principal = self._client.get_principal()
        peers = self._client.list_peers()
        if (
            peers.account_id != principal.account_id
            or recipient == principal.account_id
            or (recipient == _VERIFIER) != verifier
            or not any(peer.account_id == recipient for peer in peers.peers)
        ):
            raise NodeAdapterError("Choose a counterparty in your node's directory for this role", status_code=409)
        rows = self._client.get_balances().balances
        row = next((item for item in rows if item.kind in {"bond_free", "bond_frozen"}), None)
        if row is None:
            row = next(iter(rows), None)
        if row is None:
            raise NodeAdapterError("Node returned no balance for the provider mandate", status_code=409)
        epochs = STAY_MAX_HOLD_EPOCHS if verifier else provider_mandate_epochs()
        watermark = principal.watermark
        # Epoch-index arithmetic (ruling 22). window_epochs is the duration, not this sum.
        expires_at = f"{int(watermark) + int(epochs)}"
        response = self._client.request_mandate(
            MandateRequestInput(
                allowed_actions=[ActionKind.PUBLISH] if verifier else [ActionKind(name) for name in PROVIDER_ACTIONS],
                budget_authority_id=None,
                data_scope=["app:opaque_terms"],
                expires_at=expires_at,
                fee_limits=[],
                per_action_limits=[],
                per_asset_limits=[AssetLimitView(asset_id=row.asset_id, max_amount=MANDATE_ASSET_CAP)],
                purpose_rules=[_CONSULTATION] if verifier else ["app:draft", "action:observe"],
                recipient_rules=[recipient],
                window_epochs=epochs,
            ),
            idempotency_key=operation_key,
        )
        return ApprovalCard(
            url=response.approval.url,
            digest=response.approval.approval_request_digest,
        )

    def pending_approval(self) -> ApprovalCard | None:
        """Return the hand-off from the latest mandate request."""
        return self._approval

    def author_offer(self, app_terms: AppTerms, *, operation_key: str) -> Terms:
        """Register rule documents and submit an unsigned offer. bond_ref stays null."""
        return self._call(lambda: self._author_offer(app_terms, operation_key))

    def _registered_rule_digests(self) -> tuple[str, str, str]:
        if self._rule_digest_ids is None:
            issued: list[str] = []
            for key, title, kind in RULE_SCHEMAS:
                response = self._call(
                    lambda key=key, title=title, kind=kind: self._client.register_app_schema(
                        AppSchemaRegisterRequest(
                            schema_document={
                                "type": "object",
                                "title": title,
                                "kind": kind,
                                "additionalProperties": False,
                            }
                        ),
                        idempotency_key=key,
                    )
                )
                issued.append(response.app_schema_cid)
            self._rule_digest_ids = (issued[0], issued[1], issued[2])
        return self._rule_digest_ids

    def _author_offer(self, app_terms: AppTerms, operation_key: str) -> Terms:
        schema_cid = self._ensure_schema()
        release_cid, predicate_cid, dispute_cid = self._registered_rule_digests()
        rows = self._client.get_balances().balances
        row = next((item for item in rows if item.kind in {"bond_free", "bond_frozen"}), None)
        if row is None:
            raise NodeAdapterError("Node returned no bond balance for the offer", status_code=409)
        request = TermsDraftRequest(
            protocol_terms=ProtocolTermsInput(
                asset_id=row.asset_id,
                exponent=row.exponent,
                price=PRICE,
                holds=[
                    TermsHoldLine(
                        hold_id=STAY_HOLD_ID,
                        amount=STAY_AMOUNT,
                        release_rule_digest=release_cid,
                        max_hold_epochs=STAY_MAX_HOLD_EPOCHS,
                        default_action=STAY_DEFAULT_ACTION,
                        settle_slot=STAY_SLOT,
                    ),
                    TermsHoldLine(
                        hold_id=DAMAGE_HOLD_ID,
                        amount=DAMAGE_AMOUNT,
                        release_rule_digest=release_cid,
                        max_hold_epochs=DAMAGE_MAX_HOLD_EPOCHS,
                        default_action=DAMAGE_DEFAULT_ACTION,
                        claim_window_epochs=DAMAGE_CLAIM_WINDOW_EPOCHS,
                    ),
                ],
                completion_predicate_digest=predicate_cid,
                dispute_policy_digest=dispute_cid,
                observation_slots=list(OBSERVATION_SLOTS),
                bond_ref=None,
            ),
            app_terms=app_terms_to_sdk(app_terms, schema_cid),
        )
        return terms_from_sdk(
            self._client.submit_terms_draft(request, idempotency_key=operation_key)
        )

    def publish_recipients(self) -> tuple[str, ...]:
        """An offer goes only to the single guest on the provider mandate."""
        return self._call(self._publish_recipients)

    def _publish_recipients(self) -> tuple[str, ...]:
        principal = self._client.get_principal()
        mandate = _current_mandate(principal, "PUBLISH")
        if mandate is None:
            raise NodeAdapterError(
                "Request a provider mandate before publishing an offer",
                status_code=409,
            )
        return tuple(mandate.recipient_rules)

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

    def _default_expiry(self, action: str, recipient: str) -> str:
        principal = self._client.get_principal()
        mandate = _current_mandate(principal, action, recipient)
        if mandate is None:
            raise NodeAdapterError("Request a current provider mandate for this recipient", status_code=409)
        return mandate.expires_at

    def _draft_app_terms(self, draft: DraftIntent) -> object | None:
        """OBSERVE and HOLD_RELEASE send null. Other drafts send the pinned terms verbatim."""
        if draft.action_kind in {"OBSERVE", "HOLD_RELEASE"} or draft.app_terms is None:
            return None
        return self._client.get_terms(draft.term_cid).app_terms

    def _submit_draft(self, draft: DraftIntent, operation_key: str, *, consultation: bool = False) -> Operation:
        action_kind = draft.action_kind
        recipient = draft.recipient_authority_id
        if recipient is None:
            raise NodeAdapterError(
                "The node event supplied no counterparty for this draft",
                status_code=409,
            )
        if consultation:
            grant = _verifier_mandate(self._client.get_principal())
            if grant is None or action_kind != "PUBLISH" or recipient != _VERIFIER:
                raise NodeAdapterError("A verifier mandate is required for this consultation", status_code=409)
            purpose, expiry = _CONSULTATION, grant.expires_at
        else:
            if recipient == _VERIFIER:
                raise NodeAdapterError("Verifier requests must go through Modules", status_code=409)
            purpose = "action:observe" if action_kind == "OBSERVE" else "app:draft"
            expiry = self._default_expiry(action_kind, recipient)
        if draft.expires_at and _epoch_index(draft.expires_at) < _epoch_index(expiry):
            expiry = draft.expires_at
        request = DraftIntentRequest(
            action_kind=action_kind,
            proposal_id=operation_key,
            purpose=purpose,
            data_scope=["app:opaque_terms"],
            recipient_authority_id=recipient,
            expires_at=expiry,
            proposed_params=DraftProposedParams(
                term_cid=draft.term_cid,
                in_reply_to=draft.in_reply_to,
                app_terms=self._draft_app_terms(draft),
            ),
        )
        operation = operation_from_draft(
            self._write(lambda: self._writer.submit_draft(request, idempotency_key=operation_key))
        )
        self._refresh_events()
        return operation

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

        def _reconcile() -> Operation:
            operation = operation_from_sdk(
                self._write(
                    lambda: self._writer.reconcile_operation(operation_id, idempotency_key=operation_key)
                )
            )
            self._refresh_events()
            return operation

        return self._call(_reconcile)

    def _seal_bounds(self, request: SealedDeliveryRequest, watermark: str) -> tuple[str, str]:
        """Fill an omitted window from the mandate, otherwise repeat the watermark.

        A fresh node has no mandate yet. The sealed call still has to be sent so a
        lost response can be reported as an unknown outcome instead of a 503.
        """
        not_before = request.valid_not_before or watermark
        principal = self._client.get_principal()
        mandate = _current_mandate(principal, "DELIVER_SEALED", request.recipient_authority_id)
        if request.valid_expires_at and (
            mandate is None or _epoch_index(request.valid_expires_at) < _epoch_index(mandate.expires_at)
        ):
            return not_before, request.valid_expires_at
        if mandate is not None:
            return not_before, mandate.expires_at
        return not_before, not_before

    def _seal_delivery(self, request: SealedDeliveryRequest, operation_key: str) -> Operation:
        if request.recipient_authority_id == _VERIFIER:
            raise NodeAdapterError("Access is for the guest only", status_code=409)
        health = self._client.get_health()
        not_before, expires_at = self._seal_bounds(request, health.watermark)
        sdk_request = SealedCreateRequest(
            recipient_authority_id=request.recipient_authority_id,
            term_cid=request.term_cid,
            in_reply_to=request.in_reply_to,
            valid_not_before=not_before,
            valid_expires_at=expires_at,
            plaintext={
                "secret": request.plaintext,
                "disclosure": "static_not_person_bound",
            },
        )
        operation = operation_from_sealed(
            self._write(lambda: self._writer.create_sealed(sdk_request, idempotency_key=operation_key))
        )
        self._refresh_events()
        return operation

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

    def _role_by_hold(self) -> dict[tuple[str, str], str]:
        roles: dict[tuple[str, str], str] = {}
        try:
            listing = self._get_listing()
        except NodeAdapterError:
            return roles
        if listing.term_cid is None or listing.terms_draft is None:
            return roles
        for line in listing.terms_draft.protocol_terms.holds:
            roles[(listing.term_cid, line.hold_id)] = hold_role(line.default_action, line.settle_slot)
        return roles

    def _hold_views(self) -> tuple[HoldView, ...]:
        holds = list(self._client.list_holds().holds)
        roles = self._role_by_hold()
        return tuple(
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
                role_label=roles.get((hold.term_cid, hold.hold_id), "Hold"),
                frozen_slice_id=hold.frozen_slices[0].slice_id if len(hold.frozen_slices) == 1 else None,
                frozen_amount=display_amount(
                    hold.frozen_slices[0].amount_display, "GET /agent/v1/holds",
                    f"/holds/{index}/frozen_slices/0/amount_display",
                ) if len(hold.frozen_slices) == 1 else None,
                open_claims=tuple(
                    OpenClaimView(
                        owed_to=self._party(claim.account_ref),
                        amount=display_amount(
                            claim.amount_display,
                            "GET /agent/v1/holds",
                            f"/holds/{index}/open_claims/{position}/amount_display",
                        ),
                        secured=display_amount(
                            claim.secured_amount_display,
                            "GET /agent/v1/holds",
                            f"/holds/{index}/open_claims/{position}/secured_amount_display",
                        ),
                    )
                    for position, claim in enumerate(hold.open_claims)
                ),
            )
            for index, hold in enumerate(holds)
        )

    def _party(self, account_ref: str) -> str:
        """Name the owner of one ledger account, as ``you`` for this node's own account."""
        account = account_ref.partition(":")[2] or account_ref
        return "you" if account == self._account_id else account

    def refund_frozen_slice(self, term_cid: str, slice_id: str, *, operation_key: str) -> Operation:
        """Confirm the displayed slice against a fresh ledger read and co-sign the refund."""
        def _refund() -> Operation:
            hold = next((
                h for h in self._client.list_holds().holds
                if h.hold_id == "h4" and h.term_cid == term_cid and h.state in {"OPEN", "FROZEN"}
                and len(h.frozen_slices) == 1 and h.frozen_slices[0].slice_id == slice_id
                and h.frozen_slices[0].hold_id == h.hold_id
            ), None)
            if hold is None:
                raise NodeAdapterError("This frozen slice is no longer available", status_code=409)
            request = DraftIntentRequest(
                action_kind=ActionKind.DISPUTE_SUBMIT, proposal_id=operation_key,
                purpose="app:draft", data_scope=["app:opaque_terms"],
                recipient_authority_id="sam", expires_at=self._default_expiry("DISPUTE_SUBMIT", "sam"),
                proposed_params=DraftProposedParams(
                    term_cid=hold.term_cid, in_reply_to=hold.term_cid,
                    hold_id=hold.hold_id, amount=hold.frozen_slices[0].amount,
                ),
            )
            return operation_from_draft(
                self._write(lambda: self._writer.submit_draft(request, idempotency_key=operation_key))
            )

        return self._call(_refund)

    def _postings(self, events: tuple[Event, ...]) -> tuple[PostingView, ...]:
        """One posting per hold and field. A receipt that repeats a field is skipped."""
        ranked = sorted(events, key=lambda event: (event.kind != "hold.updated", event.seq))
        seen_pairs: set[tuple[str, str]] = set()
        postings: list[PostingView] = []
        for event in ranked:
            raw_hold = event.payload.get("hold_id")
            hold_id = raw_hold if isinstance(raw_hold, str) else ""
            for key, label, audience in posting_fields(event.payload):
                display = event.payload.get(f"{key}_display")
                if not isinstance(display, str):
                    continue
                if hold_id:
                    token = (hold_id, key)
                    if token in seen_pairs:
                        continue
                    seen_pairs.add(token)
                elif any(seen_key == key for _seen_hold, seen_key in seen_pairs) or any(
                    item.label == label for item in postings
                ):
                    continue
                postings.append(
                    PostingView(
                        label=label,
                        amount=display_amount(
                            display,
                            "GET /agent/v1/events",
                            f"/events/{event.response_index}/payload/{key}_display",
                        ),
                        state=str(event.payload.get("state", event.kind)),
                        audience=audience,
                    )
                )
        return tuple(postings)

    def _get_earnings(self) -> Earnings:
        balances = self._client.get_balances().balances
        spendable = next(((index, row) for index, row in enumerate(balances) if row.kind == "spendable"), None)
        bond = next(
            ((index, row) for index, row in enumerate(balances) if row.kind in {"bond_free", "bond_frozen"}),
            None,
        )
        with self._lock:
            events = tuple(sorted(self._events.values(), key=lambda event: event.seq))
        postings = self._postings(events)
        settled_total = next(
            (
                item.amount
                for label in ("Stay settlement to Alex", DIVIDED_PAYEE_LABEL)
                for item in postings
                if item.label == label and item.audience == "payee"
            ),
            None,
        )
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
            holds=self._hold_views(),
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

    def list_holds(self) -> tuple[HoldView, ...]:
        """Read hold rows for the stay inbox, including which lines are still open."""
        return self._call(self._hold_views)

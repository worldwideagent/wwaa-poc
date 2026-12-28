"""Local Agent adapter. Request-local offer reads, no arithmetic.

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
import dataclasses
import logging
import re
import secrets
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

import httpx
from pydantic import ValidationError
from wwaa_app_sdk import (
    ActionKind,
    AgentClient,
    AgentEvent,
    AppSchemaRegisterRequest,
    AppTermsObject,
    AssetLimitView,
    BundleExportRequest,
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
    NodeUnreachable,
    NotFoundError,
    OutcomeUnknown,
    SchemaInvalidError,
    TokenInvalidError,
)
from wwaa_app_sdk.models import ActionLimitView, BomResponse, PinnedTermsResponse

from wwaaa_client.money import ASSET_ID
from wwaaa_client.port import (
    BalanceView,
    BillOfMaterials,
    EventPage,
    EventView,
    ExportHandoff,
    HoldView,
    LabelledMoney,
    MandateHandoff,
    MemoryEntry,
    Money,
    OfferView,
    OpenClaim,
    OperationView,
    PortConflict,
    PrincipalView,
    QuoteView,
    ReceiptView,
    SealedView,
    WalletActions,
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
PORTABLE_DISPUTE_LIMIT = "50000000"


def _expired(expires_at: str, watermark: str) -> bool:
    """Only compare the validated epoch indices, independent of budget figures."""
    return int(expires_at) <= int(watermark)


def _aggregate_money(
    asset_id: str,
    exponent: int,
    amount: object,
    display: object,
    route: str,
    pointer: str,
) -> Money | None:
    """One node aggregate, or None when the node did not send a display string."""
    if not isinstance(amount, str) or not isinstance(display, str) or display == "":
        return None
    return _copied(asset_id, exponent, amount, display, route, pointer)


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


_log = logging.getLogger(__name__)


class NodeAccessError(Exception):
    """The node could not be used. Sample data is not a substitute."""

    def __init__(self, status_code: int, message: str) -> None:
        self.status_code = status_code
        self.message = message
        super().__init__(message)


class DraftStatusUnknown(Exception):
    """A write may have reached the node and has no usable answer. The node may still finish it."""

    message = "Status unknown: checking, not retrying"


# A verified episode query can take several seconds on a busy three-booking stack.
# Keep the connect deadline short and allow longer for a block than a read.
_READ_TIMEOUT = httpx.Timeout(connect=5.0, read=15.0, write=5.0, pool=5.0)
_WRITE_TIMEOUT = httpx.Timeout(connect=5.0, read=30.0, write=30.0, pool=5.0)

_NODE_REFUSED = "The node could not complete that request."

_SPINE_WORDS = {
    "EPISODES": "Episodes",
    "STATE": "State",
    "PROCEDURES": "Procedures",
    "INVARIANTS": "Invariants",
    "NOTES": "Notes",
}

_STORY_AMOUNT = {
    "payee_amount": "counterparty proceeds",
    "returned": "refundable hold returned",
    "rebate": "carry rebate",
    "demurrage": "demurrage to commons",
}
# A plain release names no payee. A refund or a decision does, and it can close either hold.
_REFUNDED_AMOUNT = {"returned": "hold refunded: returned to you"}
# A divided hold went back only in part. One that was not fully covered still owes money.
_DIVIDED_AMOUNT = {
    "payee_amount": "divided hold: part paid to counterparty",
    "returned": "divided hold: part returned to you",
}
_BREACH_AMOUNT = {
    "payee_amount": "hold not fully covered: paid to counterparty",
    "returned": "hold not fully covered: paid back to you",
    "breach_open": "hold not fully covered: still owed",
    "breach_secured": "hold not fully covered: secured part of what is owed",
}
_CLOSED_HOLD_STATES = frozenset({"SETTLED", "RELEASED", "COVERAGE_BREACH"})

_BODY_LABELS = {
    "region_coarse": "Area",
    "access_code_kind": "Access code",
}

_DISCLOSURE_WORDS = {
    "static_not_person_bound": "static, not person-bound",
}


class _LeaseTransport(httpx.BaseTransport):
    """One injected transport, shared. ``close`` does not close it."""

    def __init__(self, inner: httpx.BaseTransport, gate: threading.Lock) -> None:
        self._inner = inner
        self._gate = gate

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        with self._gate:
            return self._inner.handle_request(request)

    def close(self) -> None:
        return None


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
# the marker keeps the hold route and pointer. Payee, demurrage, rebate,
# returned and the two breach figures exist only on the event.
_HOLD_EVENT_FIELDS = (
    "payee_amount",
    "demurrage",
    "rebate",
    "returned",
    "breach_open",
    "breach_secured",
)


def _event_digits(payload: dict[str, Any], field: str) -> tuple[str, str] | None:
    """The integer string and its display twin, when the payload has both."""
    digits = payload.get(field)
    shown = payload.get(field + "_display")
    if isinstance(digits, str) and isinstance(shown, str) and shown != "":
        return digits, shown
    return None


def _event_display(payload: dict[str, Any], field: str, index: int) -> tuple[str, str]:
    """A display twin and its pointer in the feed, or two empty strings."""
    shown = payload.get(field + "_display")
    if isinstance(shown, str) and shown:
        return shown, f"/events/{index}/payload/{field}_display"
    return "", ""


def _went_back_whole(payload: dict[str, Any]) -> bool:
    """True for a release that paid the counterparty nothing."""
    return payload.get("state") == "RELEASED" and payload.get("payee_amount") in (None, "0")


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
    route = f"GET /agent/v1/allocations/{allocation_digest}"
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
    """Host words as prose. Known keys get a plain label. Nothing is added."""
    lines: list[str] = []
    description = fields.get("description")
    if isinstance(description, str) and description:
        lines.append(description)
    for key, value in fields.items():
        if key in {"title", "description"}:
            continue
        label = _BODY_LABELS.get(key, key.replace("_", " "))
        if isinstance(value, str):
            lines.append(f"{label}: {value}")
        elif isinstance(value, bool):
            lines.append(f"{label}: {'true' if value else 'false'}")
        elif isinstance(value, int) and not isinstance(value, bool):
            lines.append(f"{label}: {value}")
    return "\n".join(lines)


def _role_word(object_id: str, purpose: str, revision_id: str) -> str:
    """A short role from the node's object id. The revision id is the fallback."""
    text = " ".join((object_id, purpose, revision_id)).lower()
    if "mandate" in text:
        return "mandate"
    if "quote" in text:
        return "quote"
    if "advert" in text or object_id.lower().startswith("offer"):
        return "offer"
    return revision_id


def _reliance_kind(object_id: str, purpose: str, revision_id: str) -> str:
    """offer, quote, or mandate when the node named one of those. Otherwise empty."""
    word = _role_word(object_id, purpose, revision_id)
    if word in {"offer", "quote", "mandate"}:
        return word
    if "offer" in " ".join((object_id, purpose, revision_id)).lower():
        return "offer"
    return ""


def _plain_disclosure(raw: str) -> str:
    """The disclosure word the node stored, or the known phrase for that token."""
    return _DISCLOSURE_WORDS.get(raw, raw)


def _plaintext_bits(plaintext: dict[str, Any]) -> tuple[str, str]:
    """Secret and disclosure copied from the node's opened object."""
    secret = plaintext.get("secret")
    if not isinstance(secret, str) or secret == "":
        access_code = plaintext.get("access_code")
        secret = access_code if isinstance(access_code, str) else ""
    raw = plaintext.get("disclosure")
    if not isinstance(raw, str) or raw == "":
        code_kind = plaintext.get("code_kind")
        raw = code_kind if isinstance(code_kind, str) else ""
    return secret, _plain_disclosure(raw)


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
        client = port._inbox_client
        # The node wakes a waiting poll when an event arrives. Keep the idle
        # interval below stop()'s join deadline instead of polling every 50 ms.
        self._poller = client.poller(wait_ms=1000, limit=50) if client is not None else None

    @property
    def unanswered(self) -> int:
        """Requests this loop gave up on after repeated failures."""
        return len(self._poller.parked) if self._poller is not None else 0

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
        """Stop the loop, then close the clients this port owns."""
        self.stop()
        self._port.close()

    def _loop(self) -> None:
        if self._poller is None:
            return
        backoff = 0.1
        while not self._stop.is_set():
            try:
                if self._port._inbox_client is None:
                    return
                seen = self._poller.handle_page(self._handle)
            except Exception as exc:
                # The event that failed comes first in the next poll. The poller
                # sets it aside after repeated failures, so the loop never ends here.
                if self._stop.is_set():
                    return
                _log.info("event poll will be repeated: %s", type(exc).__name__)
                with self._port._lock:
                    self._port._node_contact_succeeded = False
                if self._stop.wait(backoff):
                    return
                backoff = min(1.0, backoff * 2)
                continue
            backoff = 0.1
            with self._port._lock:
                self._port._node_contact_succeeded = True
            if not seen and self._stop.wait(0.05):
                return

    def _handle(self, event: AgentEvent) -> None:
        """Answer one request. The event id is the idempotency key, so a repeat has no further effect."""
        # The Check out button is the guest's observation. Answering
        # request.observation here would send a second OBSERVE.
        if not event.kind.startswith("request.") or event.kind == "request.observation":
            return
        try:
            self._port.answer_request(event)
        except PortConflict:
            _log.info("request %s already has an answer", event.event_id)


@dataclasses.dataclass
class _OfferBatch:
    """Read each pinned term once while rendering a single set of results."""

    revisions: dict[str, Any]
    events: tuple[AgentEvent, ...]
    terms: dict[str, PinnedTermsResponse | None] = dataclasses.field(default_factory=dict)

    def get_terms(self, client: AgentClient, cid: str) -> PinnedTermsResponse | None:
        if cid not in self.terms:
            try:
                self.terms[cid] = client.get_terms(cid)
            except NotFoundError:
                self.terms[cid] = None
        return self.terms[cid]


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
        self._history_complete = True
        self._drafts: dict[str, dict[str, Any]] = {}
        self._export: ExportHandoff | None = None
        self._opened: dict[str, dict[str, str]] = {}
        self._read: AgentClient | None = None
        self._write: AgentClient | None = None
        self._inbox_client: AgentClient | None = None
        self._client: AgentClient | None = None
        self._owned_transport: httpx.BaseTransport | None = None
        if unconfigured:
            self.inbox: NodeInbox | None = None
            return
        if transport is None:
            self._read = AgentClient(node_url, token, timeout=_READ_TIMEOUT)
            self._write = AgentClient(node_url, token, timeout=_WRITE_TIMEOUT)
            self._inbox_client = AgentClient(node_url, token, timeout=_READ_TIMEOUT)
        else:
            gate = threading.Lock()
            self._owned_transport = transport
            self._read = AgentClient(
                node_url, token, transport=_LeaseTransport(transport, gate), timeout=_READ_TIMEOUT
            )
            self._write = AgentClient(
                node_url, token, transport=_LeaseTransport(transport, gate), timeout=_WRITE_TIMEOUT
            )
            self._inbox_client = AgentClient(
                node_url, token, transport=_LeaseTransport(transport, gate), timeout=_READ_TIMEOUT
            )
        self._client = self._read
        self.inbox = NodeInbox(self)

    @property
    def notices(self) -> tuple[str, ...]:
        """Lines for the top of every page about events that were not answered or not read."""
        lines: list[str] = []
        waiting = self.inbox.unanswered if self.inbox is not None else 0
        if waiting:
            lines.append(
                f"This app could not answer {waiting} request(s) from your node. Restart the app to try again."
            )
        if not self._history_complete:
            lines.append("Your node holds more events than this app reads. The newest ones are missing here.")
        return tuple(lines)

    @property
    def node_contact_succeeded(self) -> bool:
        """Whether the latest guarded call or poll completed without a node error."""
        with self._lock:
            return self._node_contact_succeeded

    def close(self) -> None:
        """Close the owned clients, then the injected transport once."""
        clients = [self._read, self._write, self._inbox_client]
        self._read = None
        self._write = None
        self._inbox_client = None
        self._client = None
        for client in clients:
            if client is not None:
                client.close()
        transport = self._owned_transport
        self._owned_transport = None
        if transport is not None:
            transport.close()

    @contextmanager
    def _guard(self, *, raw_draft: bool = False) -> Iterator[None]:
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
            except OutcomeUnknown as exc:
                raise DraftStatusUnknown() from exc
            except SchemaInvalidError as exc:
                # Only the raw-draft probe consumes the parser's full problem record.
                # A screen needs a safe, fixed message even when the node echoes input.
                self._node_contact_succeeded = True
                if raw_draft:
                    raise
                raise NodeAccessError(400, "The node rejected this request (SCHEMA_INVALID).") from exc
            except IdempotencyKeyReusedError as exc:
                self._node_contact_succeeded = False
                raise PortConflict(exc.detail) from exc
            except ValidationError as exc:
                self._node_contact_succeeded = False
                raise NodeAccessError(503, "The node returned data this app cannot read.") from exc
            except NodeUnreachable as exc:
                self._node_contact_succeeded = False
                raise NodeAccessError(503, UNREACHABLE + " The request was not sent.") from exc
            except AgentApiError as exc:
                self._node_contact_succeeded = False
                raise NodeAccessError(exc.status_code, _NODE_REFUSED) from exc
            except httpx.HTTPError as exc:
                self._node_contact_succeeded = False
                raise NodeAccessError(503, UNREACHABLE) from exc
            else:
                self._node_contact_succeeded = True

    def _api(self) -> AgentClient:
        if self._read is None:
            raise NodeAccessError(503, UNREACHABLE)
        return self._read

    def _write_api(self) -> AgentClient:
        if self._write is None:
            raise NodeAccessError(503, UNREACHABLE)
        return self._write

    def principal(self) -> PrincipalView:
        with self._guard():
            return self._principal()

    def balances(self) -> tuple[BalanceView, ...]:
        with self._guard():
            return self._balances()

    def holds(self) -> tuple[HoldView, ...]:
        with self._guard():
            return self._holds()

    def wallet_actions(self, hold: HoldView) -> WalletActions:
        with self._guard():
            return self._wallet_actions(hold)

    def _wallet_actions(self, hold: HoldView) -> WalletActions:
        principal = self._api().get_principal()
        if hold.frozen:
            return WalletActions(
                term_cid=hold.term_cid, targets=tuple(t.node_id for t in principal.transfer_targets),
                handoff=self._export,
            )
        for index, mandate in reversed(list(enumerate(principal.mandates))):
            if (ActionKind.DISPUTE_SUBMIT not in mandate.allowed_actions
                    or "alex" not in mandate.recipient_rules
                    or _expired(mandate.expires_at, principal.watermark)):
                continue
            for line, cap in enumerate(mandate.per_action_limits):
                if cap.action_kind == ActionKind.DISPUTE_SUBMIT and cap.asset_id == hold.amount.asset_id:
                    return WalletActions(
                        term_cid=hold.term_cid, expires_at=mandate.expires_at,
                        dispute_limit=_copied(
                            cap.asset_id, hold.amount.exponent, cap.max_amount, cap.max_amount_display,
                            "GET /agent/v1/principal",
                            f"/mandates/{index}/per_action_limits/{line}/max_amount_display",
                        ),
                    )
            break
        return WalletActions(term_cid=hold.term_cid)

    def _portable_hold(self, term_cid: str) -> HoldView:
        hold = next((
            h for h in self._holds()
            if h.hold_id == "h4" and h.term_cid == term_cid and h.state in {"OPEN", "FROZEN"}
        ), None)
        if hold is None:
            raise NodeAccessError(409, "This stay is no longer active.")
        return hold

    def dispute_stay(self, term_cid: str, *, idempotency_key: str) -> OperationView:
        """Request only the fixed dispute authorized on the portable mandate."""
        with self._guard():
            hold = self._portable_hold(term_cid)
            actions = self._wallet_actions(hold)
            if (hold.state != "OPEN" or hold.frozen or not actions.dispute_limit
                    or actions.dispute_limit.amount != PORTABLE_DISPUTE_LIMIT):
                raise NodeAccessError(409, "The approved dispute is no longer available.")
            body = DraftIntentRequest(
                proposal_id="p" + idempotency_key.lower(), action_kind=ActionKind.DISPUTE_SUBMIT,
                purpose="action:dispute_submit", data_scope=["action:unspecified"],
                recipient_authority_id="alex", expires_at=actions.expires_at,
                proposed_params=DraftProposedParams(
                    term_cid=hold.term_cid, hold_id=hold.hold_id, amount=actions.dispute_limit.amount,
                ),
            )
            decision = self._write_api().submit_draft(body, idempotency_key=idempotency_key)
            draft = body.model_dump(mode="json")
            self._drafts[decision.operation_id] = draft
            return self._from_decision(decision, draft)

    def request_export(self, term_cid: str, target_node_id: str, *, idempotency_key: str) -> None:
        """Resolve the displayed destination and its delegate together from the node."""
        with self._guard():
            if not self._portable_hold(term_cid).frozen:
                raise NodeAccessError(409, "A frozen dispute is required for this transfer.")
            principal = self._api().get_principal()
            target = next((t for t in principal.transfer_targets if t.node_id == target_node_id), None)
            if target is None:
                raise NodeAccessError(409, "The selected destination is unavailable.")
            result = self._write_api().request_bundle_export(
                BundleExportRequest(
                    target_node_id=target.node_id, target_delegate_key_id=target.delegate_key_id,
                ),
                idempotency_key=idempotency_key,
            )
            self._export = ExportHandoff(
                result.bundle_id, result.status, result.approval.url if result.approval else None
            )

    def download_export(self, bundle_id: str) -> str | None:
        """This explicit read can stop the source node. Never poll it from a page refresh."""
        with self._guard():
            if not self._export or bundle_id != self._export.bundle_id:
                raise NodeAccessError(409, "This export does not match the owner hand-off.")
            result = self._write_api().get_bundle(bundle_id)
            if result.direction != "EXPORT" or result.bundle_id != bundle_id:
                raise NodeAccessError(409, "The node returned a different transfer.")
            if result.status == "READY" and result.bundle_b64:
                return result.bundle_b64
            self._export = ExportHandoff(
                bundle_id, result.status,
                result.approval.url if result.approval else self._export.approval_url,
            )
            return None

    def events(self, cursor: str | None = None) -> EventPage:
        with self._guard():
            return self._events(cursor)

    def offers(self) -> tuple[OfferView, ...]:
        with self._guard():
            return self._offers(_OfferBatch(self._episode_revisions(), self._raw_events(None)))

    def quoted_offers(
        self, *, region: str | None = None, offer_id: str | None = None,
    ) -> tuple[tuple[OfferView, QuoteView | None], ...]:
        with self._guard():
            batch = _OfferBatch(self._episode_revisions(), self._raw_events(None))
            return tuple(
                (offer, self._quote(offer, batch))
                for offer in self._offers(batch)
                if (region is None or offer.region_label == region)
                and (offer_id is None or offer.offer_id == offer_id)
            )

    def quote(self, offer_id: str) -> QuoteView | None:
        rows = self.quoted_offers(offer_id=offer_id)
        return rows[0][1] if rows else None

    def submit_draft(self, draft: dict[str, Any], *, idempotency_key: str) -> OperationView:
        with self._guard():
            return self._submit(draft, idempotency_key)

    def submit_raw_draft(self, raw: bytes, *, idempotency_key: str) -> OperationView:
        """Pass raw draft bytes to the SDK when its pending raw-submission method exists."""
        with self._guard(raw_draft=True):
            return self._submit_raw(raw, idempotency_key)

    def operation(self, operation_id: str) -> OperationView | None:
        with self._guard():
            return self._operation(operation_id)

    def list_operations(self) -> tuple[OperationView, ...]:
        with self._guard():
            # 200 is the most the node gives in one answer.
            rows = self._api().list_operations(limit=200).operations
            return tuple(self._from_operation(row, self._drafts.get(row.operation_id)) for row in rows)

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

    def request_mandate(
        self, *, idempotency_key: str, profile: str = "standard", provider_account: str = "alex"
    ) -> MandateHandoff:
        with self._guard():
            return self._request_mandate(idempotency_key, profile, provider_account)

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
        # Match the gate's newest registered mandate to its own budget.
        budget_index = 0
        if response.mandates:
            authority = response.mandates[-1].budget_authority_id
            budget_index = next(
                (i for i, row in enumerate(response.budgets) if row.budget_authority_id == authority), -1
            )
            if budget_index < 0:
                raise NodeAccessError(503, "The current mandate has no matching budget.")
        budget = response.budgets[budget_index]
        route = "GET /agent/v1/principal"
        limit = _copied(
            budget.asset_id,
            budget.exponent,
            budget.limit_amount,
            budget.limit_amount_display,
            route,
            f"/budgets/{budget_index}/limit_amount_display",
        )
        remaining = _copied(
            budget.asset_id,
            budget.exponent,
            budget.remaining_amount,
            budget.remaining_amount_display,
            route,
            f"/budgets/{budget_index}/remaining_amount_display",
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
        mandate = response.mandates[-1]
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
        labels = self._hold_labels({row.term_cid for row in response.holds})
        rows: list[HoldView] = []
        for index, row in enumerate(response.holds):
            # The wallet shows live_amount_display. Principal and locked stay on the row.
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
                    frozen=tuple(
                        _copied(
                            item.asset_id, row.exponent, item.amount, item.amount_display, route,
                            f"/holds/{index}/frozen_slices/{line}/amount_display",
                        )
                        for line, item in enumerate(row.frozen_slices)
                    ),
                    open_claims=tuple(
                        OpenClaim(
                            account=claim.account_ref.removeprefix("spendable:"),
                            amount=_copied(
                                row.asset_id, row.exponent, claim.amount, claim.amount_display, route,
                                f"/holds/{index}/open_claims/{line}/amount_display",
                            ),
                            secured=_copied(
                                row.asset_id, row.exponent, claim.secured_amount, claim.secured_amount_display,
                                route, f"/holds/{index}/open_claims/{line}/secured_amount_display",
                            ),
                        )
                        for line, claim in enumerate(row.open_claims)
                    ),
                    label=labels.get(row.hold_id, ""),
                    principal=_copied(
                        row.asset_id,
                        row.exponent,
                        row.principal_amount,
                        row.principal_amount_display,
                        route,
                        f"/holds/{index}/principal_amount_display",
                    ),
                    locked=_copied(
                        row.asset_id,
                        row.exponent,
                        row.locked_amount,
                        row.locked_amount_display,
                        route,
                        f"/holds/{index}/locked_amount_display",
                    ),
                )
            )
        return tuple(rows)

    def _hold_labels(self, term_cids: set[str]) -> dict[str, str]:
        """Stay and refundable labels from each term's default_action."""
        labels: dict[str, str] = {}
        for term_cid in term_cids:
            try:
                pinned = self._api().get_terms(term_cid)
            except NotFoundError:
                continue
            for line in pinned.protocol_terms.holds:
                if line.default_action == "settle":
                    labels[line.hold_id] = "Stay"
                elif line.default_action == "release":
                    labels[line.hold_id] = "Refundable damage hold"
        return labels

    def _raw_events(self, cursor: str | None) -> tuple[AgentEvent, ...]:
        history = self._api().read_events(cursor=cursor or None)
        if not cursor:
            self._history_complete = history.complete
        return tuple(history.events)

    def _events(self, cursor: str | None) -> EventPage:
        # An amount pointer counts from the first event after the cursor.
        views = tuple(self._event_view(row, index) for index, row in enumerate(self._raw_events(cursor)))
        return EventPage(views, views[-1].seq_label if views else cursor or "")

    def _event_view(self, event: AgentEvent, index: int) -> EventView:
        payload = event.payload if isinstance(event.payload, dict) else {}
        stage = payload.get("stage")
        stage_text = stage if isinstance(stage, str) else None
        reason = payload.get("reason")
        summary = stage_text or (reason if isinstance(reason, str) else "")
        action = payload.get("action_kind")
        hold_id = payload.get("hold_id")
        hold_state = None
        payee = returned = unpaid = secured = ("", "")
        if str(event.kind) == "hold.updated":
            state = payload.get("state")
            hold_state = state if isinstance(state, str) else None
            if not _went_back_whole(payload):
                payee = _event_display(payload, "payee_amount", index)
            returned = _event_display(payload, "returned", index)
            unpaid = _event_display(payload, "breach_open", index)
            secured = _event_display(payload, "breach_secured", index)
        return EventView(
            seq_label=event.seq,
            event_id=event.event_id,
            kind=str(event.kind),
            operation_id=event.operation_id,
            episode_id=event.episode_id,
            stage=stage_text,
            sealed_id=event.sealed_id,
            summary=summary,
            term_cid=event.term_cid if isinstance(event.term_cid, str) else None,
            action=action if isinstance(action, str) else None,
            hold_state=hold_state,
            payee_display=payee[0],
            payee_pointer=payee[1],
            returned_display=returned[0],
            returned_pointer=returned[1],
            refunded=_went_back_whole(payload) and payload.get("payee_amount") is not None,
            unpaid_display=unpaid[0],
            unpaid_pointer=unpaid[1],
            secured_display=secured[0],
            secured_pointer=secured[1],
            reason=reason if isinstance(reason, str) else "",
            hold_id=hold_id if isinstance(hold_id, str) else "",
        )

    def _episode_revisions(self) -> dict[str, Any]:
        """Use a single snapshot per lookup, without caching between requests."""
        return {
            row.revision_digest: row
            for row in self._api().query_spine(spine_class="EPISODES", limit=50).revisions
        }

    def _offers(self, batch: _OfferBatch) -> tuple[OfferView, ...]:
        revisions, events = batch.revisions, batch.events
        found: list[OfferView] = []
        seen: set[str] = set()
        advertised: set[tuple[str | None, str]] = set()
        for event in events:
            if str(event.kind) != "episode.captured" or not event.episode_id:
                continue
            cid = _advert_term(event)
            if cid is not None:
                identity = (event.verification.sender_authority_id, cid)
                if identity in advertised:
                    continue
                offer = self._advert_offer(event, cid, batch, seen)
                if offer is not None and offer.offer_id not in seen:
                    advertised.add(identity)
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
        batch: _OfferBatch,
        seen: set[str],
    ) -> OfferView | None:
        """Use the node's event id when separate terms share an advert topic."""
        revision = batch.revisions.get(event.episode_id or "")
        if revision is None:
            return None
        object_id = event.event_id if revision.object_id in seen else revision.object_id
        if not isinstance(object_id, str) or _PATH_ID.fullmatch(object_id) is None:
            return None
        pinned = batch.get_terms(self._api(), term_cid)
        if pinned is None:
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

    def _quote(self, offer: OfferView, batch: _OfferBatch) -> QuoteView | None:
        if offer.term_cid and _DIGEST.fullmatch(offer.term_cid):
            return self._pinned_quote(offer, batch)
        client = self._api()
        seen: list[str] = []
        carrier: dict[str, Any] = {}
        for revision in batch.revisions.values():
            payload = revision.payload or {}
            cid = payload.get("term_cid")
            if isinstance(cid, str) and _DIGEST.fullmatch(cid) and cid not in carrier:
                seen.append(cid)
                carrier[cid] = revision
        for cid in seen:
            pinned = batch.get_terms(client, cid)
            if pinned is None:
                continue
            body = pinned.app_terms.body
            listing = body.get("listing_id") if isinstance(body, dict) else None
            if listing != offer.offer_id:
                continue
            return self._quote_view(offer, pinned, carrier[cid])
        return None

    def _pinned_quote(self, offer: OfferView, batch: _OfferBatch) -> QuoteView | None:
        """Match the advert and the quote using their pinned term."""
        pinned = batch.get_terms(self._api(), offer.term_cid)
        if pinned is None:
            return None
        revision = self._commerce_revision(offer, batch.revisions, batch.events)
        if revision is None:
            return self._waiting_quote(offer)
        return self._quote_view(offer, pinned, revision)

    def _waiting_quote(self, offer: OfferView) -> QuoteView:
        """The advert arrived. The host has not issued a quote. No id is invented."""
        empty = Money(asset_id="", exponent=0, amount="0", display="")
        return QuoteView(
            offer_id=offer.offer_id,
            episode_id="",
            term_cid="",
            price=empty,
            refundable_hold=None,
            carry_buffer=None,
            total_to_lock=empty,
            lock_lines=(),
            counterparty_fingerprint="",
            expiry_label="",
            recipient_authority_id=offer.counterparty_id,
            accepted=False,
            waiting=True,
        )

    def _commerce_revision(
        self, offer: OfferView, revisions: dict[str, Any], events: tuple[AgentEvent, ...],
    ) -> Any:
        """The commerce.quote episode from this counterparty for this term."""
        for event in events:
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
        return None

    def _quote_view(self, offer: OfferView, pinned: PinnedTermsResponse, revision: Any) -> QuoteView:
        protocol = pinned.protocol_terms
        # Hold previews omit asset_id. Both fields below are on this same
        # pinned-terms object. Display strings are copied, not added.
        asset = protocol.asset_id
        exponent = protocol.exponent
        route = f"GET /agent/v1/terms/{pinned.term_cid}"
        actions = {line.hold_id: line.default_action for line in protocol.holds}
        lines: list[LabelledMoney] = []
        waiver = ""
        if protocol.rights_dependencies:
            waiver = pinned.app_terms.body.get("waiver_label", "")
            for index, dependency in enumerate(protocol.rights_dependencies):
                lines.append(LabelledMoney(
                    "Verifier fee included in the hold",
                    _copied(asset, exponent, dependency.fee, dependency.fee_display, route,
                            f"/protocol_terms/rights_dependencies/{index}/fee_display"),
                ))
        for index, preview in enumerate(pinned.hold_previews):
            action = actions.get(preview.hold_id)
            if action == "settle":
                label = "Stay and verifier" if protocol.rights_dependencies else "Stay"
            elif action == "release":
                label = "Refundable damage hold"
            else:
                label = f"{preview.hold_id} principal"
            lines.append(
                LabelledMoney(
                    label,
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
        author = _txt(getattr(revision, "author_principal", "")) or offer.counterparty_id
        if _RECIPIENT.fullmatch(author) is None:
            author = offer.counterparty_id
        valid_to = getattr(revision, "valid_to", None)
        expiry = valid_to if isinstance(valid_to, str) else ""
        # The episode id is the node's revision digest. A missing quote does not
        # borrow the term id.
        fingerprint = _txt(getattr(revision, "revision_digest", ""))
        refundable = _aggregate_money(
            asset,
            exponent,
            getattr(pinned, "refundable_hold_principal", None),
            getattr(pinned, "refundable_hold_principal_display", None),
            route,
            "/refundable_hold_principal_display",
        )
        carry = _aggregate_money(
            asset,
            exponent,
            getattr(pinned, "carry_buffer_total", None),
            getattr(pinned, "carry_buffer_total_display", None),
            route,
            "/carry_buffer_total_display",
        )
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
            refundable_hold=refundable,
            carry_buffer=carry,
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
            waiver=waiver if isinstance(waiver, str) else "",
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
            expires = principal.mandates[-1].expires_at
            if principal.mandates[-1].recipient_rules:
                recipient_rule = principal.mandates[-1].recipient_rules[0]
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
                # A term-bound draft sends no app_terms. The gate compares that
                # object with the pinned terms and denies a mismatch. The
                # proposer's words stay in the stored draft on this page.
                app_terms=None if isinstance(term, str) and term != "" else AppTermsObject(
                    app_schema_cid=cid, body=body
                ),
                in_reply_to=in_reply,
                term_cid=term_cid,
            ),
            expires_at=expires,
            source_manifest_digest=None,
        )
        decision = self._write_api().submit_draft(request, idempotency_key=idempotency_key)
        stored = copy.deepcopy(draft)
        self._drafts[decision.operation_id] = stored
        try:
            operation = client.get_operation(decision.operation_id)
        except (AgentApiError, httpx.HTTPError):
            # The node has decided. A failed read afterwards does not change that.
            return self._from_decision(decision, stored)
        return self._from_operation(operation, stored)

    def _submit_raw(self, raw: bytes, idempotency_key: str) -> OperationView:
        client = self._write_api()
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
        except (AgentApiError, httpx.HTTPError):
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
        if principal.mandates and principal.mandates[-1].recipient_rules:
            return principal.mandates[-1].recipient_rules[0]
        return None

    def _operation(self, operation_id: str) -> OperationView | None:
        try:
            operation = self._api().get_operation(operation_id)
        except NotFoundError:
            return None
        return self._from_operation(operation, self._drafts.get(operation_id))

    def _reconcile(self, operation_id: str, idempotency_key: str) -> OperationView:
        # Reconcile names the same operation. It does not submit a draft.
        operation = self._write_api().reconcile_operation(operation_id, idempotency_key=idempotency_key)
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
        # signer_invoked is a bool. One signature per operation: resume never
        # re-signs (gate_runner.py:904-911) and reconcile makes none (1533).
        invoked = "1" if operation.signer_invoked else "0"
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
        # Same one-signature invariant as _from_operation.
        invoked = "1" if decision.signer_invoked else "0"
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
            return SealedView(
                sealed_id=sealed_id,
                opened=True,
                plaintext=remembered.get("secret", ""),
                sender=remembered.get("sender", ""),
                title=remembered.get("title", ""),
                disclosure=remembered.get("disclosure", ""),
                secret=remembered.get("secret", ""),
            )
        for event in self._raw_events(None):
            payload = event.payload if isinstance(event.payload, dict) else {}
            named = event.sealed_id or _payload_text(payload, "sealed_id")
            if named != sealed_id:
                continue
            sender = event.verification.sender_authority_id
            term = event.term_cid if isinstance(event.term_cid, str) else ""
            return SealedView(
                sealed_id=sealed_id,
                opened=False,
                plaintext=None,
                sender=sender if isinstance(sender, str) else "",
                title=self._term_title(term),
            )
        return None

    def _term_title(self, term_cid: str) -> str:
        """Listing title from pinned terms. Empty when the node has no such term."""
        if term_cid == "":
            return ""
        try:
            pinned = self._api().get_terms(term_cid)
        except NotFoundError:
            return ""
        body = pinned.app_terms.body if isinstance(pinned.app_terms.body, dict) else {}
        title = body.get("title")
        return title if isinstance(title, str) else ""

    def _open_sealed(self, sealed_id: str, idempotency_key: str) -> SealedView:
        # ``action:sealed`` is a protocol purpose. The app's words are not in it.
        opened = self._write_api().open_sealed(
            sealed_id, purpose="action:sealed", idempotency_key=idempotency_key
        )
        secret, disclosure = _plaintext_bits(opened.plaintext)
        sender = opened.sender_authority_id if isinstance(opened.sender_authority_id, str) else ""
        title = self._term_title(opened.term_cid)
        self._opened[opened.sealed_id] = {
            "secret": secret,
            "disclosure": disclosure,
            "sender": sender,
            "title": title,
        }
        return SealedView(
            sealed_id=opened.sealed_id,
            opened=True,
            plaintext=secret,
            sender=sender,
            title=title,
            disclosure=disclosure,
            secret=secret,
        )

    def _receipt(self, operation_id: str) -> ReceiptView | None:
        client = self._api()
        try:
            operation = client.get_operation(operation_id)
        except NotFoundError:
            return None
        # A pointer counts from the first event of the feed.
        events = list(self._raw_events(None))
        finals = [
            (index, event)
            for index, event in enumerate(events)
            if str(event.kind) == "receipt.final"
            and (
                event.operation_id == operation_id
                or (operation.term_cid is not None and event.term_cid == operation.term_cid)
            )
        ]
        # Checkout submits the guest's OBSERVE. The host's co-sign can append
        # receipt.final for the same term. The page shows the latest final.
        # Before that, the booking still has an interim receipt from the holds
        # and the settled event.
        final_index = None
        final = None
        if finals:
            named = [item for item in finals if item[1].operation_id == operation_id]
            final_index, final = named[-1] if named else finals[-1]
        listed = list(client.list_holds().holds)
        settlement_id = final.operation_id if final is not None else None
        amounts, net_cost = self._story_amounts(events, listed, operation, settlement_id, final_index)
        detail = self._hold_detail(listed, operation)
        still_held = self._still_held(listed, operation)
        closed = self._term_closed(listed, operation)
        held: list[LabelledMoney] = list(still_held)
        if not closed:
            held.extend(self._exposure_lines(operation))
        payload = final.payload if final is not None and isinstance(final.payload, dict) else {}
        digest = _payload_text(payload, "bom_revision_digest") or operation.bom_revision_digest or ""
        fee_lines = _allocation_lines(client, settlement_id) if final is not None else []
        booked, verified = self._ledger_blocks(operation, events, final)
        return ReceiptView(
            operation_id=operation.operation_id,
            amounts=tuple(amounts),
            fee_lines=tuple(fee_lines),
            held=tuple(held),
            net_cost=net_cost,
            bom=self._load_bom(digest, operation),
            booked_block=booked,
            verified_block=verified,
            interim=final is None,
            detail_lines=tuple(detail),
            awaiting_host=not closed and final is None,
        )

    def _story_amounts(
        self,
        events: list[Any],
        listed: list[Any],
        operation: OperationResponse,
        settlement_id: str | None,
        final_index: int | None,
    ) -> tuple[list[LabelledMoney], Money | None]:
        """Worded receipt lines. The payee figure is copied once."""
        amounts: list[LabelledMoney] = []
        net_cost: Money | None = None
        saw_payee = saw_any = False
        for index, event in enumerate(events):
            body = event.payload if isinstance(event.payload, dict) else {}
            kind = str(event.kind)
            if kind == "hold.updated" and self._on_settlement(event, operation, settlement_id):
                whole = _went_back_whole(body)
                words: dict[str, str] = {}
                if body.get("state") == "COVERAGE_BREACH":
                    words = _BREACH_AMOUNT
                elif body.get("state") == "RELEASED" and body.get("payee_amount") is not None:
                    words = _REFUNDED_AMOUNT if whole else _DIVIDED_AMOUNT
                elif body.get("state") == "SETTLED" and body.get("returned") is not None:
                    words = _DIVIDED_AMOUNT
                for field in _HOLD_EVENT_FIELDS:
                    if field == "payee_amount" and (whole or (saw_payee and not words)):
                        continue
                    money = _event_money(body, field, index, listed, operation)
                    if money is None:
                        continue
                    if field == "payee_amount":
                        saw_any = True
                        saw_payee = saw_payee or not words
                    amounts.append(LabelledMoney(words.get(field) or _STORY_AMOUNT.get(field, field), money))
            elif kind == "receipt.final" and final_index is not None and index == final_index:
                if not saw_any:
                    payee = _event_money(body, "payee_amount", index, listed, operation)
                    if payee is not None:
                        amounts.append(LabelledMoney("counterparty proceeds", payee))
                net_cost = _event_money(body, "payer_net_cost", index, listed, operation)
        return amounts, net_cost

    def _on_settlement(self, event: AgentEvent, operation: OperationResponse, settlement_id: str | None) -> bool:
        """True for the settlement operation, or for this booking before a final exists."""
        if settlement_id is not None:
            return event.operation_id == settlement_id
        if event.operation_id == operation.operation_id:
            return True
        return operation.term_cid is not None and event.term_cid == operation.term_cid

    def _hold_detail(self, listed: list[Any], operation: OperationResponse) -> list[LabelledMoney]:
        """Protocol hold rows. The story lines above do not repeat them."""
        route = "GET /agent/v1/holds"
        lines: list[LabelledMoney] = []
        for index, row in enumerate(listed):
            if operation.term_cid is not None and row.term_cid != operation.term_cid:
                continue
            for name, digits, shown in (
                ("principal_amount", row.principal_amount, row.principal_amount_display),
                ("carry_amount", row.carry_amount, row.carry_amount_display),
                ("locked_amount", row.locked_amount, row.locked_amount_display),
                ("live_amount", row.live_amount, row.live_amount_display),
            ):
                lines.append(
                    LabelledMoney(
                        f"{name} {row.hold_id}",
                        _copied(row.asset_id, row.exponent, digits, shown, route, f"/holds/{index}/{name}_display"),
                    )
                )
        return lines

    def _still_held(self, listed: list[Any], operation: OperationResponse) -> list[LabelledMoney]:
        """Open refundable line, using locked_amount_display."""
        term = operation.term_cid
        rows = [row for row in listed if term is None or row.term_cid == term]
        release_ids = self._release_ids(term)
        if release_ids:
            chosen = [row for row in rows if row.hold_id in release_ids and row.state == "OPEN"]
        elif any(row.state in _CLOSED_HOLD_STATES for row in rows):
            chosen = [row for row in rows if row.state == "OPEN"]
        else:
            chosen = []
        route = "GET /agent/v1/holds"
        lines: list[LabelledMoney] = []
        for row in chosen:
            index = listed.index(row)
            lines.append(
                LabelledMoney(
                    "refundable hold still held",
                    _copied(
                        row.asset_id,
                        row.exponent,
                        row.locked_amount,
                        row.locked_amount_display,
                        route,
                        f"/holds/{index}/locked_amount_display",
                    ),
                )
            )
        return lines

    def _release_ids(self, term_cid: str | None) -> set[str]:
        """Hold ids whose default action is release and which have no settle slot."""
        if not term_cid:
            return set()
        try:
            pinned = self._api().get_terms(term_cid)
        except NotFoundError:
            return set()
        return {
            line.hold_id
            for line in pinned.protocol_terms.holds
            if line.default_action == "release" and not line.settle_slot
        }

    def _term_closed(self, listed: list[Any], operation: OperationResponse) -> bool:
        """True once a hold of the term is closed, whether or not it paid all it owed."""
        term = operation.term_cid
        for row in listed:
            if term is not None and row.term_cid != term:
                continue
            if row.state in _CLOSED_HOLD_STATES:
                return True
        return False

    def _exposure_lines(self, operation: OperationResponse) -> list[LabelledMoney]:
        if not operation.exposure:
            return []
        first = operation.exposure[0]
        return [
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
        ]

    def _ledger_blocks(
        self,
        operation: OperationResponse,
        events: list[Any],
        final: AgentEvent | None,
    ) -> tuple[str, str]:
        """Checkpoint sequence numbers the node already stored. Nothing is invented."""
        booked = ""
        for item in operation.receipts:
            if item.checkpoint_seq:
                booked = item.checkpoint_seq
                break
        if booked == "":
            for event in events:
                if event.operation_id != operation.operation_id:
                    continue
                seq = event.verification.checkpoint_seq
                if isinstance(seq, str) and seq:
                    booked = seq
                    break
        verified = ""
        if final is not None:
            seq = final.verification.checkpoint_seq
            if isinstance(seq, str) and seq:
                verified = seq
        return booked, verified

    def _load_bom(self, digest: str, operation: OperationResponse) -> BillOfMaterials:
        if digest == "":
            return self._empty_bom("", operation)
        try:
            bom = self._api().get_bom(digest)
        except NotFoundError:
            return self._empty_bom(digest, operation)
        return self._bom_view(bom, operation)

    def _empty_bom(self, digest: str, operation: OperationResponse) -> BillOfMaterials:
        return BillOfMaterials(
            bom_revision_digest=digest,
            completeness_label="",
            memory_entries=(),
            term_cid=operation.term_cid or "",
            mandate_id=self._one_mandate_id(),
        )

    def _one_mandate_id(self) -> str:
        principal = self._api().get_principal()
        if len(principal.mandates) == 1:
            return principal.mandates[-1].mandate_id
        return ""

    def _bom_view(self, bom: BomResponse, operation: OperationResponse) -> BillOfMaterials:
        client = self._api()
        entries: list[MemoryEntry] = []
        for dep in bom.dependencies:
            memory_class = ""
            role = dep.ref.revision_id
            object_id = ""
            purpose = ""
            try:
                revision = client.get_spine_revision(dep.ref.digest)
            except NotFoundError:
                revision = None
            if revision is not None:
                memory_class = _SPINE_WORDS.get(str(revision.spine_class), "")
                object_id = revision.object_id
                purpose = revision.purpose
                role = _role_word(object_id, purpose, dep.ref.revision_id)
            entries.append(
                MemoryEntry(
                    memory_class,
                    dep.ref.revision_id,
                    role,
                    issuer=dep.ref.issuer,
                    kind=_reliance_kind(object_id, purpose, dep.ref.revision_id),
                )
            )
        term = operation.term_cid or bom.artifact.digest
        return BillOfMaterials(
            bom_revision_digest=bom.bom_revision_digest,
            completeness_label=bom.completeness_label,
            memory_entries=tuple(entries),
            term_cid=term,
            mandate_id=self._one_mandate_id(),
        )

    def _request_mandate(self, idempotency_key: str, profile: str, provider_account: str) -> MandateHandoff:
        client = self._api()
        principal = client.get_principal()
        # The directory verifies one selection. The module publisher is never
        # a booking counterparty. Both special offers are pinned to Alex.
        peers = client.list_peers()
        if (
            peers.account_id != principal.account_id
            or provider_account in {principal.account_id, "maya"}
            or not any(peer.account_id == provider_account for peer in peers.peers)
            or (profile != "standard" and provider_account != "alex")
        ):
            raise NodeAccessError(409, "Choose a provider in your node's directory for this booking.")
        window = self._mandate_duration_epochs
        expires_at = f"{int(principal.watermark) + int(window)}"
        actions = [ActionKind.DISCOVER, ActionKind.QUOTE_ACCEPT, ActionKind.PAY_HOLD, ActionKind.OBSERVE]
        purposes = ["action:discover", "action:quote_accept", "action:pay_hold", "action:observe"]
        fees: list[AssetLimitView] = []
        caps: list[ActionLimitView] = []
        if profile == "consultation":
            fees.append(AssetLimitView(asset_id=ASSET_ID, max_amount="10000000"))
        elif profile == "portable":
            actions.extend([ActionKind.DISPUTE_SUBMIT, ActionKind.EXPORT_STATE])
            purposes.extend(["action:dispute_submit", "action:export_state"])
            caps.append(ActionLimitView(
                action_kind=ActionKind.DISPUTE_SUBMIT, asset_id=ASSET_ID, max_amount=PORTABLE_DISPUTE_LIMIT
            ))
        elif profile != "standard":
            raise NodeAccessError(422, "Unknown mandate profile.")
        response = client.request_mandate(
            MandateRequestInput(
                allowed_actions=actions,
                fee_limits=fees,
                per_action_limits=caps,
                data_scope=["action:unspecified"],
                expires_at=expires_at,
                per_asset_limits=[AssetLimitView(asset_id=ASSET_ID, max_amount=self._mandate_limit)],
                purpose_rules=purposes,
                recipient_rules=[provider_account],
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

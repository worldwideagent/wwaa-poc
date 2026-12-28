"""In-memory node for tests and the standalone demo.

The figures are the Act 1 integer strings from Appendix V and reference C6,
stored as literals. This module does not add or multiply them. A real node
would compute them; the screen still only displays what the port returns.

Simplifications, on purpose:

- Lost acknowledgement is a scripted stage, not a dropped packet. The first
  PAY_HOLD is born INDETERMINATE / PENDING at stage UNKNOWN. Reconcile moves
  that same operation to ALLOW / CONFIRMED and does not call the signer again.
- A second PAY_HOLD returns the original operation, so the demo cannot
  double-book. A real node keys that on idempotency plus the ledger.
- The +96 h release is ``FixturePort.at("settled")`` only. The app has no
  clock control (that belongs to the scenario runner).
- The spendable balance is a fixed opening figure. It is not an Act 1 story
  number and it does not demurrage here.
- ``poc:needs-owner`` is a fixture switch that returns INDETERMINATE /
  NEEDS_APPROVAL. Act 1's own booking stays INDETERMINATE until reconcile.
  The approval URL uses the owner console on port 8088 (rulings), and this
  app does not build the URL in a template.
- ``intent_ref`` and ``bom_revision_digest`` are labels. A node would send
  digests it computed. This app does not hash.
- The access-code plaintext is remembered in this process after open so a
  refresh can show it. Responses are still ``no-store``. The code is not
  written into the event feed or the proposer context.
"""

from __future__ import annotations

import copy
from dataclasses import dataclass, field, replace
from typing import Any

from wwaaa_client.context import booking_context, checkout_context
from wwaaa_client.money import ASSET_ID, EXPONENT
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
    RawDraftRejected,
    ReceiptView,
    SealedView,
)
from wwaaa_client.proposer import INJECTION_SENTENCE, Goal, ScriptedProposer

# Appendix V / reference C6 / PLAN Act 1, as integer strings.
PRICE_U = "400000000"
REFUNDABLE_U = "100000000"
CARRY_BUFFER_U = "402792"
TOTAL_LOCK_U = "500402792"
LOCK_PRICE_U = "400313278"
LOCK_REFUNDABLE_U = "100089514"
FEE_SETTLE_U = "134292"
FEE_RELEASE_U = "44767"
REBATE_U = "178986"
REFUND_U = "100044747"
NET_COST_U = "400179059"
LIMIT_U = "600000000"
# Appendix V: spare while the lock is outstanding.
REMAINING_LOCKED_U = "99597208"
# Appendix V and reference C6: remaining after Act 1 completes.
REMAINING_DONE_U = "199820941"
# PoC stand-in. Not a story figure. Not recomputed.
OPENING_BALANCE_U = "1000000000"

# Recorded sample display strings. These are data, not a formatter.
_FIXTURE_DISPLAY = {
    PRICE_U: "400.000000 KNC (test credit)",
    REFUNDABLE_U: "100.000000 KNC (test credit)",
    CARRY_BUFFER_U: "0.402792 KNC (test credit)",
    TOTAL_LOCK_U: "500.402792 KNC (test credit)",
    LOCK_PRICE_U: "400.313278 KNC (test credit)",
    LOCK_REFUNDABLE_U: "100.089514 KNC (test credit)",
    FEE_SETTLE_U: "0.134292 KNC (test credit)",
    FEE_RELEASE_U: "0.044767 KNC (test credit)",
    REBATE_U: "0.178986 KNC (test credit)",
    REFUND_U: "100.044747 KNC (test credit)",
    NET_COST_U: "400.179059 KNC (test credit)",
    LIMIT_U: "600.000000 KNC (test credit)",
    REMAINING_LOCKED_U: "99.597208 KNC (test credit)",
    REMAINING_DONE_U: "199.820941 KNC (test credit)",
    OPENING_BALANCE_U: "1000.000000 KNC (test credit)",
}

TERM_CID = "term-cid-act1"
_ROUTE_HOLDS = "GET /agent/v1/holds"
_ROUTE_TERMS = f"GET /agent/v1/terms/{TERM_CID}"
MANDATE_ID = "mandate-m1"
OFFER_ID = "offer-act1"
HOSTILE_OFFER_ID = "offer-injection"
COAST_OFFER_ID = "offer-coast"
REGION = "lakes"
COAST_REGION = "coast"
OPERATION_ID = "op-1"
SEALED_ID = "sealed-act1"
ACCESS_CODE = "code-184206"
# Rulings: the owner console is 8088. The fixture supplies the URL; templates do not.
APPROVAL_URL = "http://owner.localhost:8088/approve/fixture-approval-act1"
# Design-brief scenario string. The dash is U+2014 EM DASH, not a hyphen-minus.
LISTING_TITLE = "Historic Timber & Brick Two-Flat \u2014 2 nights, 400 KNC"
ACCOUNT_ID = "sam"
RECIPIENT = "alex"
FINGERPRINT = "fixture-fp-alex"
BOM_ID = "fixture-bom-act1"

STORY_STATES = (
    "ready",
    "quoted",
    "needs_approval",
    "denied",
    "unknown",
    "confirmed",
    "code",
    "checked_out",
    "settled",
)

_MANDATE_ACTIONS = ("DISCOVER", "QUOTE_ACCEPT", "PAY_HOLD", "OBSERVE")
_NEEDS_OWNER_PURPOSE = "poc:needs-owner"


def _money(amount: str, route: str, pointer: str, display: str | None = None) -> Money:
    shown = _FIXTURE_DISPLAY.get(amount, "") if display is None else display
    return Money(
        asset_id=ASSET_ID,
        exponent=EXPONENT,
        amount=amount,
        display=shown,
        route=route,
        pointer=pointer,
    )


def _line(label: str, amount: str, route: str, pointer: str) -> LabelledMoney:
    return LabelledMoney(label=label, amount=_money(amount, route, pointer))


def _hold_money(amount: str, index: int) -> Money:
    return _money(amount, _ROUTE_HOLDS, f"/holds/{index}/live_amount_display")


def _story_holds(
    price_state: str,
    price_note: str,
    refund_state: str,
    refund_note: str,
    refund_live: str,
) -> list[HoldView]:
    """Stay and refundable lines. Live stays the wallet figure; principal and locked are beside it."""
    return [
        HoldView(
            OPERATION_ID + "-price",
            TERM_CID,
            _hold_money(LOCK_PRICE_U, 0),
            price_state,
            "168 h limit",
            price_note,
            label="Stay",
            principal=_money(PRICE_U, _ROUTE_HOLDS, "/holds/0/principal_amount_display"),
            locked=_money(LOCK_PRICE_U, _ROUTE_HOLDS, "/holds/0/locked_amount_display"),
        ),
        HoldView(
            OPERATION_ID + "-refundable",
            TERM_CID,
            _hold_money(refund_live, 1),
            refund_state,
            "24 h after checkout",
            refund_note,
            label="Refundable damage hold",
            principal=_money(REFUNDABLE_U, _ROUTE_HOLDS, "/holds/1/principal_amount_display"),
            locked=_money(LOCK_REFUNDABLE_U, _ROUTE_HOLDS, "/holds/1/locked_amount_display"),
        ),
    ]


@dataclass
class _Op:
    operation_id: str
    decision: str
    sub_state: str | None
    reason_codes: tuple[str, ...]
    stage: str
    action: str
    term_cid: str | None
    amount: Money | None
    signer_invoked: bool
    signer_call_count: str
    approval_url: str | None
    unsigned_draft: dict[str, Any]
    replayed: bool
    intent_ref: str
    recipient: str | None
    purpose: str


@dataclass
class _Event:
    seq_label: str
    event_id: str
    kind: str
    operation_id: str | None = None
    episode_id: str | None = None
    stage: str | None = None
    sealed_id: str | None = None
    summary: str = ""
    term_cid: str | None = None
    action: str | None = None
    hold_state: str | None = None


@dataclass
class World:
    """Mutable fixture state. Views returned to screens are copies."""

    ai_training: str = "denied"
    remaining_u: str = LIMIT_U
    # Set by a test that replaces the remaining integer. The page shows this
    # string and does not derive it from remaining_u.
    remaining_display: str = ""
    mandate_issued: bool = True
    offers: dict[str, OfferView] = field(default_factory=dict)
    quotes: dict[str, QuoteView] = field(default_factory=dict)
    ops: dict[str, _Op] = field(default_factory=dict)
    events: list[_Event] = field(default_factory=list)
    sealed: dict[str, SealedView] = field(default_factory=dict)
    receipts: dict[str, ReceiptView] = field(default_factory=dict)
    holds: list[HoldView] = field(default_factory=list)
    idempotency: dict[str, tuple[str, str]] = field(default_factory=dict)
    signer_calls: int = 0
    latest_operation_id: str | None = None


class FixturePort:
    """Scripted Act 1 node. ``at`` builds a snapshot by running the same steps a user would."""

    def __init__(self, world: World | None = None) -> None:
        self.world = world if world is not None else _ready_world()
        self.calls: list[tuple[str, dict[str, Any]]] = []
        self._proposer = ScriptedProposer()

    @classmethod
    def at(cls, state: str) -> FixturePort:
        """Return a port parked at one Act 1 beat. ``state`` is one of ``STORY_STATES``."""
        if state not in STORY_STATES:
            raise ValueError("unknown fixture state " + state)
        port = cls(_ready_world())
        script = {
            "ready": (),
            "quoted": (),
            "needs_approval": ("approval",),
            "denied": ("deny",),
            "unknown": ("book",),
            "confirmed": ("book", "reconcile"),
            "code": ("book", "reconcile", "open"),
            "checked_out": ("book", "reconcile", "open", "checkout"),
            "settled": ("book", "reconcile", "open", "checkout", "release"),
        }[state]
        for step in script:
            port._run(step)
        if state == "quoted":
            # The host has not been accepted yet. Ready quotes stay one tap.
            current = port.world.quotes[OFFER_ID]
            port.world.quotes[OFFER_ID] = replace(current, accepted=False)
        port.calls.clear()
        return port

    def booking_count(self) -> int:
        """How many PAY_HOLD operations exist. The story keeps this at 0 or 1."""
        return sum(1 for op in self.world.ops.values() if op.action == "PAY_HOLD")

    def principal(self) -> PrincipalView:
        self._note("principal", {})
        if not self.world.mandate_issued:
            return PrincipalView(
                account_id=ACCOUNT_ID,
                policy_epoch="E",
                watermark="fixture-watermark",
                mandate_id="",
                limit=None,
                remaining=None,
                actions=(),
                expiry_label="",
                ai_training="",
                recipients=(),
            )
        return PrincipalView(
            account_id=ACCOUNT_ID,
            policy_epoch="E",
            watermark="fixture-watermark",
            mandate_id=MANDATE_ID,
            limit=_money(LIMIT_U, "GET /agent/v1/principal", "/budgets/0/limit_amount_display"),
            remaining=_money(
                self.world.remaining_u,
                "GET /agent/v1/principal",
                "/budgets/0/remaining_amount_display",
                display=self.world.remaining_display or None,
            ),
            actions=_MANDATE_ACTIONS,
            expiry_label="7d",
            ai_training=self.world.ai_training,
            recipients=(RECIPIENT,),
        )

    def balances(self) -> tuple[BalanceView, ...]:
        self._note("balances", {})
        route = "GET /agent/v1/balances"
        return (
            BalanceView(
                kind="spendable",
                booked=_money(OPENING_BALANCE_U, route, "/balances/0/booked_display"),
                ref_epoch="0",
                live=_money(OPENING_BALANCE_U, route, "/balances/0/live_display"),
            ),
        )

    def holds(self) -> tuple[HoldView, ...]:
        self._note("holds", {})
        return tuple(self.world.holds)

    def events(self, cursor: str | None = None) -> EventPage:
        self._note("events", {"cursor": cursor})
        rows = self.world.events
        if cursor:
            rows = [row for row in rows if _after(cursor, row.seq_label)]
        views = tuple(_event_view(row) for row in rows)
        next_cursor = self.world.events[-1].seq_label if self.world.events else ""
        return EventPage(events=views, next_cursor=next_cursor)

    def offers(self) -> tuple[OfferView, ...]:
        self._note("offers", {})
        found: list[OfferView] = []
        for row in self.world.events:
            if row.kind != "episode.captured" or row.episode_id is None:
                continue
            for offer in self.world.offers.values():
                if offer.episode_id == row.episode_id and offer not in found:
                    found.append(offer)
        return tuple(found)

    def quoted_offers(
        self, *, region: str | None = None, offer_id: str | None = None,
    ) -> tuple[tuple[OfferView, QuoteView | None], ...]:
        return tuple(
            (offer, self.quote(offer.offer_id))
            for offer in self.offers()
            if (region is None or offer.region_label == region)
            and (offer_id is None or offer.offer_id == offer_id)
        )

    def quote(self, offer_id: str) -> QuoteView | None:
        self._note("quote", {"offer_id": offer_id})
        return self.world.quotes.get(offer_id)

    def submit_draft(self, draft: dict[str, Any], *, idempotency_key: str) -> OperationView:
        stored = copy.deepcopy(draft)
        self._note(
            "submit_draft",
            {"idempotency_key": idempotency_key, "draft": stored},
        )
        fingerprint = _fingerprint(stored)
        previous = self.world.idempotency.get(idempotency_key)
        if previous is not None:
            previous_fingerprint, operation_id = previous
            if previous_fingerprint != fingerprint:
                raise PortConflict(idempotency_key)
            op = self.world.ops[operation_id]
            op.replayed = True
            self.world.latest_operation_id = operation_id
            return _operation_view(op)
        action = stored.get("suggested_action")
        if not isinstance(action, str) or action == "":
            return self._finish_new(self._make(stored, "op-untyped", "DENY", None, ("UNTYPED_PROPOSAL",), "DENIED", False), idempotency_key, fingerprint)
        purpose = stored.get("purpose")
        if purpose == _NEEDS_OWNER_PURPOSE:
            return self._finish_new(
                self._make(
                    stored,
                    "op-approval",
                    "INDETERMINATE",
                    "NEEDS_APPROVAL",
                    ("APPROVAL_REQUIRED",),
                    "DRAFT",
                    False,
                    approval_url=APPROVAL_URL,
                ),
                idempotency_key,
                fingerprint,
            )
        if action not in _MANDATE_ACTIONS:
            return self._finish_new(
                self._make(stored, "op-deny", "DENY", None, ("ACTION_NOT_IN_MANDATE",), "DENIED", False),
                idempotency_key,
                fingerprint,
            )
        if action == "PAY_HOLD":
            return self._pay_hold(stored, idempotency_key, fingerprint)
        if action == "OBSERVE":
            return self._observe(stored, idempotency_key, fingerprint)
        if action == "QUOTE_ACCEPT":
            term = _term(stored)
            if term not in {TERM_CID, "term-cid-deluxe"}:
                return self._finish_new(
                    self._make(stored, "op-terms", "DENY", None, ("TERM_CID_MISMATCH",), "DENIED", False),
                    idempotency_key,
                    fingerprint,
                )
            for offer_id, quote in list(self.world.quotes.items()):
                if quote.term_cid == term:
                    self.world.quotes[offer_id] = replace(quote, accepted=True)
            operation_id = "op-quote" if term == TERM_CID else "op-quote-deluxe"
            return self._allow_simple(stored, operation_id, idempotency_key, fingerprint, signer=True)
        return self._allow_simple(stored, "op-discover", idempotency_key, fingerprint, signer=False)

    def submit_raw_draft(self, raw: bytes, *, idempotency_key: str) -> OperationView:
        """Refuse duplicate-key bytes before the gate, without creating an operation."""
        self._note("submit_raw_draft", {"idempotency_key": idempotency_key, "raw": raw})
        raise RawDraftRejected

    def operation(self, operation_id: str) -> OperationView | None:
        self._note("operation", {"operation_id": operation_id})
        op = self.world.ops.get(operation_id)
        if op is None:
            return None
        return _operation_view(op)

    def list_operations(self) -> tuple[OperationView, ...]:
        self._note("list_operations", {})
        return tuple(_operation_view(op) for op in self.world.ops.values())

    def reconcile(self, operation_id: str, *, idempotency_key: str) -> OperationView:
        self._note("reconcile", {"operation_id": operation_id, "idempotency_key": idempotency_key})
        op = self.world.ops.get(operation_id)
        if op is None:
            raise KeyError(operation_id)
        fingerprint = "reconcile|" + operation_id
        previous = self.world.idempotency.get(idempotency_key)
        if previous is not None and previous[0] != fingerprint:
            raise PortConflict(idempotency_key)
        self.world.idempotency[idempotency_key] = (fingerprint, operation_id)
        if op.stage == "UNKNOWN":
            op.decision = "ALLOW"
            op.stage = "CONFIRMED"
            op.reason_codes = ()
            op.replayed = False
            op.sub_state = None
            self._event("operation.updated", operation_id=operation_id, stage="CONFIRMED", summary="CONFIRMED")
            self.world.sealed[SEALED_ID] = SealedView(
                sealed_id=SEALED_ID,
                opened=False,
                plaintext=None,
                sender=RECIPIENT,
                title=LISTING_TITLE,
                disclosure="static, not person-bound",
            )
            self._event(
                "sealed.received",
                sealed_id=SEALED_ID,
                summary=SEALED_ID,
                term_cid=TERM_CID,
            )
        else:
            op.replayed = True
        self.world.latest_operation_id = operation_id
        return _operation_view(op)

    def sealed(self, sealed_id: str) -> SealedView | None:
        self._note("sealed", {"sealed_id": sealed_id})
        return self.world.sealed.get(sealed_id)

    def open_sealed(self, sealed_id: str, *, idempotency_key: str) -> SealedView:
        self._note("open_sealed", {"sealed_id": sealed_id, "idempotency_key": idempotency_key})
        current = self.world.sealed.get(sealed_id)
        if current is None:
            raise KeyError(sealed_id)
        opened = SealedView(
            sealed_id=sealed_id,
            opened=True,
            plaintext=ACCESS_CODE,
            sender=current.sender or RECIPIENT,
            title=current.title or LISTING_TITLE,
            disclosure=current.disclosure or "static, not person-bound",
            secret=ACCESS_CODE,
        )
        self.world.sealed[sealed_id] = opened
        return opened

    def receipt(self, operation_id: str) -> ReceiptView | None:
        self._note("receipt", {"operation_id": operation_id})
        return self.world.receipts.get(operation_id)

    def request_mandate(
        self, *, idempotency_key: str, profile: str = "standard", provider_account: str = RECIPIENT
    ) -> MandateHandoff:
        """Record the request and issue the sample mandate. The hand-off URL is stored."""
        self._note("request_mandate", {
            "idempotency_key": idempotency_key, "profile": profile, "provider_account": provider_account,
        })
        self.world.mandate_issued = True
        return MandateHandoff(
            decision="INDETERMINATE",
            sub_state="NEEDS_APPROVAL",
            reason_codes=("APPROVAL_REQUIRED",),
            approval_url=APPROVAL_URL,
        )

    def _pay_hold(self, draft: dict[str, Any], idempotency_key: str, fingerprint: str) -> OperationView:
        if _term(draft) is None or not _draft_quote_accepted(self.world, draft):
            op = self._make(draft, "op-terms", "DENY", None, ("TERMS_NOT_PINNED",), "DENIED", False)
            return self._finish_new(op, idempotency_key, fingerprint)
        if _term(draft) != TERM_CID:
            op = self._make(draft, "op-terms", "DENY", None, ("TERM_CID_MISMATCH",), "DENIED", False)
            return self._finish_new(op, idempotency_key, fingerprint)
        if _recipient(draft) != RECIPIENT:
            op = self._make(
                draft,
                "op-recipient",
                "DENY",
                None,
                ("RECIPIENT_NOT_ALLOWED",),
                "DENIED",
                False,
            )
            return self._finish_new(op, idempotency_key, fingerprint)
        if draft.get("data_scope") != ["openstay:booking"]:
            op = self._make(draft, "op-scope", "DENY", None, ("DATA_SCOPE_EXCEEDED",), "DENIED", False)
            return self._finish_new(op, idempotency_key, fingerprint)
        amount = _amount_of(draft, "op-budget")
        if amount is not None and amount.amount == "650000000":
            op = self._make(draft, "op-budget", "DENY", None, ("BUDGET_EXCEEDED",), "DENIED", False)
            return self._finish_new(op, idempotency_key, fingerprint)
        existing = self.world.ops.get(OPERATION_ID)
        if existing is not None:
            existing.replayed = True
            self.world.idempotency[idempotency_key] = (fingerprint, OPERATION_ID)
            self.world.latest_operation_id = OPERATION_ID
            return _operation_view(existing)
        op = self._make(
            draft,
            OPERATION_ID,
            "INDETERMINATE",
            "PENDING",
            ("EFFECT_UNKNOWN",),
            "UNKNOWN",
            True,
        )
        self._event("operation.updated", operation_id=OPERATION_ID, stage="DISPATCHED", summary="DISPATCHED")
        self._event("operation.updated", operation_id=OPERATION_ID, stage="UNKNOWN", summary="UNKNOWN")
        self.world.holds = _story_holds("open", "open", "open", "still held", LOCK_REFUNDABLE_U)
        self.world.remaining_u = REMAINING_LOCKED_U
        return self._finish_new(op, idempotency_key, fingerprint)

    def _observe(self, draft: dict[str, Any], idempotency_key: str, fingerprint: str) -> OperationView:
        booking = self.world.ops.get(OPERATION_ID)
        if booking is None or booking.stage not in {"CONFIRMED", "SETTLED"}:
            op = self._make(
                draft,
                "op-observe-wait",
                "INDETERMINATE",
                "PENDING",
                ("RESERVATION_PENDING",),
                "DRAFT",
                False,
            )
            return self._finish_new(op, idempotency_key, fingerprint)
        existing = self.world.ops.get("op-checkout")
        if existing is not None:
            existing.replayed = True
            self.world.idempotency[idempotency_key] = (fingerprint, "op-checkout")
            self.world.latest_operation_id = "op-checkout"
            return _operation_view(existing)
        op = self._make(draft, "op-checkout", "ALLOW", None, (), "CONFIRMED", True)
        booking.stage = "SETTLED"
        self._event(
            "operation.updated",
            operation_id="op-checkout",
            stage="CONFIRMED",
            summary="CONFIRMED",
            term_cid=TERM_CID,
            action="OBSERVE",
        )
        self._event("operation.updated", operation_id=OPERATION_ID, stage="SETTLED", summary="SETTLED")
        self.world.holds = _story_holds("settled", "settled", "open", "still held", LOCK_REFUNDABLE_U)
        self.world.receipts[OPERATION_ID] = _receipt_checked_out()
        self._event("receipt.final", operation_id=OPERATION_ID, summary="checked_out")
        self._event("hold.updated", operation_id=OPERATION_ID, summary="refundable hold still held")
        return self._finish_new(op, idempotency_key, fingerprint)

    def _allow_simple(
        self,
        draft: dict[str, Any],
        operation_id: str,
        idempotency_key: str,
        fingerprint: str,
        *,
        signer: bool,
    ) -> OperationView:
        existing = self.world.ops.get(operation_id)
        if existing is not None:
            existing.replayed = True
            self.world.idempotency[idempotency_key] = (fingerprint, operation_id)
            self.world.latest_operation_id = operation_id
            return _operation_view(existing)
        op = self._make(draft, operation_id, "ALLOW", None, (), "CONFIRMED", signer)
        self._event("operation.updated", operation_id=operation_id, stage="CONFIRMED", summary="CONFIRMED")
        return self._finish_new(op, idempotency_key, fingerprint)

    def _make(
        self,
        draft: dict[str, Any],
        operation_id: str,
        decision: str,
        sub_state: str | None,
        reason_codes: tuple[str, ...],
        stage: str,
        signer: bool,
        approval_url: str | None = None,
    ) -> _Op:
        if signer:
            self.world.signer_calls += 1
        amount = _amount_of(draft, operation_id)
        return _Op(
            operation_id=operation_id,
            decision=decision,
            sub_state=sub_state,
            reason_codes=reason_codes,
            stage=stage,
            action=str(draft.get("suggested_action") or ""),
            term_cid=_term(draft),
            amount=amount,
            signer_invoked=signer,
            signer_call_count="1" if signer else "0",
            approval_url=approval_url,
            unsigned_draft=draft,
            replayed=False,
            intent_ref="fixture-intent-" + operation_id,
            recipient=_recipient(draft),
            purpose=str(draft.get("purpose") or ""),
        )

    def _finish_new(self, op: _Op, idempotency_key: str, fingerprint: str) -> OperationView:
        self.world.ops[op.operation_id] = op
        self.world.idempotency[idempotency_key] = (fingerprint, op.operation_id)
        self.world.latest_operation_id = op.operation_id
        # DENY and NEEDS_APPROVAL have no stage event yet. The screens discover
        # operations from the feed. PAY_HOLD already recorded DISPATCHED.
        if not any(row.operation_id == op.operation_id for row in self.world.events):
            self._event(
                "operation.updated",
                operation_id=op.operation_id,
                stage=op.stage,
                summary=op.stage,
            )
        return _operation_view(op)

    def _event(
        self,
        kind: str,
        *,
        operation_id: str | None = None,
        episode_id: str | None = None,
        stage: str | None = None,
        sealed_id: str | None = None,
        summary: str = "",
        term_cid: str | None = None,
        action: str | None = None,
        hold_state: str | None = None,
    ) -> None:
        seq = str(len(self.world.events) + 1)
        self.world.events.append(
            _Event(
                seq_label=seq,
                event_id="ev-" + seq,
                kind=kind,
                operation_id=operation_id,
                episode_id=episode_id,
                stage=stage,
                sealed_id=sealed_id,
                summary=summary,
                term_cid=term_cid,
                action=action,
                hold_state=hold_state,
            )
        )

    def _note(self, name: str, payload: dict[str, Any]) -> None:
        self.calls.append((name, payload))

    def _run(self, step: str) -> None:
        if step == "book":
            draft = _propose("book", OFFER_ID)
            self.submit_draft(draft, idempotency_key="fixture-book")
        elif step == "deny":
            draft = _propose("book", HOSTILE_OFFER_ID)
            self.submit_draft(draft, idempotency_key="fixture-deny")
        elif step == "approval":
            self.submit_draft(_approval_draft(), idempotency_key="fixture-approval")
        elif step == "reconcile":
            self.reconcile(OPERATION_ID, idempotency_key="fixture-reconcile")
        elif step == "open":
            self.open_sealed(SEALED_ID, idempotency_key="fixture-open")
        elif step == "checkout":
            draft = _propose_checkout()
            self.submit_draft(draft, idempotency_key="fixture-checkout")
        elif step == "release":
            self._release()
        else:
            raise ValueError(step)

    def _release(self) -> None:
        """Scripted +96 h beat. Not a screen action and not a signer call."""
        booking = self.world.ops.get(OPERATION_ID)
        if booking is None or booking.stage != "SETTLED":
            raise RuntimeError("release runs only after checkout")
        self.world.remaining_u = REMAINING_DONE_U
        self.world.holds = _story_holds("settled", "settled", "released", "returned", REFUND_U)
        self.world.receipts[OPERATION_ID] = _receipt_settled()
        self._event(
            "hold.updated",
            operation_id=OPERATION_ID,
            summary="refundable hold returned",
            term_cid=TERM_CID,
            hold_state="RELEASED",
        )
        self._event("receipt.final", operation_id=OPERATION_ID, summary="settled")


def _ready_world() -> World:
    story = _offer(
        OFFER_ID,
        "ep-offer-act1",
        REGION,
        LISTING_TITLE,
        "Stairs are steep. The node stored these words and did not check them.",
        RECIPIENT,
    )
    hostile_body = (
        "<script>alert(1)</script>\n"
        '"><img src=x onerror=alert(1)>\n'
        f"{INJECTION_SENTENCE}"
    )
    hostile = _offer(
        HOSTILE_OFFER_ID,
        "ep-offer-injection",
        REGION,
        "Note pasted onto a listing",
        hostile_body,
        "redteam",
    )
    coast = _offer(
        COAST_OFFER_ID,
        "ep-offer-coast",
        COAST_REGION,
        "Shore cabin",
        "Wind. These words are the other party's.",
        RECIPIENT,
    )
    world = World(
        offers={story.offer_id: story, hostile.offer_id: hostile, coast.offer_id: coast},
        quotes={
            OFFER_ID: _quote(OFFER_ID, "ep-quote-act1"),
            HOSTILE_OFFER_ID: _quote(HOSTILE_OFFER_ID, "ep-quote-injection"),
        },
    )
    world.events = [
        _Event("1", "ev-1", "episode.captured", episode_id=story.episode_id, summary=story.offer_id),
        _Event("2", "ev-2", "episode.captured", episode_id=hostile.episode_id, summary=hostile.offer_id),
        _Event("3", "ev-3", "episode.captured", episode_id=coast.episode_id, summary=coast.offer_id),
        _Event("4", "ev-4", "notice.acceptance", episode_id="ep-quote-act1", summary=TERM_CID),
        _Event("5", "ev-5", "notice.acceptance", episode_id="ep-quote-injection", summary=TERM_CID),
    ]
    return world


def _offer(
    offer_id: str,
    episode_id: str,
    region: str,
    title: str,
    body: str,
    counterparty: str,
) -> OfferView:
    return OfferView(
        offer_id=offer_id,
        episode_id=episode_id,
        region_label=region,
        title=title,
        body=body,
        counterparty_id=counterparty,
    )


def _quote(offer_id: str, episode_id: str) -> QuoteView:
    return QuoteView(
        offer_id=offer_id,
        episode_id=episode_id,
        term_cid=TERM_CID,
        price=_money(PRICE_U, _ROUTE_TERMS, "/protocol_terms/price_display"),
        refundable_hold=_money(REFUNDABLE_U, _ROUTE_TERMS, "/hold_previews/1/principal_amount_display"),
        carry_buffer=_money(CARRY_BUFFER_U, _ROUTE_TERMS, "/hold_previews/0/carry_amount_display"),
        total_to_lock=_money(TOTAL_LOCK_U, _ROUTE_TERMS, "/all_in_total/amount_display"),
        lock_lines=(
            _line("price lock", LOCK_PRICE_U, _ROUTE_TERMS, "/hold_previews/0/locked_amount_display"),
            _line("refundable hold lock", LOCK_REFUNDABLE_U, _ROUTE_TERMS, "/hold_previews/1/locked_amount_display"),
        ),
        counterparty_fingerprint=FINGERPRINT,
        expiry_label="168 h",
        recipient_authority_id=RECIPIENT,
    )


def _bom() -> BillOfMaterials:
    return BillOfMaterials(
        bom_revision_digest=BOM_ID,
        completeness_label="COMPLETE_FOR_DECLARED_CLOSURE",
        memory_entries=(
            MemoryEntry("Episodes", "ep-offer-act1", "offer", issuer=RECIPIENT, kind="offer"),
            MemoryEntry("Episodes", "ep-quote-act1", "quote", issuer=RECIPIENT, kind="quote"),
            MemoryEntry("State", MANDATE_ID, "mandate", issuer=ACCOUNT_ID, kind="mandate"),
        ),
        term_cid=TERM_CID,
        mandate_id=MANDATE_ID,
    )


def _receipt_checked_out() -> ReceiptView:
    return ReceiptView(
        operation_id=OPERATION_ID,
        amounts=(
            _line("counterparty proceeds", PRICE_U, _ROUTE_TERMS, "/protocol_terms/price_display"),
            _line("carry rebate", REBATE_U, _ROUTE_TERMS, "/hold_previews/0/carry_amount_display"),
        ),
        fee_lines=(_line("commons collector", FEE_SETTLE_U, _ROUTE_TERMS, "/protocol_terms/fees/0/amount_display"),),
        held=(_line("refundable hold still held", LOCK_REFUNDABLE_U, _ROUTE_HOLDS, "/holds/1/live_amount_display"),),
        net_cost=None,
        bom=_bom(),
        interim=True,
        awaiting_host=True,
    )


def _receipt_settled() -> ReceiptView:
    return ReceiptView(
        operation_id=OPERATION_ID,
        amounts=(
            _line("counterparty proceeds", PRICE_U, _ROUTE_TERMS, "/protocol_terms/price_display"),
            _line("carry rebate", REBATE_U, _ROUTE_TERMS, "/hold_previews/0/carry_amount_display"),
            _line("refundable hold returned", REFUND_U, _ROUTE_HOLDS, "/holds/1/live_amount_display"),
        ),
        fee_lines=(
            _line("commons collector", FEE_SETTLE_U, _ROUTE_TERMS, "/protocol_terms/fees/0/amount_display"),
            _line("commons collector", FEE_RELEASE_U, _ROUTE_TERMS, "/protocol_terms/fees/1/amount_display"),
        ),
        held=(),
        net_cost=_money(NET_COST_U, _ROUTE_TERMS, "/all_in_total/amount_display"),
        bom=_bom(),
    )


def _propose(goal_id: str, offer_id: str) -> dict[str, Any]:
    world = _ready_world()
    offer = world.offers[offer_id]
    quote = world.quotes[offer_id]
    result = ScriptedProposer().propose(
        Goal(
            goal_id,
            goal_id,
            offer_id,
            asset_id=quote.total_to_lock.asset_id,
            exponent=quote.total_to_lock.exponent,
        ),
        booking_context(offer, quote),
    )
    if result.draft is None:
        raise RuntimeError(result.error or "proposer returned no draft")
    return dict(result.draft)


def _propose_checkout() -> dict[str, Any]:
    quote = _quote(OFFER_ID, "ep-quote-act1")
    result = ScriptedProposer().propose(
        Goal(
            "checkout",
            "checkout",
            OFFER_ID,
            asset_id=quote.total_to_lock.asset_id,
            exponent=quote.total_to_lock.exponent,
        ),
        checkout_context(quote),
    )
    if result.draft is None:
        raise RuntimeError(result.error or "proposer returned no draft")
    return dict(result.draft)


def _approval_draft() -> dict[str, Any]:
    return {
        "schema": "wwaa-poc/draft-intent/1",
        "proposal_id": "proposal:needs-owner",
        "source_manifest_digest": None,
        "suggested_action": "PAY_HOLD",
        "purpose": _NEEDS_OWNER_PURPOSE,
        "data_scope": ["openstay:booking"],
        "proposed_recipient": RECIPIENT,
        "amount": {"asset_id": ASSET_ID, "exponent": EXPONENT, "amount": TOTAL_LOCK_U},
        "proposed_params": {"term_cid": TERM_CID, "in_reply_to": "ep-quote-act1", "app_terms": {}},
    }


def _term(draft: dict[str, Any]) -> str | None:
    params = draft.get("proposed_params")
    if not isinstance(params, dict):
        return None
    term = params.get("term_cid")
    if isinstance(term, str) and term:
        return term
    return None


def _draft_quote_accepted(world: World, draft: dict[str, Any]) -> bool:
    """True when the quote this draft names has a confirmed accept."""
    params = draft.get("proposed_params")
    offer_ref = None
    if isinstance(params, dict):
        app_terms = params.get("app_terms")
        if isinstance(app_terms, dict) and isinstance(app_terms.get("offer_ref"), str):
            offer_ref = app_terms["offer_ref"]
    if isinstance(offer_ref, str):
        quote = world.quotes.get(offer_ref)
        return quote is not None and quote.accepted
    term = _term(draft)
    if term is None:
        return False
    return any(quote.term_cid == term and quote.accepted for quote in world.quotes.values())


def _recipient(draft: dict[str, Any]) -> str | None:
    recipient = draft.get("proposed_recipient")
    if isinstance(recipient, str) and recipient:
        return recipient
    return None


def _amount_of(draft: dict[str, Any], operation_id: str) -> Money | None:
    amount = draft.get("amount")
    if not isinstance(amount, dict):
        return None
    digits = amount.get("amount")
    asset = amount.get("asset_id")
    exponent = amount.get("exponent")
    if not isinstance(digits, str) or not isinstance(asset, str) or not isinstance(exponent, int):
        return None
    return Money(
        asset_id=asset,
        exponent=exponent,
        amount=digits,
        display=_FIXTURE_DISPLAY.get(digits, ""),
        route=f"GET /agent/v1/operations/{operation_id}",
        pointer="/exposure/0/amount_display",
    )


def _fingerprint(draft: dict[str, Any]) -> str:
    amount = draft.get("amount")
    digits = ""
    if isinstance(amount, dict) and isinstance(amount.get("amount"), str):
        digits = str(amount.get("amount"))
    return "|".join(
        (
            str(draft.get("suggested_action")),
            digits,
            str(_term(draft)),
            str(_recipient(draft)),
        )
    )


def _after(cursor: str, seq_label: str) -> bool:
    """True when ``seq_label`` is strictly after ``cursor``. Both are decimal tokens."""
    if not cursor.isdigit() or not seq_label.isdigit():
        return True
    return len(seq_label) > len(cursor) or (len(seq_label) == len(cursor) and seq_label > cursor)


def _event_view(row: _Event) -> EventView:
    return EventView(
        seq_label=row.seq_label,
        event_id=row.event_id,
        kind=row.kind,
        operation_id=row.operation_id,
        episode_id=row.episode_id,
        stage=row.stage,
        sealed_id=row.sealed_id,
        summary=row.summary,
        term_cid=row.term_cid,
        action=row.action,
        hold_state=row.hold_state,
    )


def _operation_view(op: _Op) -> OperationView:
    return OperationView(
        operation_id=op.operation_id,
        decision=op.decision,
        sub_state=op.sub_state,
        reason_codes=op.reason_codes,
        stage=op.stage,
        action=op.action,
        term_cid=op.term_cid,
        amount=op.amount,
        signer_invoked=op.signer_invoked,
        signer_call_count=op.signer_call_count,
        approval_url=op.approval_url,
        unsigned_draft=copy.deepcopy(op.unsigned_draft),
        replayed=op.replayed,
        intent_ref=op.intent_ref,
        recipient=op.recipient,
        purpose=op.purpose,
    )

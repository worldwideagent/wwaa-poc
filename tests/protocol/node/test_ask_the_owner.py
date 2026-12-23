"""Ask the owner: a seller's agent admits a fault alone only while its highest cost fits into the limit.

Everything here is real: two nodes, the isolated signers, the cold device with the
owner's console, and a ledger with three validators.
"""

from __future__ import annotations

import copy
import re
from collections.abc import Iterator
from dataclasses import replace
from types import SimpleNamespace
from typing import Any

import httpx
import pytest
from wwaa_core.actions import ActionKind
from wwaa_core.broker.budget import BudgetKey, BudgetReservation, in_flight_for, release, reserve, spent_for
from wwaa_core.canonical import dumps, format_display, parse_amount
from wwaa_core.dst import FIXTURE_ASSET_ID
from wwaa_core.errors import Decision, ReasonCode, Stage, SubState
from wwaa_core.vouch.holds import dispose_slice, freeze_slice, highest_fault_cost, open_hold
from wwaa_services.agent_node.api_contract import (
    AssetLimitView,
    CallerAuth,
    DraftDecisionResponse,
    DraftIntentRequest,
    DraftProposedParams,
    MandateRequestInput,
    OperationResponse,
)
from wwaa_services.agent_node.border_contract import SyncASGITransport
from wwaa_services.agent_node.hooks_contract import NodeFaultRequest
from wwaa_services.agent_node.runtime import disputes
from wwaa_services.owner_console.app import create_app
from wwaa_services.owner_console.security import ConsoleProblemError

from tests.protocol.node.conftest import NodeHandle, NodeTestCluster
from tests.protocol.node.test_r5_ruling19_events_spine import _setup_open_act1_holds

HOLD, PRINCIPAL, FROZEN, NOW = "hold-act1-secondary", 100_000_000, 40_000_000, 72
SLICED = freeze_slice(open_hold(PRINCIPAL, 0, 168, claim_window=24).hold, FROZEN)
# Sam's signature lasts to the end of the hold's funding, 192, although his draft would last longer.
HIGHEST = highest_fault_cost(SLICED, NOW, 192, FROZEN)
REAL = dispose_slice(SLICED, NOW, payer_principal=FROZEN, payee_principal=0, payee_at_fault=True).restitution


class Dispute:
    """Sam has frozen a part of what he paid Alex, and 72 hours have passed."""

    def __init__(self, cluster: NodeTestCluster) -> None:
        self.cluster = cluster
        self.term_cid = _setup_open_act1_holds(cluster, suffix="ask").term_cid
        self.count = 0
        self.limit(cluster.sam, PRINCIPAL)
        assert self.draft(cluster.sam, "claim", in_reply_to=None).stage is Stage.CONFIRMED
        cluster.advance_clock(NOW)

    def limit(self, node: NodeHandle, amount: int, *, expires_at: str = "240") -> None:
        self.count += 1
        asked = node.app_client.request_mandate(
            MandateRequestInput(
                allowed_actions=[ActionKind.DISPUTE_SUBMIT],
                recipient_rules=["alex" if node is self.cluster.sam else "sam"],
                purpose_rules=["poc:dispute"],
                data_scope=["poc:dispute"],
                per_asset_limits=[AssetLimitView(asset_id=FIXTURE_ASSET_ID, max_amount=str(amount))],
                fee_limits=[],
                budget_authority_id=f"budget-dispute-{node.account_id}",
                window_epochs="240",
                expires_at=expires_at,
            ),
            idempotency_key=f"limit-{node.account_id}-{self.count}",
        )
        self.cluster.approve_via_owner_console(node, asked.approval.approval_request_digest)

    def body(self, node: NodeHandle, name: str, *, expires_at: str = "200", **params: Any) -> DraftIntentRequest:
        fields = {"term_cid": self.term_cid, "in_reply_to": self.term_cid, "hold_id": HOLD, "amount": str(FROZEN)}
        return DraftIntentRequest(
            proposal_id=name,
            action_kind=ActionKind.DISPUTE_SUBMIT,
            recipient_authority_id="alex" if node is self.cluster.sam else "sam",
            purpose="poc:dispute",
            data_scope=["poc:dispute"],
            proposed_params=DraftProposedParams(**{**fields, **params}),
            expires_at=expires_at,
        )

    def draft(self, node: NodeHandle, name: str, **changes: Any) -> DraftDecisionResponse:
        """Send the draft ``name``. A second call sends the same draft again, as an app does after an answer."""
        self.count += 1
        return node.app_client.submit_draft(
            self.body(node, name, **changes), idempotency_key=f"{name}-{self.count}"
        )

    def propose(self, name: str = "propose", **changes: Any) -> dict[str, Any]:
        """Let Sam's node propose the refund with Alex's fault. Return what Alex's app is told."""
        sent = self.draft(self.cluster.sam, name, fault_authority_id="alex", **changes)
        assert (sent.decision, sent.stage) == (Decision.ALLOW, Stage.CONFIRMED), sent.reason_codes
        events = self.cluster.alex.app_client.get_events(limit=200).events
        return next(
            e.payload for e in reversed(events) if e.payload.get("envelope_type") == "dispute.disposition"
        )

    def accept(self, told: dict[str, Any], name: str = "accept") -> DraftDecisionResponse:
        return self.draft(
            self.cluster.alex, name, fault_authority_id="alex", disposition_digest=told["disposition_digest"]
        )

    def send_again(self, lost: DraftDecisionResponse) -> OperationResponse:
        """Let Alex's node send its signed answer a second time, unchanged."""
        return OperationResponse.model_validate(self.cluster.alex.app_client._req(
            "POST",
            f"/agent/v1/operations/{lost.operation_id}/redeliver",
            json_body={"intent_digest": lost.action_intent_digest, "confirm_execute": True},
            idempotency_key="send-again",
        ))

    def hold(self) -> Any:
        return self.cluster.sam.engine.ledger.get_ledger_hold(HOLD)

    def budget(self) -> tuple[int, int]:
        """Return what Alex's agent has spent of the limit for disputes, and what is reserved."""
        ledger = self.cluster.alex.engine.store.load_budget_ledger("alex")
        return spent_for(ledger, KEY), in_flight_for(ledger, KEY)

    def use_limit(self, amount: int) -> None:
        """Let another purchase of Alex's agent hold ``amount`` of the same limit, or free it again with 0."""
        store = self.cluster.alex.engine.store
        other = BudgetReservation(
            reservation_id="res:other", key=KEY, operation_id="other", amount=amount, fee_amount=0, term_cid=None
        )
        with store.write_tx():
            ledger = store.load_budget_ledger("alex")
            store.save_budget_ledger(reserve(ledger, other, PRINCIPAL) if amount else release(ledger, "res:other"))

    def use_no_from_an_earlier_policy_epoch(self) -> None:
        store = self.cluster.alex.engine.store
        [refused] = store.list_approvals(status="REJECTED")
        with store.write_tx():
            store._conn.execute(
                "UPDATE approvals SET card_jcs = ? WHERE approval_request_digest = ?",
                (dumps({**refused["card"], "policy_epoch": "0"}), refused["approval_request_digest"]),
            )

    def questions(self) -> list[Any]:
        listed = self.cluster.alex.owner_client.list_approval_requests().requests
        return [row for row in listed if row.kind == "ACTION_APPROVAL"]


KEY = BudgetKey(principal_id="alex", budget_authority_id="budget-dispute-alex", asset_id=FIXTURE_ASSET_ID)


@pytest.fixture()
def dispute(fresh_real_cluster: NodeTestCluster) -> Iterator[Dispute]:
    yield Dispute(fresh_real_cluster)


def test_within_the_limit_the_agent_admits_the_fault_and_pays_what_it_really_cost(dispute: Dispute) -> None:
    alex = dispute.cluster.alex
    dispute.limit(alex, HIGHEST)
    told = dispute.propose()
    assert (told["hold_id"], told["term_cid"], told["fault_authority_id"]) == (HOLD, dispute.term_cid, "alex")
    assert (told["held_amount"], told["max_fault_cost"]) == (str(FROZEN), str(HIGHEST))
    assert 0 < REAL < HIGHEST

    # Without the digest nobody knows which proposal is meant.
    unnamed = dispute.draft(alex, "unnamed", fault_authority_id="alex")
    assert (unnamed.decision, unnamed.signer_invoked) == (Decision.DENY, False)

    # The answer of the ledger is lost, so the node has to read the cost later.
    alex.hooks_client.trigger_node_fault(NodeFaultRequest(fault="drop_ack_once", active=True), idempotency_key="drop")
    lost = dispute.accept(told)
    assert (lost.stage, dispute.budget()) == (Stage.UNKNOWN, (0, HIGHEST))
    found = alex.app_client.reconcile_operation(lost.operation_id, idempotency_key="found")
    assert (found.stage, found.exposure, dispute.budget()) == (Stage.CONFIRMED, [], (REAL, 0))
    assert dispute.hold().frozen_slices == [] and dispute.questions() == []
    # Neither a second look nor the same draft counts it again, and the finding is booked once.
    alex.app_client.reconcile_operation(lost.operation_id, idempotency_key="found-again")
    assert dispute.accept(told).stage is Stage.CONFIRMED
    assert dispute.accept(told, "accept-twice").decision is Decision.DENY
    assert dispute.budget() == (REAL, 0)
    # The payer signed the same record and is charged nothing.
    sam = dispute.cluster.sam.engine.store.load_budget_ledger("sam")
    assert all(key.budget_authority_id != "budget-dispute-sam" or not spent for key, spent in sam.spent)


def test_beyond_the_limit_only_the_owner_admits_it(dispute: Dispute) -> None:
    """The limit is used up by something else between the approval and the booking."""
    cluster, alex = dispute.cluster, dispute.cluster.alex
    dispute.limit(alex, HIGHEST - 1)
    told = dispute.propose()
    signed = alex.delegate_sign_count()
    asked = dispute.accept(told)
    assert (asked.decision, asked.sub_state) == (Decision.INDETERMINATE, SubState.NEEDS_APPROVAL)
    assert (asked.reason_codes, asked.signer_invoked) == ([ReasonCode.APPROVAL_REQUIRED], False)
    assert (alex.delegate_sign_count(), dispute.budget()) == (signed, (0, 0))
    # One question, however often the agent asks and under whatever name.
    request = asked.approval.approval_request_digest
    for again in (dispute.accept(told), dispute.accept(told, "accept-other")):
        assert again.approval.approval_request_digest == request
    assert [row.status for row in dispute.questions()] == ["PENDING"]

    card = cluster.build_owner_console().fetch_verified_card(request, expected_owner="alex")
    assert card.fault is not None and card.kind_title == "Admit a Fault"
    assert (card.fault.hold_id, card.fault.claimant) == (HOLD, "sam")
    assert [amount.raw_units for amount in card.amounts] == [str(HIGHEST)]

    # Sam proposes something else while the owner reads. The question and its answer still count,
    # and there is no second question on the same hold, or Sam could fill the owner's inbox.
    dispute.limit(alex, 1)
    shorter = dispute.propose("propose-shorter", expires_at="150")
    assert dispute.accept(shorter, "accept-shorter").approval.approval_request_digest == request
    assert len(dispute.questions()) == 1
    cluster.approve_via_owner_console(alex, request)
    with pytest.raises(ConsoleProblemError):
        cluster.approve_via_owner_console(alex, request)
    assert alex.app_client.get_operation(asked.operation_id).approval.status == "APPROVED"

    dispute.use_limit(HIGHEST - 1)
    # The approval is one of the first draft only. Nobody may ever send that one again, so another
    # draft of the same finding is a question of its own, and so is a second finding.
    given = {request}
    for proposal, name in ((told, "accept-other"), (shorter, "accept-shorter")):
        waiting = dispute.accept(proposal, name)
        assert (waiting.sub_state, waiting.approval.status) == (SubState.NEEDS_APPROVAL, "PENDING")
        assert waiting.approval.approval_request_digest not in given
        given.add(waiting.approval.approval_request_digest)
        cluster.approve_via_owner_console(alex, waiting.approval.approval_request_digest)
    # Now the same finding is approved twice. It is booked once.
    done = dispute.accept(told)
    assert (done.decision, done.stage) == (Decision.ALLOW, Stage.CONFIRMED), done.reason_codes
    assert dispute.hold().frozen_slices == []
    # What the owner approved on its own takes nothing from the limit.
    assert dispute.budget() == (0, HIGHEST - 1)
    assert dispute.accept(told, "accept-other").decision is Decision.DENY
    assert dispute.accept(shorter, "accept-shorter").decision is Decision.DENY
    assert [row.status for row in dispute.questions()] == ["APPROVED"] * 3


@pytest.mark.parametrize("other_too", [False, True], ids=["only the first", "both"])
def test_a_question_that_ended_can_be_asked_again(dispute: Dispute, other_too: bool) -> None:
    """The draft and the finding are the same, so it is the same question, and it has the same digest.

    If the owner has approved the other question meanwhile, the approval of the first one still counts.
    """
    cluster, alex = dispute.cluster, dispute.cluster.alex
    told = dispute.propose()
    asked = []
    for expires_at in ("240", "150", "240"):
        dispute.limit(alex, 1, expires_at=expires_at)
        waiting = dispute.accept(told)
        assert (waiting.sub_state, waiting.approval.status) == (SubState.NEEDS_APPROVAL, "PENDING"), asked
        assert [row.approval_request_digest for row in dispute.questions() if row.status == "PENDING"] == [
            waiting.approval.approval_request_digest
        ]
        asked.append(waiting.approval.approval_request_digest)
        if other_too and len(asked) == 2:
            cluster.approve_via_owner_console(alex, asked[1])
    assert asked[0] == asked[2] != asked[1]
    cluster.approve_via_owner_console(alex, asked[0])
    done = dispute.accept(told)
    assert (done.stage, dispute.budget()) == (Stage.CONFIRMED, (0, 0)), done.reason_codes
    used = alex.app_client.get_operation(done.operation_id).approval
    assert used is not None and used.approval_request_digest == asked[0]


def test_the_owners_no_cannot_be_talked_around(dispute: Dispute) -> None:
    cluster, alex = dispute.cluster, dispute.cluster.alex
    dispute.limit(alex, HIGHEST - 1)
    told = dispute.propose()
    asked = dispute.accept(told)
    cluster.build_owner_console().decline_request(approval_request_digest=asked.approval.approval_request_digest)
    for name in ("accept", "accept-new-name"):
        denied = dispute.accept(told, name)
        assert (denied.decision, denied.reason_codes) == (Decision.DENY, [ReasonCode.GRANT_RESTRICTED])
    # That was in an earlier policy epoch, and a new mandate allows more. The owner has still said no.
    dispute.use_no_from_an_earlier_policy_epoch()
    dispute.limit(alex, HIGHEST)
    assert dispute.accept(told, "accept-new-mandate").reason_codes == [ReasonCode.GRANT_RESTRICTED]
    # A shorter signature makes the highest cost fit into the limit. The owner is asked all the same.
    lower = dispute.propose("propose-lower", expires_at="100")
    assert parse_amount(lower["max_fault_cost"]) < HIGHEST
    again = dispute.accept(lower, "accept-lower")
    assert again.sub_state is SubState.NEEDS_APPROVAL
    assert again.approval.approval_request_digest != asked.approval.approval_request_digest
    assert dispute.hold().frozen_slices and dispute.budget() == (0, 0)
    cluster.approve_via_owner_console(alex, again.approval.approval_request_digest)
    assert dispute.accept(lower, "accept-lower").stage is Stage.CONFIRMED


def test_the_sellers_node_works_the_amount_out_itself(
    dispute: Dispute, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Too low would be refused by the ledger in the end. Too high would frighten the owner for nothing."""
    cluster = dispute.cluster
    dispute.limit(cluster.alex, PRINCIPAL)
    right = disputes._highest_cost

    def offer(name: str, wrong_by: int) -> bool:
        """Let Sam's node write down a wrong amount. Say if Alex's node takes the proposal."""
        of_sam = iter([wrong_by])
        with monkeypatch.context() as patched:
            patched.setattr(disputes, "_highest_cost", lambda *args: right(*args) + next(of_sam, 0))
            sent = dispute.draft(cluster.sam, name, fault_authority_id="alex")
        assert next(of_sam, None) is None
        return sent.stage is Stage.CONFIRMED

    assert not offer("low", -1) and not offer("high", 1)
    told = dispute.propose()

    # What Sam signed can neither be dated back to raise the amount nor be replaced while it counts.
    engine = cluster.alex.engine
    kept = disputes._proposal(engine, dispute.term_cid, told["disposition_digest"])
    assert kept is not None

    def changed(epoch: int = NOW, *, cost: int = HIGHEST, policy_epoch: str = "1", **valid: str) -> Any:
        again = copy.deepcopy(kept)
        again["payload"]["max_fault_cost"] = str(cost)
        ctx = again["att"][0]["ctx"]
        ctx["policy_epoch"] = policy_epoch
        ctx["validity_and_fence"].update(valid)
        ctx["nonce"] = "another"
        answer = disputes.keep(engine, again, epoch)
        stored = disputes._proposal(engine, dispute.term_cid, told["disposition_digest"])
        assert stored is not None
        return answer and stored["att"][0]["ctx"]["nonce"]

    early = highest_fault_cost(SLICED, 0, 192, FROZEN)
    assert early > HIGHEST
    assert changed(cost=early, not_before="0") is None
    assert changed() == kept["att"][0]["ctx"]["nonce"]
    # After a new policy epoch of Sam the ledger takes only the new signature.
    assert changed(policy_epoch="2") == "another"
    engine.store.set_meta(f"disposition:{dispute.term_cid}:{told['disposition_digest']}", dumps(kept).decode())

    # When the time limit has passed, the undisputed rest is closed. The amount is still checked.
    cluster.advance_clock(170 - NOW)
    assert int(dispute.hold().principal_amount) == FROZEN
    assert not offer("late-low", -1) and not offer("late-high", 1)
    # The first proposal arrived in time and is as good as before.
    assert dispute.accept(told).stage is Stage.CONFIRMED


def test_an_answer_that_comes_too_late_admits_nothing(dispute: Dispute) -> None:
    cluster, alex = dispute.cluster, dispute.cluster.alex
    dispute.limit(alex, 0)
    told = dispute.propose(expires_at="100")
    asked = dispute.accept(told)
    # The question ends with Sam's signature, not with Alex's longer draft.
    assert asked.approval.expires_at == "100"
    cluster.advance_clock(100 - NOW)
    with pytest.raises(ConsoleProblemError):
        cluster.approve_via_owner_console(alex, asked.approval.approval_request_digest)
    denied = dispute.accept(told)
    assert (denied.decision, denied.reason_codes) == (Decision.DENY, [ReasonCode.VALIDITY_EXPIRED])
    # A new proposal is a new question.
    fresh = dispute.accept(dispute.propose("propose-fresh"), "accept-fresh")
    assert fresh.sub_state is SubState.NEEDS_APPROVAL


def test_a_crash_neither_loses_nor_doubles_a_reservation(
    dispute: Dispute, monkeypatch: pytest.MonkeyPatch
) -> None:
    cluster = dispute.cluster
    dispute.limit(cluster.alex, HIGHEST)
    told = dispute.propose()

    class Crash(BaseException):
        pass

    def crash_in(part: str, method: str) -> None:
        """End the node inside ``method`` while it accepts the finding, and start it again."""

        def crash(*_: Any, **__: Any) -> None:
            raise Crash

        engine = cluster.alex.engine
        body = dispute.body(
            cluster.alex, "accept", fault_authority_id="alex", disposition_digest=told["disposition_digest"]
        )
        caller = CallerAuth(
            account_id="alex", node_id="alex-node", app_id="alex-app", capabilities=["draft"]
        )
        with monkeypatch.context() as patched, pytest.raises(Crash):
            patched.setattr(getattr(engine, part), method, crash)
            engine.submit_draft(caller, body, idempotency_key=f"crash-{method}")
        cluster.restart_node("alex")

    # While the reservation and the operation are written: both or neither.
    crash_in("store", "save_operation")
    assert dispute.budget() == (0, 0)
    # Between the reservation and the signature.
    crash_in("signer", "sign_gated_send")
    assert dispute.budget() == (0, HIGHEST)
    # While a refusal of the signer is written down: the reservation goes only with the operation.
    refusal = SimpleNamespace(ok=False, signature=None, key_id=None, code=None)
    with monkeypatch.context() as refusing:
        refusing.setattr(cluster.alex.engine.signer, "sign_gated_send", lambda *_, **__: refusal)
        crash_in("gate_runner", "_record_and_return_signer_refusal")
    assert dispute.budget() == (0, HIGHEST)
    # Between the signature and the booking.
    crash_in("ledger", "submit_ledger_op")
    assert dispute.budget() == (0, HIGHEST) and dispute.hold().frozen_slices
    # Nobody knows now whether the ledger got it. The same draft signs nothing new and sends nothing.
    signed = cluster.alex.delegate_sign_count()
    waiting = dispute.accept(told)
    assert (waiting.stage, dispute.budget()) == (Stage.UNKNOWN, (0, HIGHEST))
    assert dispute.send_again(waiting).stage is Stage.CONFIRMED
    assert (dispute.budget(), cluster.alex.delegate_sign_count()) == ((REAL, 0), signed)


def crash_before_signing(
    dispute: Dispute, monkeypatch: pytest.MonkeyPatch, told: dict[str, Any], name: str
) -> None:
    """Let Alex's node reserve for the draft ``name``, end before it signs, and start again."""

    def crash(*_: Any, **__: Any) -> None:
        raise KeyboardInterrupt

    engine = dispute.cluster.alex.engine
    with monkeypatch.context() as patched, pytest.raises(KeyboardInterrupt):
        patched.setattr(engine.signer, "sign_gated_send", crash)
        engine.submit_draft(
            CallerAuth(account_id="alex", node_id="alex-node", app_id="alex-app", capabilities=["draft"]),
            dispute.body(
                dispute.cluster.alex, name, fault_authority_id="alex", disposition_digest=told["disposition_digest"]
            ),
            idempotency_key=f"crash-{name}",
        )
    dispute.cluster.restart_node("alex")


def test_after_a_crash_the_reservation_follows_what_counts_now(
    dispute: Dispute, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Before anything is signed the operation can still change its basis, or end."""
    cluster = dispute.cluster
    # The payer's signature runs out before the node is back. Nothing was signed, so nothing is held.
    dispute.limit(cluster.alex, HIGHEST)
    short = dispute.propose("propose-short", expires_at="80")
    crash_before_signing(dispute, monkeypatch, short, "accept-short")
    assert dispute.budget() == (0, parse_amount(short["max_fault_cost"]))
    cluster.advance_clock(80 - NOW)
    ended = dispute.accept(short, "accept-short")
    assert (ended.stage, ended.reason_codes) == (Stage.DENIED, [ReasonCode.VALIDITY_EXPIRED])
    assert dispute.budget() == (0, 0)

    # The owner's approval reserves nothing. A new mandate then covers the fault, but it ends earlier, so
    # this is another action than the owner approved. It goes by the mandate, and the limit counts it.
    dispute.limit(cluster.alex, 1)
    told = dispute.propose()
    cluster.approve_via_owner_console(cluster.alex, dispute.accept(told).approval.approval_request_digest)
    crash_before_signing(dispute, monkeypatch, told, "accept")
    assert dispute.budget() == (0, 0)
    dispute.limit(cluster.alex, PRINCIPAL, expires_at="150")
    done = dispute.accept(told)
    assert (done.stage, done.approval) == (Stage.CONFIRMED, None)
    spent, reserved = dispute.budget()
    assert 0 < spent <= parse_amount(told["max_fault_cost"]) and reserved == 0


def test_the_owners_no_also_reaches_what_a_crash_left_half_done(
    dispute: Dispute, monkeypatch: pytest.MonkeyPatch
) -> None:
    cluster, alex = dispute.cluster, dispute.cluster.alex
    lower = dispute.propose("propose-lower", expires_at="100")
    dispute.limit(alex, parse_amount(lower["max_fault_cost"]))
    crash_before_signing(dispute, monkeypatch, lower, "accept-lower")
    assert dispute.budget() == (0, parse_amount(lower["max_fault_cost"]))
    asked = dispute.accept(dispute.propose())
    cluster.build_owner_console().decline_request(approval_request_digest=asked.approval.approval_request_digest)
    # The limit would cover it, and the node had reserved it. Now the owner decides, and nothing is held.
    waiting = dispute.accept(lower, "accept-lower")
    assert (waiting.sub_state, dispute.budget()) == (SubState.NEEDS_APPROVAL, (0, 0))
    cluster.approve_via_owner_console(cluster.alex, waiting.approval.approval_request_digest)
    assert dispute.accept(lower, "accept-lower").stage is Stage.CONFIRMED
    assert dispute.budget() == (0, 0)


@pytest.mark.parametrize("asked", [False, True])
def test_while_the_ledger_is_gone_the_amount_remains_open(
    dispute: Dispute, monkeypatch: pytest.MonkeyPatch, asked: bool
) -> None:
    """No final result, no end: neither a restart nor the node's clock frees what a fault may still cost."""
    cluster = dispute.cluster
    dispute.limit(cluster.alex, HIGHEST)
    told = dispute.propose()

    def gone(*_: Any, **__: Any) -> None:
        raise httpx.ConnectError("the ledger is gone")

    if asked:
        dispute.use_limit(1)
        request = dispute.accept(told).approval.approval_request_digest
        cluster.approve_via_owner_console(cluster.alex, request)
        # The limit would be enough again. What the owner has approved goes by the approval all the same,
        # and it is found even if a try in between, with an old status, has lost its mark in the operation.
        dispute.use_limit(0)
        store = cluster.alex.engine.store
        [waiting] = [op for op in store.list_operations() if op["approval"] is not None]
        store.save_operation({**waiting, "approval": None})
    sign = cluster.alex.engine.signer.sign_gated_send

    def sign_and_lose_the_ledger(*args: Any, **kwargs: Any) -> Any:
        signed = sign(*args, **kwargs)
        monkeypatch.setattr(cluster._ledger_transport, "handle_request", gone)
        return signed

    monkeypatch.setattr(cluster.alex.engine.signer, "sign_gated_send", sign_and_lose_the_ledger)
    lost = dispute.accept(told)
    assert (lost.decision, lost.stage) == (Decision.INDETERMINATE, Stage.UNKNOWN)

    def page(owner: str) -> str:
        app = create_app(cluster.build_owner_console())
        with httpx.Client(transport=SyncASGITransport(app), base_url="http://owner.localhost:8088") as client:
            return " ".join(re.sub("<[^>]*>", " ", client.get("/inbox" + owner).text).split())

    held = (0, 0) if asked else (0, HIGHEST)
    for later in ("at once", "after a restart", "long after the signatures have expired"):
        if later == "after a restart":
            cluster.restart_node("alex")
        if later.startswith("long"):
            monkeypatch.setattr(cluster.alex.engine.status, "current_ledger_epoch", lambda **_: 5_000)
        looked = cluster.alex.app_client.reconcile_operation(lost.operation_id, idempotency_key=later.replace(" ", "-"))
        assert (looked.stage, dispute.budget()) == (Stage.UNKNOWN, held), later
        for owner in ("?owner=alex", ""):
            shown = page(owner)
            for said in (
                "Open Amounts", format_display(HIGHEST, FIXTURE_ASSET_ID), "No final answer",
                f"Epoch {NOW} (the ledger's present hour is not known)",
            ):
                assert said in shown, (later, owner, said)
            assert ("Your approval of this action" in shown) == asked
        assert page("?owner=alex").count(format_display(HIGHEST, FIXTURE_ASSET_ID)) == 1
        # Sam sees what his own node holds for his payments, and nothing of Alex.
        assert format_display(HIGHEST, FIXTURE_ASSET_ID) not in page("?owner=sam")

    # The ledger is back. It never got the answer, so the node sends the same bytes once more.
    monkeypatch.undo()
    if asked:
        # The approved answer may have been booked. Until that is known, nobody asks the owner again.
        dispute.use_limit(1)
        assert dispute.accept(told, "accept-other").approval.approval_request_digest == request
        assert len(dispute.questions()) == 1
        dispute.use_limit(0)
    assert dispute.send_again(lost).stage is Stage.CONFIRMED
    assert dispute.budget() == ((0, 0) if asked else (REAL, 0))
    assert "Open Amounts" not in page("?owner=alex")
    # Sam's payment has been open since the start, and nobody has to work that out from an epoch.
    assert f"Epoch 0 ( {NOW} hours ago by the ledger's clock)" in page("?owner=sam")
    # The page and the limit count the same amounts. A fee is a part of the amount and not added to it.
    store = cluster.sam.engine.store
    with store.write_tx():
        ledger = store.load_budget_ledger("sam")
        store.save_budget_ledger(replace(
            ledger, reservations=tuple((name, replace(res, fee_amount=7)) for name, res in ledger.reservations)
        ))
    listed = cluster.sam.owner_client.list_approval_requests().open_amounts
    held_by_sam = store.load_budget_ledger("sam").reservations
    assert listed and sorted(int(row.amount) for row in listed) == sorted(res.amount for _, res in held_by_sam)


def test_two_drafts_cannot_use_the_same_limit(dispute: Dispute, monkeypatch: pytest.MonkeyPatch) -> None:
    """Another purchase takes the limit after the gate has looked and before the node reserves."""
    alex = dispute.cluster.alex
    dispute.limit(alex, HIGHEST)
    told = dispute.propose()
    look = alex.engine.gate_runner.evaluate_only

    def look_and_lose(*args: Any, **kwargs: Any) -> Any:
        seen = look(*args, **kwargs)
        monkeypatch.undo()
        dispute.use_limit(1)
        return seen

    monkeypatch.setattr(alex.engine.gate_runner, "evaluate_only", look_and_lose)
    asked = dispute.accept(told)
    assert asked.sub_state is SubState.NEEDS_APPROVAL and dispute.budget() == (0, 1)

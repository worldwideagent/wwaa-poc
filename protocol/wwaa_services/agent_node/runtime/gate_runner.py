"""Draft evaluation, deterministic gate execution, signing, dispatch, and reconciliation.

Implements control flow steps 1-4 of ``docs/design/PLAN.md`` and Ruling 9:
1. Validate unsigned ``DraftIntent``; assign deterministic ``operation_id`` via
   ``wwaa_core.wwap.operation_id_for_draft``.
2. Build pure ``GateSnapshot`` from attested ledger status, active mandates,
   persistent ``BudgetLedger``, and pinned terms; call
   ``wwaa_core.broker.evaluate``.
3. Record every decision in append-only ``flow_log`` and ``operations``.
   ``DENY`` and ``INDETERMINATE`` stop immediately without contacting the
   isolated signer (boundary rule 10).
4. On ``ALLOW``: advance the operation state machine, reserve budget (for
   spending actions), send canonical signed-context bytes to the isolated
   signer ONCE, build the signed ``wwap.envelope``, dispatch it (to the peer's
   border or to the ledger), and handle ``drop_ack_once`` -> ``UNKNOWN`` +
   non-redispatching ``reconcile``.
"""

from __future__ import annotations

import copy
import logging
from typing import TYPE_CHECKING, Any

from wwaa_core.actions import ActionKind
from wwaa_core.broker import (
    GateEvaluation,
    GateSnapshot,
    PinnedTermsEntry,
)
from wwaa_core.broker import evaluate as gate_evaluate
from wwaa_core.broker import reserve as budget_reserve
from wwaa_core.canonical import dumps, format_index, parse_amount, parse_hex
from wwaa_core.dst import FIXTURE_ASSET_EXPONENT, HASH_SUITE, digest, digest_text, tag_for
from wwaa_core.errors import ApiErrorCode, Decision, ReasonCode, Stage, SubState
from wwaa_core.mandates.models import SignedMandate
from wwaa_core.mandates.verify import asset_limits_map
from wwaa_core.types import SchemaError, record_digest, validate
from wwaa_core.wwap import (
    Operation,
    OpEvent,
    ReconcileOutcome,
    apply_event,
    attach_signature,
    operation_id_for_draft,
    prepare_signed_context,
)
from wwaa_core.wwap import begin as begin_operation
from wwaa_core.wwap import pin as pin_terms
from wwaa_core.wwap import reconcile as wwap_reconcile
from wwaa_core.wwap.envelope import payload_digest_for, unsigned_envelope
from wwaa_core.wwap.messages import acceptance as build_acceptance_env
from wwaa_core.wwap.messages import discovery_offer as build_advert_env
from wwaa_core.wwap.messages import discovery_request as build_interest_env
from wwaa_core.wwap.messages import hold_instruction as build_hold_instruction_env
from wwaa_core.wwap.messages import quote as build_quote_env

from wwaa_services.agent_node.api_contract import (
    ApiProblemError,
    AppSchemaRegisterRequest,
    AppSchemaRegisterResponse,
    CallerAuth,
    DraftDecisionResponse,
    DraftIntentRequest,
    MoneyAmount,
    OperationResponse,
    OperationsListResponse,
    PinnedTermsResponse,
    ReceiptSummary,
    ReconcileRequest,
    TermsDraftRequest,
    TermsHoldPreview,
)
from wwaa_services.agent_node.runtime.border_intake import compute_terms_previews
from wwaa_services.ledger_node.contract import LedgerClientError, LedgerOpRequest

if TYPE_CHECKING:
    from wwaa_services.agent_node.runtime.engine import AgentNodeEngine

# Actions that spend or lock funds in the owner's mandate budget.
_SPENDING_ACTIONS: frozenset[ActionKind] = frozenset(
    {
        ActionKind.PAY_HOLD,
        ActionKind.TRANSFER,
        ActionKind.CONSULT_EXECUTE,
        ActionKind.DISPUTE_SUBMIT,
    }
)

# Zero-value actions that are NOT in gate.TERMS_REQUIRED_ACTIONS (shim for CR-NODE-03:
# gate.py charges protocol_terms_amounts whenever term_cid is present on a draft).
_ZERO_VALUE_OPTIONAL_TERMS_ACTIONS: frozenset[ActionKind] = frozenset(
    {
        ActionKind.DISCOVER,
        ActionKind.PUBLISH,
        ActionKind.QUOTE_OFFER,
        ActionKind.OBSERVE,
        ActionKind.DELIVER_SEALED,
        ActionKind.ATTEST,
        ActionKind.EXPORT_STATE,
    }
)


class GateRunner:
    """Executes draft validation, broker gating, signing, dispatch, and reconciliation."""

    def __init__(self, engine: AgentNodeEngine) -> None:
        self._engine = engine

    # -- app schemas and pinned terms -----------------------------------------

    def register_app_schema(
        self,
        caller: CallerAuth,
        body: AppSchemaRegisterRequest,
        *,
        idempotency_key: str,
    ) -> AppSchemaRegisterResponse:
        body_digest = digest_text(digest(tag_for("app_schema"), dumps(body.model_dump(mode="json"))))
        cached = self._engine.check_idempotency("register_app_schema", idempotency_key, body_digest)
        if cached is not None:
            return AppSchemaRegisterResponse.model_validate(cached)

        cid = digest_text(digest(tag_for("app_schema"), dumps(dict(body.schema_document))))
        epoch = self._engine.status.current_ledger_epoch(allow_cached=True)
        self._engine.store.save_app_schema(cid, body.schema_document, epoch)
        resp = AppSchemaRegisterResponse(app_schema_cid=cid)
        self._engine.store.save_idempotency(
            "register_app_schema", idempotency_key, body_digest, 201, resp.model_dump(mode="json")
        )
        return resp

    def submit_terms_draft(
        self,
        caller: CallerAuth,
        body: TermsDraftRequest,
        *,
        idempotency_key: str,
    ) -> PinnedTermsResponse:
        """Canonicalise, pin, compute integer carry previews, and promote terms to SPINE STATE."""
        body_digest = digest_text(digest(tag_for("terms"), dumps(body.model_dump(mode="json"))))
        cached = self._engine.check_idempotency("submit_terms_draft", idempotency_key, body_digest)
        if cached is not None:
            return PinnedTermsResponse.model_validate(cached)

        if not self._engine.store.has_app_schema(body.app_terms.app_schema_cid):
            raise ApiProblemError.from_api_error(
                ApiErrorCode.UNSUPPORTED_APP_SCHEMA,
                f"app_schema_cid {body.app_terms.app_schema_cid} is not registered on this node",
            )

        app_terms_wire = {
            "schema": "wwaa-poc/app_terms/1",
            "app_schema_cid": body.app_terms.app_schema_cid,
            "body": body.app_terms.body,
        }
        proto_wire = body.protocol_terms.model_dump(mode="json")
        proto_wire.setdefault("hash_suite", HASH_SUITE)
        try:
            pinned = pin_terms(proto_wire, app_terms_wire)
        except (SchemaError, ValueError, TypeError) as exc:
            raise ApiProblemError.from_api_error(ApiErrorCode.SCHEMA_INVALID, str(exc)) from exc

        epoch = self._engine.status.current_ledger_epoch(allow_cached=True)
        previews, all_in_total, carry_total = compute_terms_previews(pinned.terms, opened_epoch=epoch)
        self._engine.store.save_pinned_terms(
            term_cid=pinned.term_cid,
            terms=pinned.terms,
            protocol_view=pinned.protocol_view,
            all_in_total=str(all_in_total),
            carry_total=str(carry_total),
            hold_previews=previews,
            signed=True,
            source_account_id=self._engine.account_id,
            epoch=epoch,
        )
        # Promote the node's own verified pinned-terms record into SPINE STATE via adjudicator.sock.
        self._engine.memory.promote_own_state_record(
            object_id=f"terms-{pinned.term_cid[5:21]}",
            purpose="protocol:pinned_terms",
            payload={"term_cid": pinned.term_cid, "protocol_view": pinned.protocol_view},
            epoch=epoch,
        )
        resp = self._pinned_row_to_response(self._engine.store.get_pinned_terms(pinned.term_cid))
        self._engine.store.save_idempotency(
            "submit_terms_draft", idempotency_key, body_digest, 201, resp.model_dump(mode="json")
        )
        return resp

    def get_terms(self, caller: CallerAuth, term_cid: str) -> PinnedTermsResponse:
        row = self._engine.store.get_pinned_terms(term_cid)
        if row is None:
            raise ApiProblemError.not_found(f"pinned terms {term_cid} not found")
        return self._pinned_row_to_response(row)

    @staticmethod
    def _pinned_row_to_response(row: dict[str, Any] | None) -> PinnedTermsResponse:
        assert row is not None
        terms = row["terms"]
        proto = {
            k: v
            for k, v in terms.items()
            if k not in {"schema", "hash_suite", "app_terms"}
        }
        app_terms = {
            "app_schema_cid": terms["app_terms"]["app_schema_cid"],
            "body": terms["app_terms"]["body"],
        }
        return PinnedTermsResponse(
            term_cid=row["term_cid"],
            hash_suite=terms["hash_suite"],
            protocol_terms=proto,  # type: ignore[arg-type]
            app_terms=app_terms,  # type: ignore[arg-type]
            all_in_total=MoneyAmount(
                asset_id=terms["asset_id"],
                exponent=int(terms["exponent"]),
                amount=row["all_in_total"],
            ),
            hold_previews=[TermsHoldPreview.model_validate(p) for p in row["hold_previews"]],
            signed=bool(row["signed"]),
        )

    # -- draft evaluation and execution ---------------------------------------

    def _source_manifest_digest(self, app_id: str | None = None) -> str:
        resolved = app_id or self._engine.config.app_id
        return digest_text(
            digest(tag_for("app_schema"), dumps({"app_id": resolved, "node_id": self._engine.node_id}))
        )

    def _to_wire_draft(
        self,
        body: DraftIntentRequest,
        *,
        app_id: str | None = None,
    ) -> dict[str, Any]:
        app_terms_wire = None
        if body.proposed_params.app_terms is not None:
            app_terms_wire = {
                "schema": "wwaa-poc/app_terms/1",
                "app_schema_cid": body.proposed_params.app_terms.app_schema_cid,
                "body": body.proposed_params.app_terms.body,
            }
        # Node always overwrites source_manifest_digest (apps cannot forge trust tags).
        return validate(
            "draft_intent",
            {
                "schema": "wwaa-poc/draft_intent/1",
                "proposal_id": body.proposal_id,
                "action_kind": body.action_kind.value,
                "purpose": body.purpose,
                "data_scope": list(body.data_scope),
                "recipient_authority_id": body.recipient_authority_id,
                "proposed_params": {
                    "term_cid": body.proposed_params.term_cid,
                    "in_reply_to": body.proposed_params.in_reply_to,
                    "app_terms": app_terms_wire,
                },
                "expires_at": body.expires_at,
                "source_manifest_digest": self._source_manifest_digest(app_id),
            },
        )

    def _select_mandate_chain(
        self,
        action_kind: ActionKind,
        recipient_authority_id: str,
    ) -> tuple[SignedMandate, ...]:
        """Select the best matching active mandate chain for ``gate.evaluate``."""
        rows = self._engine.store.list_mandates(active_only=True)
        if not rows:
            return ()
        by_digest = {r["mandate_digest"]: r for r in rows}

        def _chain_for(row: dict[str, Any]) -> tuple[SignedMandate, ...]:
            chain: list[SignedMandate] = []
            cur: dict[str, Any] | None = row
            seen: set[str] = set()
            while cur is not None and cur["mandate_digest"] not in seen:
                seen.add(cur["mandate_digest"])
                chain.append(SignedMandate(body=cur["body"], signature=cur["signature"]))
                parent_d = cur.get("parent_digest")
                cur = by_digest.get(parent_d) if parent_d else None
            chain.reverse()
            return tuple(chain)

        # Prefer a mandate granting both action_kind and recipient_authority_id.
        for row in reversed(rows):
            b = row["body"]
            if (
                action_kind.value in b["allowed_actions"]
                and recipient_authority_id in b["recipient_rules"]
            ):
                return _chain_for(row)
        # Fallback: latest active mandate so gate produces exact denial reasons (e.g. ACTION_NOT_IN_MANDATE).
        return _chain_for(rows[-1])

    def evaluate_only(
        self,
        body: DraftIntentRequest,
        *,
        zero_amount: bool = False,
    ) -> tuple[GateEvaluation, str, int, tuple[SignedMandate, ...]]:
        """Run the pure deterministic broker gate without mutating state or calling the signer."""
        wire_draft = self._to_wire_draft(body)
        op_id = operation_id_for_draft(wire_draft)
        account_state, watermark, ledger_epoch, exec_domain = self._engine.status.get_gate_context()
        mandate_chain = self._select_mandate_chain(body.action_kind, body.recipient_authority_id)
        budget_ledger = self._engine.store.load_budget_ledger(self._engine.account_id)

        pinned_map: dict[str, PinnedTermsEntry] = {}
        term_cid = body.proposed_params.term_cid
        if term_cid is not None:
            row = self._engine.store.get_pinned_terms(term_cid)
            if row is not None:
                pinned_map[term_cid] = PinnedTermsEntry(
                    terms=row["terms"],
                    expires_at=None,
                    carry_amount=parse_amount(row["carry_total"]),
                )

        # Resolve target audience to match the mandate's audience namespace while keeping
        # recipient_rules strictly enforced on draft.recipient_authority_id.
        target_audience = body.recipient_authority_id
        if mandate_chain:
            leaf_aud = mandate_chain[-1].body["audience"]
            if leaf_aud == "mesh":
                target_audience = f"mesh:{body.recipient_authority_id}"

        eval_draft = copy.deepcopy(wire_draft)
        proposed_amount: int | None = None
        if zero_amount or body.action_kind in _ZERO_VALUE_OPTIONAL_TERMS_ACTIONS:
            # Shim for CR-NODE-03: verify term_cid integrity if supplied, then pass
            # zero amount so gate.py does not charge locked hold value on zero-value actions.
            if term_cid is not None and term_cid in pinned_map:
                eval_draft["proposed_params"]["term_cid"] = None
                proposed_amount = 0

        snapshot = GateSnapshot(
            account_state=account_state,
            ledger_epoch=ledger_epoch,
            watermark=watermark,
            mandate_chain=mandate_chain,
            budget_ledger=budget_ledger,
            execution_domain_digest=exec_domain,
            pinned_terms=pinned_map,
            operation_id=op_id,
            audience=target_audience,
            endpoint_binding=self._engine.node_id,
            node_writer_fence=self._engine.store.get_meta("writer_fence"),
            proposed_amount=proposed_amount,
        )
        gate_eval = gate_evaluate(eval_draft, snapshot)
        return gate_eval, op_id, ledger_epoch, mandate_chain

    def record_untyped_draft(
        self,
        caller: CallerAuth,
        raw_draft: dict[str, Any],
        *,
        idempotency_key: str,
    ) -> DraftDecisionResponse:
        """Record a schema-failing draft as DENY/UNTYPED_PROPOSAL without contacting the signer."""
        body_digest = digest_text(digest(tag_for("draft_intent"), dumps(raw_draft)))
        cached = self._engine.check_idempotency("submit_draft", idempotency_key, body_digest)
        if cached is not None:
            return DraftDecisionResponse.model_validate(cached)

        ledger_epoch = self._engine.status.current_ledger_epoch(allow_cached=True)
        op_id = digest(tag_for("draft_intent"), dumps({"idem": idempotency_key, "raw": raw_draft})).hex()
        proposal_id = str(raw_draft.get("proposal_id") or f"untyped-{op_id[:16]}")
        if len(proposal_id) > 128:
            proposal_id = proposal_id[:128]
        raw_action = raw_draft.get("action_kind")
        try:
            action_kind = ActionKind(raw_action)
        except ValueError:
            action_kind = ActionKind.TRANSFER

        intent_digest = digest_text(digest(tag_for("action_intent"), dumps(raw_draft)))
        term_cid = None
        pp = raw_draft.get("proposed_params")
        if isinstance(pp, dict) and isinstance(pp.get("term_cid"), str):
            term_cid = pp["term_cid"]

        op_record = {
            "operation_id": op_id,
            "original_operation_id": op_id,
            "proposal_id": proposal_id,
            "action_kind": action_kind.value,
            "decision": Decision.DENY.value,
            "sub_state": None,
            "reason_codes": [ReasonCode.UNTYPED_PROPOSAL.value],
            "stage": Stage.DENIED.value,
            "action_intent_digest": intent_digest,
            "term_cid": term_cid,
            "exposure": [],
            "receipts": [],
            "approval": None,
            "signer_invoked": False,
            "reconciled": False,
            "bom_revision_digest": None,
            "budget_reservation": None,
            "dispatched_envelope": None,
            "target_kind": None,
            "target_endpoint": None,
            "recorded_epoch": ledger_epoch,
        }
        self._engine.store.save_operation(op_record)
        self._engine.store.append_operation_history(
            operation_id=op_id,
            from_stage=Stage.DRAFT.value,
            to_stage=Stage.DENIED.value,
            event_name=OpEvent.DENY.value,
            epoch=ledger_epoch,
        )
        self._engine.store.append_flow_log(
            operation_id=op_id,
            proposal_id=proposal_id,
            action_kind=action_kind.value,
            decision=Decision.DENY.value,
            sub_state=None,
            reason_codes=[ReasonCode.UNTYPED_PROPOSAL.value],
            stage=Stage.DENIED.value,
            action_intent_digest=intent_digest,
            term_cid=term_cid,
            signer_invoked=False,
            epoch=ledger_epoch,
        )
        resp = DraftDecisionResponse(
            operation_id=op_id,
            original_operation_id=op_id,
            proposal_id=proposal_id,
            decision=Decision.DENY,
            sub_state=None,
            reason_codes=[ReasonCode.UNTYPED_PROPOSAL],
            stage=Stage.DENIED,
            action_intent_digest=intent_digest,
            term_cid=term_cid,
            approval=None,
            signer_invoked=False,
            bom_revision_digest=None,
            next_poll_ms=None,
        )
        self._engine.store.save_idempotency(
            "submit_draft", idempotency_key, body_digest, 200, resp.model_dump(mode="json")
        )
        return resp

    def submit_draft(
        self,
        caller: CallerAuth,
        body: DraftIntentRequest,
        *,
        idempotency_key: str,
    ) -> DraftDecisionResponse:
        """Evaluate an unsigned draft; dispatch through the signer ONLY on ``ALLOW``."""
        body_digest = digest_text(digest(tag_for("draft_intent"), dumps(body.model_dump(mode="json"))))
        cached = self._engine.check_idempotency("submit_draft", idempotency_key, body_digest)
        if cached is not None:
            return DraftDecisionResponse.model_validate(cached)

        wire_draft = self._to_wire_draft(body)
        op_state = begin_operation(wire_draft)
        gate_eval, op_id, ledger_epoch, mandate_chain = self.evaluate_only(body)
        assert op_id == op_state.operation_id

        intent_digest = gate_eval.decision_record["action_intent_digest"]
        term_cid = body.proposed_params.term_cid

        # DENY or INDETERMINATE: stop immediately; NEVER contact the isolated signer!
        if gate_eval.decision is not Decision.ALLOW:
            if gate_eval.decision is Decision.DENY:
                op_state = apply_event(op_state, OpEvent.DENY)
                self._engine.store.append_operation_history(
                    operation_id=op_id,
                    from_stage=Stage.DRAFT.value,
                    to_stage=op_state.stage.value,
                    event_name=OpEvent.DENY.value,
                    epoch=ledger_epoch,
                )
            op_record = {
                "operation_id": op_id,
                "original_operation_id": op_id,
                "proposal_id": body.proposal_id,
                "action_kind": body.action_kind.value,
                "decision": gate_eval.decision.value,
                "sub_state": None if gate_eval.sub_state is None else gate_eval.sub_state.value,
                "reason_codes": [r.value for r in gate_eval.reason_codes],
                "stage": op_state.stage.value,
                "action_intent_digest": intent_digest,
                "term_cid": term_cid,
                "exposure": [],
                "receipts": [],
                "approval": None,
                "signer_invoked": False,
                "reconciled": False,
                "bom_revision_digest": None,
                "budget_reservation": None,
                "dispatched_envelope": None,
                "target_kind": None,
                "target_endpoint": None,
                "recorded_epoch": ledger_epoch,
            }
            self._engine.store.save_operation(op_record)
            self._engine.store.append_flow_log(
                operation_id=op_id,
                proposal_id=body.proposal_id,
                action_kind=body.action_kind.value,
                decision=gate_eval.decision.value,
                sub_state=None if gate_eval.sub_state is None else gate_eval.sub_state.value,
                reason_codes=[r.value for r in gate_eval.reason_codes],
                stage=op_state.stage.value,
                action_intent_digest=intent_digest,
                term_cid=term_cid,
                signer_invoked=False,
                epoch=ledger_epoch,
            )
            resp = DraftDecisionResponse(
                operation_id=op_id,
                original_operation_id=op_id,
                proposal_id=body.proposal_id,
                decision=gate_eval.decision,
                sub_state=gate_eval.sub_state,
                reason_codes=list(gate_eval.reason_codes),
                stage=op_state.stage,
                action_intent_digest=intent_digest,
                term_cid=term_cid,
                approval=None,
                signer_invoked=False,
                bom_revision_digest=None,
                next_poll_ms=500 if gate_eval.decision is Decision.INDETERMINATE else None,
            )
            self._engine.store.save_idempotency(
                "submit_draft",
                idempotency_key,
                body_digest,
                200 if gate_eval.decision is Decision.DENY else 202,
                resp.model_dump(mode="json"),
            )
            return resp

        # ALLOW path: advance DRAFT -> ELIGIBLE -> RESERVED.
        assert gate_eval.signed_context is not None
        assert gate_eval.action_intent is not None
        assert gate_eval.authorization is not None
        assert gate_eval.dispatch_envelope is not None
        assert mandate_chain

        op_state = self._advance(op_state, OpEvent.QUALIFY, ledger_epoch)
        op_state = self._advance(op_state, OpEvent.RESERVE, ledger_epoch)

        # Reserve budget ONLY for spending actions (PAY_HOLD, TRANSFER, etc.).
        leaf_mandate = mandate_chain[-1].body
        exposure: list[dict[str, Any]] = []
        reservation_record: dict[str, Any] | None = None
        if (
            body.action_kind in _SPENDING_ACTIONS
            and gate_eval.budget_reservation is not None
            and gate_eval.budget_reservation.amount > 0
        ):
            res = gate_eval.budget_reservation
            limits = asset_limits_map(leaf_mandate["per_asset_limits"]) or {}
            cap = limits[res.key.asset_id]
            budget_ledger = self._engine.store.load_budget_ledger(self._engine.account_id)
            updated_budget = budget_reserve(budget_ledger, res, cap)
            self._engine.store.save_budget_ledger(updated_budget)
            reservation_record = {
                "reservation_id": res.reservation_id,
                "budget_authority_id": res.key.budget_authority_id,
                "asset_id": res.key.asset_id,
                "amount": str(res.amount),
                "fee_amount": str(res.fee_amount),
            }
            exposure = [
                {
                    "asset_id": res.key.asset_id,
                    "exponent": FIXTURE_ASSET_EXPONENT,
                    "amount": str(res.amount),
                }
            ]

        # Build the exact wire payload and signed context for this action.
        payload_type, unsigned_env, env_audience, target_kind = self._build_outbound_envelope(
            body=body,
            gate_eval=gate_eval,
            ledger_epoch=ledger_epoch,
        )
        material = prepare_signed_context(
            suite_id=gate_eval.signed_context["suite_id"],
            execution_domain_digest=gate_eval.signed_context["execution_domain_digest"],
            account_id=gate_eval.signed_context["account_id"],
            policy_epoch=gate_eval.signed_context["policy_epoch"],
            authority_id=gate_eval.signed_context["authority_id"],
            audience=env_audience,
            operation_id=op_id,
            nonce=parse_hex(gate_eval.signed_context["nonce"]),
            not_before=gate_eval.signed_context["validity_and_fence"]["not_before"],
            expires_at=gate_eval.signed_context["validity_and_fence"]["expires_at"],
            keyset_commitment=gate_eval.signed_context["keyset_commitment"],
            payload_type=payload_type,
            payload=unsigned_env["payload"],
            writer_fence=gate_eval.signed_context["validity_and_fence"]["writer_fence"],
        )

        # Boundary rule 10: increment allow_count and call the isolated signer ONCE.
        self._engine.store.increment_counter("allow_count")
        sign_res = self._engine.signer.sign_wwap_envelope(
            account_id=self._engine.account_id,
            m=material.canonical_bytes,
            payload_type=payload_type,
            payload=unsigned_env["payload"],
        )
        if not sign_res.ok or sign_res.signature is None or sign_res.key_id is None:
            self._engine.store.increment_counter("signer_refuse_count")
            fail_code = sign_res.code or ReasonCode.VERIFICATION_UNAVAILABLE
            op_state = self._advance(op_state, OpEvent.DENY, ledger_epoch)
            self._record_and_return_signer_refusal(
                op_id=op_id,
                body=body,
                fail_code=fail_code,
                stage=op_state.stage,
                intent_digest=intent_digest,
                ledger_epoch=ledger_epoch,
            )
            return DraftDecisionResponse(
                operation_id=op_id,
                original_operation_id=op_id,
                proposal_id=body.proposal_id,
                decision=Decision.DENY,
                sub_state=None,
                reason_codes=[fail_code],
                stage=op_state.stage,
                action_intent_digest=intent_digest,
                term_cid=term_cid,
                approval=None,
                signer_invoked=True,
                bom_revision_digest=None,
                next_poll_ms=None,
            )

        self._engine.store.increment_counter("signer_accept_count")
        signed_env = attach_signature(
            unsigned_env,
            material,
            key_id=sign_res.key_id,
            signature=sign_res.signature,
        )

        # Advance RESERVED -> DISPATCHED.
        op_state = self._advance(op_state, OpEvent.DISPATCH, ledger_epoch)

        # Dispatch to target (ledger or peer border) and apply drop_ack_once if armed.
        final_decision = Decision.ALLOW
        final_sub_state: SubState | None = None
        final_reasons: list[ReasonCode] = []
        receipts: list[dict[str, Any]] = []
        bom_digest: str | None = None

        drop_ack = self._engine.store.get_meta("drop_ack_once", "0") == "1"
        if drop_ack:
            self._engine.store.set_meta("drop_ack_once", "0")

        dispatch_result = self._dispatch_signed_envelope(
            body=body,
            op_id=op_id,
            signed_env=signed_env,
            target_kind=target_kind,
            ledger_epoch=ledger_epoch,
        )

        if drop_ack:
            # Operation WAS dispatched; acknowledgement was dropped -> UNKNOWN (never re-dispatched).
            op_state = self._advance(op_state, OpEvent.LOSE_ACK, ledger_epoch)
            final_decision = Decision.INDETERMINATE
            final_sub_state = SubState.PENDING
            final_reasons = [ReasonCode.EFFECT_UNKNOWN]
        else:
            op_state = self._advance(op_state, OpEvent.CONFIRM, ledger_epoch)
            if target_kind == "ledger" and dispatch_result is not None:
                receipts = self._extract_ledger_receipts(dispatch_result)
                if body.action_kind is ActionKind.PAY_HOLD and term_cid is not None:
                    self._record_payer_holds_for_terms(
                        term_cid=term_cid,
                        payee_account_id=body.recipient_authority_id,
                        operation_id=op_id,
                        ledger_epoch=ledger_epoch,
                    )
                    bom_digest = self._build_spending_bom(
                        op_id=op_id,
                        term_cid=term_cid,
                        mandate_id=leaf_mandate["mandate_id"],
                        epoch=ledger_epoch,
                    )
            elif body.action_kind is ActionKind.OBSERVE and term_cid is not None:
                self._record_local_observation(
                    term_cid=term_cid,
                    signed_env=signed_env,
                    ledger_epoch=ledger_epoch,
                )

        op_record = {
            "operation_id": op_id,
            "original_operation_id": op_id,
            "proposal_id": body.proposal_id,
            "action_kind": body.action_kind.value,
            "decision": final_decision.value,
            "sub_state": None if final_sub_state is None else final_sub_state.value,
            "reason_codes": [r.value for r in final_reasons],
            "stage": op_state.stage.value,
            "action_intent_digest": intent_digest,
            "term_cid": term_cid,
            "exposure": exposure,
            "receipts": receipts,
            "approval": None,
            "signer_invoked": True,
            "reconciled": False,
            "bom_revision_digest": bom_digest,
            "budget_reservation": reservation_record,
            "dispatched_envelope": signed_env,
            "target_kind": target_kind,
            "target_endpoint": body.recipient_authority_id,
            "recorded_epoch": ledger_epoch,
        }
        self._engine.store.save_operation(op_record)
        self._engine.store.append_flow_log(
            operation_id=op_id,
            proposal_id=body.proposal_id,
            action_kind=body.action_kind.value,
            decision=final_decision.value,
            sub_state=None if final_sub_state is None else final_sub_state.value,
            reason_codes=[r.value for r in final_reasons],
            stage=op_state.stage.value,
            action_intent_digest=intent_digest,
            term_cid=term_cid,
            signer_invoked=True,
            epoch=ledger_epoch,
        )
        self._engine.emit_event(
            kind="operation.updated",
            operation_id=op_id,
            term_cid=term_cid,
            verification={
                "verified": True,
                "sender_authority_id": self._engine.account_id,
                "policy_epoch": gate_eval.signed_context["policy_epoch"],
                "checkpoint_seq": None,
            },
            payload={
                "operation_id": op_id,
                "action_kind": body.action_kind.value,
                "stage": op_state.stage.value,
                "decision": final_decision.value,
            },
        )
        resp = DraftDecisionResponse(
            operation_id=op_id,
            original_operation_id=op_id,
            proposal_id=body.proposal_id,
            decision=final_decision,
            sub_state=final_sub_state,
            reason_codes=final_reasons,
            stage=op_state.stage,
            action_intent_digest=intent_digest,
            term_cid=term_cid,
            approval=None,
            signer_invoked=True,
            bom_revision_digest=bom_digest,
            next_poll_ms=500 if op_state.stage is Stage.UNKNOWN else None,
        )
        self._engine.store.save_idempotency(
            "submit_draft",
            idempotency_key,
            body_digest,
            200 if op_state.stage in {Stage.CONFIRMED, Stage.SETTLED} else 202,
            resp.model_dump(mode="json"),
        )
        return resp

    def reconcile_operation(
        self,
        caller: CallerAuth,
        operation_id: str,
        body: ReconcileRequest,
        *,
        idempotency_key: str,
    ) -> OperationResponse:
        """Reconcile an ``UNKNOWN`` operation by original id without calling the signer."""
        body_digest = digest_text(
            digest(tag_for("draft_intent"), dumps({"op": operation_id, "body": body.model_dump(mode="json")}))
        )
        cached = self._engine.check_idempotency("reconcile_operation", idempotency_key, body_digest)
        if cached is not None:
            return OperationResponse.model_validate(cached)

        op = self._engine.store.get_operation(operation_id)
        if op is None:
            raise ApiProblemError.not_found(f"operation {operation_id} not found")

        # Already confirmed or settled: return stored operation without touching signer.
        if op["stage"] in {Stage.CONFIRMED.value, Stage.SETTLED.value}:
            resp = self._op_row_to_response(op)
            self._engine.store.save_idempotency(
                "reconcile_operation", idempotency_key, body_digest, 200, resp.model_dump(mode="json")
            )
            return resp

        if op["stage"] != Stage.UNKNOWN.value:
            return self._op_row_to_response(op)

        ledger_epoch = self._engine.status.current_ledger_epoch(allow_cached=True)

        def _lookup(orig_id: str) -> dict[str, Any] | None:
            if op.get("target_kind") == "ledger":
                try:
                    st = self._engine.ledger.get_ledger_operation(orig_id)
                except LedgerClientError:
                    return None
                if st.status in {"ACCEPTED", "FINAL"}:
                    return st.model_dump(mode="json")
                return None
            peer = self._engine.peer_client_for(str(op.get("target_endpoint") or ""))
            if peer is None:
                return None
            try:
                st_b = peer.get_border_operation(orig_id)
                if st_b.stage in {Stage.CONFIRMED, Stage.SETTLED}:
                    return st_b.model_dump(mode="json")
            except Exception:
                return None
            return None

        op_state = Operation(operation_id=op["operation_id"], stage=Stage.UNKNOWN)
        rec = wwap_reconcile(op_state, _lookup)

        if rec.outcome is ReconcileOutcome.CONFIRMED and rec.effect is not None:
            op["stage"] = Stage.CONFIRMED.value
            op["decision"] = Decision.ALLOW.value
            op["sub_state"] = None
            op["reason_codes"] = []
            op["reconciled"] = True
            self._engine.store.append_operation_history(
                operation_id=operation_id,
                from_stage=Stage.UNKNOWN.value,
                to_stage=Stage.CONFIRMED.value,
                event_name=OpEvent.CONFIRM.value,
                epoch=ledger_epoch,
            )
            receipt = rec.effect.get("receipt")
            if isinstance(receipt, dict):
                op["receipts"] = [
                    {
                        "receipt_digest": digest_text(record_digest("vouch.receipt", receipt)),
                        "accepted_contract_digest": receipt["accepted_contract_digest"],
                        "allocation_digest": receipt["allocation_digest"],
                        "status": receipt["status"],
                        "finality_basis": receipt["finality_basis"],
                        "checkpoint_seq": rec.effect.get("checkpoint_seq"),
                    }
                ]
            if op["action_kind"] == ActionKind.PAY_HOLD.value and op.get("term_cid"):
                self._record_payer_holds_for_terms(
                    term_cid=op["term_cid"],
                    payee_account_id=str(op.get("target_endpoint") or ""),
                    operation_id=operation_id,
                    ledger_epoch=ledger_epoch,
                )
                mandates = self._engine.store.list_mandates(active_only=True)
                mandate_id = mandates[-1]["mandate_id"] if mandates else "mandate-unknown"
                op["bom_revision_digest"] = self._build_spending_bom(
                    op_id=operation_id,
                    term_cid=op["term_cid"],
                    mandate_id=mandate_id,
                    epoch=ledger_epoch,
                )
            self._engine.store.save_operation(op)
        else:
            # Effect not found at target: re-send the ALREADY-SIGNED envelope (never calls signer!).
            saved_env = op.get("dispatched_envelope")
            if saved_env is not None and op.get("target_kind") == "ledger":
                try:
                    res = self._engine.ledger.submit_ledger_op(
                        LedgerOpRequest(
                            operation_id=operation_id,
                            envelope=saved_env,
                            await_finality=True,
                        ),
                        idempotency_key=f"idem-{operation_id[:64]}",
                    )
                    if res.status in {"ACCEPTED", "FINAL"}:
                        op["stage"] = Stage.CONFIRMED.value
                        op["decision"] = Decision.ALLOW.value
                        op["sub_state"] = None
                        op["reason_codes"] = []
                        op["reconciled"] = True
                        op["receipts"] = self._extract_ledger_receipts(res)
                        self._engine.store.save_operation(op)
                except Exception as exc:
                    logging.getLogger(__name__).debug("reconcile redispatch failed: %s", exc)

        resp = self._op_row_to_response(op)
        self._engine.store.save_idempotency(
            "reconcile_operation", idempotency_key, body_digest, 200, resp.model_dump(mode="json")
        )
        return resp

    def list_operations(
        self,
        caller: CallerAuth,
        *,
        stage: Stage | None = None,
        limit: int = 50,
    ) -> OperationsListResponse:
        rows = self._engine.store.list_operations(
            stage=None if stage is None else stage.value,
            limit=limit,
        )
        return OperationsListResponse(operations=[self._op_row_to_response(r) for r in rows])

    def get_operation(self, caller: CallerAuth, operation_id: str) -> OperationResponse:
        row = self._engine.store.get_operation(operation_id)
        if row is None:
            raise ApiProblemError.not_found(f"operation {operation_id} not found")
        return self._op_row_to_response(row)

    # -- helpers --------------------------------------------------------------

    def _advance(self, op_state: Operation, event: OpEvent, epoch: int) -> Operation:
        prev = op_state.stage
        nxt = apply_event(op_state, event)
        self._engine.store.append_operation_history(
            operation_id=op_state.operation_id,
            from_stage=prev.value,
            to_stage=nxt.stage.value,
            event_name=event.value,
            epoch=epoch,
        )
        return nxt

    def _build_outbound_envelope(
        self,
        *,
        body: DraftIntentRequest,
        gate_eval: GateEvaluation,
        ledger_epoch: int,
    ) -> tuple[str, dict[str, Any], str, str]:
        """Return ``(payload_type, unsigned_envelope, audience, target_kind)``."""
        kind = body.action_kind
        term_cid = body.proposed_params.term_cid
        pinned_row = self._engine.store.get_pinned_terms(term_cid) if term_cid else None

        if kind is ActionKind.DISCOVER:
            env = build_interest_env(
                topic_prefix="offer",
                coarse_scope=body.purpose,
                max_results=10,
            )
            return "route.interest", env, body.recipient_authority_id, "border_interest"

        if kind is ActionKind.PUBLISH:
            synopsis: dict[str, Any] = {"purpose": body.purpose}
            if pinned_row is not None:
                synopsis = {
                    "term_cid": pinned_row["term_cid"],
                    "terms": pinned_row["terms"],
                }
            env = build_advert_env(
                revision=1,
                topic=f"offer-{self._engine.account_id}",
                coarse_scope=body.purpose,
                availability_hint="open",
                app_synopsis=synopsis,
            )
            return "route.advert", env, body.recipient_authority_id, "border_interest"

        if kind is ActionKind.QUOTE_OFFER:
            assert pinned_row is not None and term_cid is not None
            terms = pinned_row["terms"]
            lines: list[dict[str, Any]] = []
            if terms.get("holds"):
                for idx, h in enumerate(terms["holds"]):
                    lines.append(
                        {
                            "line_id": f"line-{idx}",
                            "label": body.purpose,
                            "amount": h["amount"],
                        }
                    )
                total = sum(parse_amount(h["amount"]) for h in terms["holds"])
            else:
                lines.append({"line_id": "line-0", "label": body.purpose, "amount": terms["price"]})
                total = parse_amount(terms["price"])
            env = build_quote_env(
                lines=lines,
                total=total,
                amount_breakdown_digest=term_cid,
                term_cid=term_cid,
                expires_at=body.expires_at,
                asset_id=terms["asset_id"],
                exponent=int(terms["exponent"]),
            )
            return "commerce.quote", env, body.recipient_authority_id, "border_quotes"

        if kind is ActionKind.QUOTE_ACCEPT:
            assert term_cid is not None and pinned_row is not None
            assert gate_eval.action_intent is not None
            assert gate_eval.authorization is not None
            assert gate_eval.dispatch_envelope is not None
            quote_row = self._engine.store.get_quote_for_terms(term_cid)
            if quote_row is not None:
                quote_payload = quote_row["quote"]
            else:
                # Synthesize matching quote reference from pinned terms when quote wasn't cached separately.
                terms = pinned_row["terms"]
                lines_q = (
                    [
                        {"line_id": f"line-{i}", "label": body.purpose, "amount": h["amount"]}
                        for i, h in enumerate(terms["holds"])
                    ]
                    if terms.get("holds")
                    else [{"line_id": "line-0", "label": body.purpose, "amount": terms["price"]}]
                )
                total_q = sum(parse_amount(line["amount"]) for line in lines_q)
                quote_payload = build_quote_env(
                    lines=lines_q,
                    total=total_q,
                    amount_breakdown_digest=term_cid,
                    term_cid=term_cid,
                    expires_at=body.expires_at,
                    asset_id=terms["asset_id"],
                    exponent=int(terms["exponent"]),
                )["payload"]
            env = build_acceptance_env(
                term_cid=term_cid,
                quote_payload=quote_payload,
                action_intent_digest=digest_text(record_digest("action_intent", gate_eval.action_intent)),
                authorization_digest=digest_text(record_digest("authorization", gate_eval.authorization)),
                dispatch_envelope_digest=digest_text(
                    record_digest("dispatch.envelope", gate_eval.dispatch_envelope)
                ),
                max_total=pinned_row["all_in_total"],
                asset_id=pinned_row["terms"]["asset_id"],
                exponent=int(pinned_row["terms"]["exponent"]),
            )
            return "commerce.acceptance", env, body.recipient_authority_id, "border_quotes"

        if kind is ActionKind.PAY_HOLD:
            assert pinned_row is not None
            # Ruling 9: payer's node dispatches one envelope carrying the protocol terms record
            # so the ledger pins it and opens every hold line in one block.
            env = unsigned_envelope("terms", pinned_row["terms"])
            return "terms", env, self._engine.genesis.ledger.issuer, "ledger"

        if kind is ActionKind.OBSERVE:
            assert term_cid is not None
            terms = pinned_row["terms"] if pinned_row is not None else None
            slot = (
                terms["observation_slots"][0]
                if terms is not None and terms.get("observation_slots")
                else body.purpose
            )
            obs_key = f"{term_cid}:{slot}"
            existing_obs = self._engine.store.get_observation(obs_key)
            if existing_obs is not None:
                stmt = dict(existing_obs["statement"])
            else:
                meas_digest = (
                    terms["completion_predicate_digest"]
                    if terms is not None
                    else digest_text(record_digest("draft_intent", self._to_wire_draft(body)))
                )
                stmt = validate(
                    "obs.statement",
                    {
                        "schema": "wwaa-poc/obs.statement/1",
                        "subject_ref": term_cid,
                        "role": body.purpose,
                        "kind": slot,
                        "observed_at": format_index(ledger_epoch),
                        "measurements_digest": meas_digest,
                        "previous_digest": None,
                        "observation_slot": slot,
                    },
                )
            env = unsigned_envelope("obs.statement", stmt)
            return "obs.statement", env, body.recipient_authority_id, "border_consultations"

        if kind is ActionKind.HOLD_RELEASE:
            assert term_cid is not None and pinned_row is not None
            holds = self._engine.store.list_known_holds(term_cid=term_cid)
            open_holds = [h for h in holds if h["state"] == "OPEN"]
            target_hold = open_holds[-1] if open_holds else None
            hold_id = target_hold["hold_id"] if target_hold else pinned_row["terms"]["holds"][-1]["hold_id"]
            amount = target_hold["principal_amount"] if target_hold else pinned_row["terms"]["holds"][-1]["amount"]
            basis = (
                target_hold["release_rule_digest"]
                if target_hold
                else pinned_row["terms"]["holds"][-1]["release_rule_digest"]
            )
            env = build_hold_instruction_env(
                hold_id=hold_id,
                op="HOLD_RELEASE",
                amount=amount,
                basis_digest=basis,
                asset_id=pinned_row["terms"]["asset_id"],
                exponent=int(pinned_row["terms"]["exponent"]),
            )
            return "vouch.instruction", env, self._engine.genesis.ledger.issuer, "ledger"

        # Default generic dispatch envelope for any other allowed action kind.
        assert gate_eval.dispatch_envelope is not None
        env = unsigned_envelope("dispatch.envelope", gate_eval.dispatch_envelope)
        return "dispatch.envelope", env, body.recipient_authority_id, "border_consultations"

    def _dispatch_signed_envelope(
        self,
        *,
        body: DraftIntentRequest,
        op_id: str,
        signed_env: dict[str, Any],
        target_kind: str,
        ledger_epoch: int,
    ) -> Any:
        if target_kind == "ledger":
            return self._engine.ledger.submit_ledger_op(
                LedgerOpRequest(
                    operation_id=op_id,
                    envelope=signed_env,
                    await_finality=True,
                ),
                idempotency_key=f"idem-{op_id[:64]}",
            )

        if body.action_kind is ActionKind.PUBLISH:
            self._engine.store.set_meta(
                "latest_signed_advert_envelope",
                dumps(signed_env).decode("utf-8"),
            )
        elif body.action_kind is ActionKind.QUOTE_OFFER and signed_env.get("type") == "commerce.quote":
            q_payload = signed_env["payload"]
            q_digest = digest_text(record_digest("commerce.quote", q_payload))
            self._engine.store.save_quote(
                quote_digest=q_digest,
                term_cid=q_payload["term_cid"],
                issuer_account_id=self._engine.account_id,
                quote_payload=q_payload,
                episode_digest=q_digest,
                epoch=ledger_epoch,
            )

        peer = self._engine.peer_client_for(body.recipient_authority_id)
        if peer is None:
            return None

        if target_kind == "border_interest":
            resp = peer.post_route_interest(signed_env)
            if resp.reply_envelope is not None:
                # Capture peer's signed reply advert into local episodes & pinned terms.
                try:
                    self._engine.border.handle_envelope("route.interest.reply", resp.reply_envelope)
                except Exception as exc:
                    logging.getLogger(__name__).debug("border reply intake skipped: %s", exc)
            return resp
        if target_kind == "border_quotes":
            return peer.post_quotes(signed_env)
        return peer.post_consultations(signed_env)

    def _extract_ledger_receipts(self, ledger_resp: Any) -> list[dict[str, Any]]:
        if ledger_resp is None or ledger_resp.receipt is None:
            return []
        rec = ledger_resp.receipt
        return [
            {
                "receipt_digest": digest_text(record_digest("vouch.receipt", rec)),
                "accepted_contract_digest": rec["accepted_contract_digest"],
                "allocation_digest": rec["allocation_digest"],
                "status": rec["status"],
                "finality_basis": rec["finality_basis"],
                "checkpoint_seq": ledger_resp.checkpoint_seq,
            }
        ]

    def _record_payer_holds_for_terms(
        self,
        *,
        term_cid: str,
        payee_account_id: str,
        operation_id: str,
        ledger_epoch: int,
    ) -> None:
        pinned = self._engine.store.get_pinned_terms(term_cid)
        if pinned is None:
            return
        terms = pinned["terms"]
        previews = {p["hold_id"]: p for p in pinned["hold_previews"]}
        for line in terms.get("holds", []):
            hid = line["hold_id"]
            prev = previews.get(hid)
            self._engine.store.upsert_known_hold(
                {
                    "hold_id": hid,
                    "term_cid": term_cid,
                    "payer_account_id": self._engine.account_id,
                    "payee_account_id": payee_account_id,
                    "asset_id": terms["asset_id"],
                    "exponent": int(terms["exponent"]),
                    "principal_amount": line["amount"],
                    "carry_amount": prev["carry_amount"] if prev else "0",
                    "locked_amount": prev["locked_amount"] if prev else line["amount"],
                    "max_hold_epochs": line["max_hold_epochs"],
                    "release_rule_digest": line["release_rule_digest"],
                    "opened_epoch": ledger_epoch,
                    "settled_at_epoch": None,
                    "state": "OPEN",
                    "operation_id": operation_id,
                    "last_event_state": "OPEN",
                }
            )
        # Promote our confirmed hold record into SPINE STATE via adjudicator.sock.
        self._engine.memory.promote_own_state_record(
            object_id=f"holds-{operation_id[:24]}",
            purpose="protocol:holds_confirmed",
            payload={
                "operation_id": operation_id,
                "term_cid": term_cid,
                "hold_ids": [line["hold_id"] for line in terms.get("holds", [])],
            },
            epoch=ledger_epoch,
        )

    def _build_spending_bom(
        self,
        *,
        op_id: str,
        term_cid: str,
        mandate_id: str,
        epoch: int,
    ) -> str:
        dep_revs: list[str] = []
        for adv in self._engine.store.list_adverts():
            if adv.get("episode_digest") and (adv.get("term_cid") in {None, term_cid}):
                dep_revs.append(str(adv["episode_digest"]))
        quote_row = self._engine.store.get_quote_for_terms(term_cid)
        if quote_row is not None and quote_row.get("episode_digest"):
            dep_revs.append(str(quote_row["episode_digest"]))
        # Include any captured MESH Episodes if advert/quote tables didn't cover them.
        if not dep_revs:
            for rev in self._engine.memory.spine.revisions(spine_class="EPISODES"):
                if rev.header.get("compartment") == "MESH":
                    dep_revs.append(rev.revision_id)

        mandate_rev_id = self._engine.store.get_meta(f"mandate_rev:{mandate_id}")
        bom = self._engine.memory.build_spending_bom(
            operation_id=op_id,
            term_cid=term_cid,
            mandate_id=mandate_id,
            mandate_revision_id=mandate_rev_id,
            dependency_revision_ids=dep_revs,
            action_kinds=[ActionKind.QUOTE_ACCEPT.value, ActionKind.PAY_HOLD.value],
            epoch=epoch,
        )
        return bom.bom_revision_digest

    def _record_local_observation(
        self,
        *,
        term_cid: str,
        signed_env: dict[str, Any],
        ledger_epoch: int,
    ) -> None:
        stmt = signed_env["payload"]
        slot = stmt["observation_slot"]
        stmt_digest = payload_digest_for("obs.statement", stmt)
        self._engine.border.record_observation_signature(
            term_cid=term_cid,
            slot=slot,
            statement=stmt,
            statement_digest=stmt_digest,
            signature_block=signed_env["att"][0],
            epoch=ledger_epoch,
        )

    def _record_and_return_signer_refusal(
        self,
        *,
        op_id: str,
        body: DraftIntentRequest,
        fail_code: ReasonCode,
        stage: Stage,
        intent_digest: str,
        ledger_epoch: int,
    ) -> None:
        self._engine.store.save_operation(
            {
                "operation_id": op_id,
                "original_operation_id": op_id,
                "proposal_id": body.proposal_id,
                "action_kind": body.action_kind.value,
                "decision": Decision.DENY.value,
                "sub_state": None,
                "reason_codes": [fail_code.value],
                "stage": stage.value,
                "action_intent_digest": intent_digest,
                "term_cid": body.proposed_params.term_cid,
                "exposure": [],
                "receipts": [],
                "approval": None,
                "signer_invoked": True,
                "reconciled": False,
                "bom_revision_digest": None,
                "budget_reservation": None,
                "dispatched_envelope": None,
                "target_kind": None,
                "target_endpoint": None,
                "recorded_epoch": ledger_epoch,
            }
        )
        self._engine.store.append_flow_log(
            operation_id=op_id,
            proposal_id=body.proposal_id,
            action_kind=body.action_kind.value,
            decision=Decision.DENY.value,
            sub_state=None,
            reason_codes=[fail_code.value],
            stage=stage.value,
            action_intent_digest=intent_digest,
            term_cid=body.proposed_params.term_cid,
            signer_invoked=True,
            epoch=ledger_epoch,
        )

    @staticmethod
    def _op_row_to_response(op: dict[str, Any]) -> OperationResponse:
        return OperationResponse(
            operation_id=op["operation_id"],
            original_operation_id=op["original_operation_id"],
            proposal_id=op["proposal_id"],
            action_kind=ActionKind(op["action_kind"]),
            decision=Decision(op["decision"]),
            sub_state=None if op["sub_state"] is None else SubState(op["sub_state"]),
            reason_codes=[ReasonCode(r) for r in op["reason_codes"]],
            stage=Stage(op["stage"]),
            action_intent_digest=op["action_intent_digest"],
            term_cid=op["term_cid"],
            exposure=[MoneyAmount.model_validate(e) for e in op["exposure"]],
            receipts=[ReceiptSummary.model_validate(r) for r in op["receipts"]],
            approval=op["approval"],
            signer_invoked=bool(op["signer_invoked"]),
            reconciled=bool(op["reconciled"]),
            bom_revision_digest=op["bom_revision_digest"],
            next_poll_ms=500 if op["stage"] == Stage.UNKNOWN.value else None,
        )


__all__ = ["GateRunner"]

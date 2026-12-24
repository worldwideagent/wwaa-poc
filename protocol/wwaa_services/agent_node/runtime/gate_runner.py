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
   border or to the ledger), and handle ``drop_ack_once`` -> ``UNKNOWN``.
5. ``reconcile_operation`` only reads the recorded outcome. It never sends the
   request. ``redeliver_operation`` sends the stored signed bytes again after an
   explicit request, and that copy may be the first one to execute.
"""

from __future__ import annotations

import logging
import re
import threading
from collections.abc import Mapping, Sequence
from contextlib import nullcontext
from typing import TYPE_CHECKING, Any

import httpx
from wwaa_core.actions import ActionKind
from wwaa_core.broker import (
    GateEvaluation,
    GateSnapshot,
    PinnedTermsEntry,
    admitted_fault_cost,
)
from wwaa_core.broker import evaluate as gate_evaluate
from wwaa_core.broker import reserve as budget_reserve
from wwaa_core.broker.budget import BudgetError, BudgetLedger
from wwaa_core.broker.budget import confirm as budget_confirm
from wwaa_core.broker.budget import release as budget_release
from wwaa_core.broker.effects import ProposedEffect
from wwaa_core.canonical import dumps, format_index, parse_amount, parse_index
from wwaa_core.dst import FIXTURE_ASSET_EXPONENT, HASH_SUITE, digest, digest_text, tag_for
from wwaa_core.errors import (
    FINDING_REASONS,
    ApiErrorCode,
    Decision,
    DecisionError,
    ReasonCode,
    Stage,
    SubState,
)
from wwaa_core.mandates.models import AccountStateSnapshot, SignedMandate
from wwaa_core.mandates.verify import asset_limits_map, verify_mandate_chain
from wwaa_core.types import SchemaError, record_digest, validate
from wwaa_core.wwap import (
    LookupAnswer,
    LookupVerdict,
    Operation,
    OpEvent,
    ReconcileOutcome,
    apply_event,
    operation_id_for_draft,
)
from wwaa_core.wwap import begin as begin_operation
from wwaa_core.wwap import pin as pin_terms
from wwaa_core.wwap import reconcile as wwap_reconcile
from wwaa_core.wwap.envelope import payload_digest_for
from wwaa_core.wwap.messages import acceptance as build_acceptance_env
from wwaa_core.wwap.messages import discovery_offer as build_advert_env
from wwaa_core.wwap.messages import discovery_request as build_interest_env
from wwaa_core.wwap.messages import hold_instruction as build_hold_instruction_env
from wwaa_core.wwap.messages import quote as build_quote_env
from wwaa_ledger.txtypes import LedgerOp

from wwaa_services.agent_node.api_contract import (
    DIGEST_PATTERN,
    ID_PATTERN,
    ApiProblemError,
    AppSchemaRegisterRequest,
    AppSchemaRegisterResponse,
    CallerAuth,
    DraftDecisionResponse,
    DraftIntentRequest,
    MoneyAmount,
    OperationResponse,
    OperationsListResponse,
    PinnedProtocolTermsView,
    PinnedTermsResponse,
    ReceiptSummary,
    ReconcileRequest,
    RedeliverRequest,
    TermsDraftRequest,
    TermsFeeLineView,
    TermsHoldLineView,
    TermsHoldPreview,
    TermsRightsDependencyView,
)
from wwaa_services.agent_node.border_contract import ServiceClientError
from wwaa_services.agent_node.runtime import disputes
from wwaa_services.agent_node.runtime.border_intake import (
    compute_terms_aggregates,
    compute_terms_previews,
)
from wwaa_services.agent_node.runtime.display import display_amount
from wwaa_services.agent_node.runtime.rights import lookup_publication, record_id, terms_publication
from wwaa_services.agent_node.runtime.state_facts import NodeVerifiedStateFact
from wwaa_services.ledger_node.contract import LedgerClientError, LedgerOpRequest

_ID_RE = re.compile(ID_PATTERN)
_DIGEST_RE = re.compile(DIGEST_PATTERN)

if TYPE_CHECKING:
    from wwaa_services.agent_node.runtime.engine import AgentNodeEngine

_RESOLVED_STAGES = frozenset({Stage.CONFIRMED.value, Stage.SETTLED.value, Stage.DENIED.value})


def _redelivery_refused(
    operation_id: str, detail: str, *, reasons: Sequence[ReasonCode] = ()
) -> ApiProblemError:
    return ApiProblemError.from_api_error(
        ApiErrorCode.REVISION_CONFLICT, detail, reason_codes=reasons, operation_id=operation_id,
    )


def _peer_answer(peer: Any, operation_id: str) -> LookupAnswer:
    """Classify a peer's answer about one operation. Only a confirmed effect is final."""
    try:
        found = peer.get_border_operation(operation_id)
    except (ServiceClientError, httpx.HTTPError, OSError, ValueError):
        return LookupAnswer(verdict=LookupVerdict.UNRESOLVED)
    if found.stage in {Stage.CONFIRMED, Stage.SETTLED}:
        return LookupAnswer(verdict=LookupVerdict.FINAL, record={"stage": found.stage.value})
    return LookupAnswer(verdict=LookupVerdict.UNRESOLVED)


def _mandate_chain_for(row: dict[str, Any], by_digest: Mapping[str, dict[str, Any]]) -> tuple[SignedMandate, ...]:
    """Return the root-to-leaf chain that ends at one stored mandate."""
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


class _LookAgainError(Exception):
    """The operation has ended, or an observation draft has another statement to sign, since the gate looked."""


class GateRunner:
    """Executes draft validation, broker gating, signing, dispatch, and reconciliation."""

    def __init__(self, engine: AgentNodeEngine) -> None:
        self._engine = engine
        # One observation draft at a time looks for a statement, signs and saves what it has signed.
        # Lock order: this lock first, then the store lock, never the other way round.
        self._observe_lock = threading.Lock()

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

    def _check_terms_references(self, terms: dict[str, Any]) -> None:
        """Resolve content IDs on the authoring node before pinning any state."""
        def require_document(cid: str, kind: str) -> None:
            if not self._engine.store.has_app_schema(cid, kind=kind):
                raise ApiProblemError.from_api_error(
                    ApiErrorCode.UNSUPPORTED_APP_SCHEMA, f"{kind} is not registered for this role on this node"
                )

        for hold in terms["holds"]:
            require_document(hold["release_rule_digest"], "release_rule")
        require_document(terms["dispute_policy_digest"], "dispute_policy")
        predicate = terms["completion_predicate_digest"]
        publication = terms_publication(self._engine.genesis, terms)
        if publication is None:
            require_document(predicate, "completion_predicate")
            return

        # Publishers advertise the exact seeded procedure before a consumer
        # can approve it. That advertisement carries no hold, fee line or use.
        if (
            self._engine.account_id == publication.authority
            and predicate == publication.catalogue["rights.license"]["resource_digest"]
            and not terms["holds"] and not terms["fees"] and not terms["rights_dependencies"]
            and terms["price"] == publication.fee and terms["asset_id"] == publication.policy["asset_id"]
            and terms["exponent"] == publication.policy["exponent"]
        ):
            return
        if not publication.matches_terms(terms) or not self._engine.memory.has_validated_procedure(
            procedure_digest=predicate, bom_revision_digest=publication.policy["bom_revision_digest"],
        ):
            raise ApiProblemError.from_api_error(
                ApiErrorCode.SCHEMA_INVALID, "procedure approval and matching license, BOM and fee required"
            )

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
        self._check_terms_references(proto_wire)
        proto_wire["holds"] = [
            {
                k: v
                for k, v in h.items()
                if k not in {"default_action", "claim_window_epochs", "settle_slot"} or v is not None
            }
            for h in proto_wire.get("holds", [])
        ]
        own_bonds = self._own_genesis_bond_digests()
        supplied_bond_ref = proto_wire.get("bond_ref")
        if supplied_bond_ref is None:
            if len(own_bonds) == 1:
                proto_wire["bond_ref"] = own_bonds[0]
        elif supplied_bond_ref not in own_bonds:
            raise ApiProblemError(
                code="SCHEMA_INVALID",
                status=422,
                title="Schema Invalid",
                detail=f"bond_ref {supplied_bond_ref} does not match this account's genesis bond",
            )
        proto_wire.setdefault("hash_suite", HASH_SUITE)
        try:
            pinned = pin_terms(proto_wire, app_terms_wire)
        except (SchemaError, ValueError, TypeError) as exc:
            raise ApiProblemError.from_api_error(ApiErrorCode.SCHEMA_INVALID, str(exc)) from exc

        epoch = self._engine.status.current_ledger_epoch(allow_cached=True)
        try:
            previews, all_in_total, carry_total = compute_terms_previews(pinned.terms, opened_epoch=epoch)
        except ValueError as exc:  # The ledger would refuse a hold that lasts longer than it funds.
            raise ApiProblemError.from_api_error(ApiErrorCode.SCHEMA_INVALID, str(exc)) from exc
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
        # Ruling 15: an application request alone never reaches adjudicator.sock.
        # Pinned terms enter SPINE STATE only after ledger finality on PAY_HOLD.
        resp = self._pinned_row_to_response(self._engine.store.get_pinned_terms(pinned.term_cid))
        self._engine.store.save_idempotency(
            "submit_terms_draft", idempotency_key, body_digest, 201, resp.model_dump(mode="json")
        )
        return resp

    def _find_advert_terms(
        self,
        term_cid: str,
        *,
        issuer_account_id: str | None = None,
    ) -> tuple[Any, str] | None:
        """Resolve verified candidate terms from a captured peer ``route.advert`` Episode without pinning."""
        for adv in reversed(self._engine.store.list_adverts()):
            if adv.get("term_cid") != term_cid:
                continue
            if issuer_account_id is not None and adv.get("issuer_account_id") != issuer_account_id:
                continue
            synopsis = adv.get("advert", {}).get("app_synopsis")
            if not isinstance(synopsis, dict) or not isinstance(synopsis.get("terms"), dict):
                continue
            try:
                validated = validate("terms", synopsis["terms"])
                app_terms = validated["app_terms"]
                proto = {k: v for k, v in validated.items() if k != "app_terms"}
                pinned = pin_terms(proto, app_terms)
                compute_terms_previews(pinned.terms, opened_epoch=0)  # Refuses a hold no ledger would fund.
            except (SchemaError, TypeError, ValueError):
                continue
            if pinned.term_cid == term_cid:
                return pinned, str(adv["issuer_account_id"])
        return None

    def get_terms(self, caller: CallerAuth, term_cid: str) -> PinnedTermsResponse:
        row = self._engine.store.get_pinned_terms(term_cid)
        if row is not None:
            return self._pinned_row_to_response(row)
        # Read-only preview of unpinned peer-advertised terms (marked signed=False).
        found = self._find_advert_terms(term_cid)
        if found is None:
            raise ApiProblemError.not_found(f"pinned terms {term_cid} not found")
        pinned, _issuer = found
        epoch = self._engine.status.current_ledger_epoch(allow_cached=True)
        previews, all_in_total, carry_total = compute_terms_previews(pinned.terms, opened_epoch=epoch)
        return self._pinned_row_to_response(
            {
                "term_cid": pinned.term_cid,
                "terms": pinned.terms,
                "protocol_view": pinned.protocol_view,
                "all_in_total": str(all_in_total),
                "carry_total": str(carry_total),
                "hold_previews": previews,
                "signed": False,
                "recorded_epoch": epoch,
            }
        )

    @staticmethod
    def _pinned_row_to_response(row: dict[str, Any] | None) -> PinnedTermsResponse:
        assert row is not None
        terms = row["terms"]
        asset_id = str(terms["asset_id"])
        proto_view = PinnedProtocolTermsView(
            asset_id=asset_id,
            exponent=int(terms["exponent"]),
            price=terms["price"],
            price_display=display_amount(terms["price"], asset_id),
            fees=[
                TermsFeeLineView(
                    fee_id=f["fee_id"],
                    payee_account_id=f["payee_account_id"],
                    amount=f["amount"],
                    amount_display=display_amount(f["amount"], asset_id),
                )
                for f in terms.get("fees", [])
            ],
            holds=[
                TermsHoldLineView(
                    hold_id=h["hold_id"],
                    amount=h["amount"],
                    amount_display=display_amount(h["amount"], asset_id),
                    release_rule_digest=h["release_rule_digest"],
                    max_hold_epochs=h["max_hold_epochs"],
                    default_action=h.get("default_action"),
                    claim_window_epochs=h.get("claim_window_epochs"),
                    settle_slot=h.get("settle_slot"),
                )
                for h in terms.get("holds", [])
            ],
            completion_predicate_digest=terms["completion_predicate_digest"],
            dispute_policy_digest=terms["dispute_policy_digest"],
            rights_dependencies=[
                TermsRightsDependencyView(
                    license_digest=r["license_digest"],
                    royalty_policy_digest=r["royalty_policy_digest"],
                    bom_revision_digest=r["bom_revision_digest"],
                    fee=r["fee"],
                    fee_display=display_amount(r["fee"], asset_id),
                    payer_account_id=r["payer_account_id"],
                )
                for r in terms.get("rights_dependencies", [])
            ],
            observation_slots=list(terms.get("observation_slots", [])),
            bond_ref=terms.get("bond_ref"),
        )
        app_terms = {
            "app_schema_cid": terms["app_terms"]["app_schema_cid"],
            "body": terms["app_terms"]["body"],
        }
        opened_epoch = int(row.get("recorded_epoch", 0))
        carry_total, seller_lien_total, refundable_principal = compute_terms_aggregates(
            terms,
            hold_previews=row["hold_previews"],
            opened_epoch=opened_epoch,
        )
        return PinnedTermsResponse(
            term_cid=row["term_cid"],
            hash_suite=terms["hash_suite"],
            protocol_terms=proto_view,
            app_terms=app_terms,  # type: ignore[arg-type]
            all_in_total=MoneyAmount(
                asset_id=asset_id,
                exponent=int(terms["exponent"]),
                amount=row["all_in_total"],
                amount_display=display_amount(row["all_in_total"], asset_id),
            ),
            hold_previews=[
                TermsHoldPreview(
                    hold_id=p["hold_id"],
                    principal_amount=p["principal_amount"],
                    principal_amount_display=display_amount(p["principal_amount"], asset_id),
                    carry_amount=p["carry_amount"],
                    carry_amount_display=display_amount(p["carry_amount"], asset_id),
                    locked_amount=p["locked_amount"],
                    locked_amount_display=display_amount(p["locked_amount"], asset_id),
                    max_hold_epochs=p["max_hold_epochs"],
                )
                for p in row["hold_previews"]
            ],
            carry_buffer_total=str(carry_total),
            carry_buffer_total_display=display_amount(carry_total, asset_id),
            seller_lien=str(seller_lien_total),
            seller_lien_display=display_amount(seller_lien_total, asset_id),
            refundable_hold_principal=str(refundable_principal),
            refundable_hold_principal_display=display_amount(refundable_principal, asset_id),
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
        params = body.proposed_params
        extension = params.model_dump(
            mode="json",
            include={"amount", "hold_id", "evidence_digest", "disposition_digest", "fault_authority_id"},
            exclude_none=True,
        )
        if params.registration is not None:
            # Include the selector in the operation identity. The gate binds
            # the actual record and digest separately in the signed intent.
            if extension or params.in_reply_to is not None:
                raise ApiProblemError.from_api_error(
                    ApiErrorCode.SCHEMA_INVALID, "registration cannot carry a second instruction"
                )
            extension["in_reply_to"] = digest_text(digest(
                tag_for("draft_intent"), dumps({"registration": params.registration, "verdict": params.verdict})
            ))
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
                    **extension,
                },
                "expires_at": body.expires_at,
                "source_manifest_digest": self._source_manifest_digest(app_id),
            },
        )

    def _own_genesis_bond_digests(self) -> list[str]:
        """Return genesis ``BOND_POST`` ``bond_terms_digest`` values whose principal is this account."""
        digests: list[str] = []
        for init_op in self._engine.genesis.initial_ledger_ops:
            if init_op.op is LedgerOp.BOND_POST and init_op.principal_id == self._engine.account_id:
                bond_digest = init_op.payload.get("bond_terms_digest")
                if isinstance(bond_digest, str) and bond_digest:
                    digests.append(bond_digest)
        return digests

    def _resolve_bond_payee(self, terms: Mapping[str, Any]) -> str | None:
        """Resolve the attested payee account id from genesis posted bond terms (Finding 9 / Ruling 14)."""
        bond_ref = terms.get("bond_ref")
        if not isinstance(bond_ref, str) or not bond_ref:
            return None
        for init_op in self._engine.genesis.initial_ledger_ops:
            if init_op.op is LedgerOp.BOND_POST and init_op.payload.get("bond_terms_digest") == bond_ref:
                return str(init_op.principal_id)
        return None

    def _select_mandate_chain(
        self,
        action_kind: ActionKind,
        recipient_authority_id: str,
    ) -> tuple[SignedMandate, ...]:
        """Select the best matching ledger-registered active mandate chain (Ruling 18).

        An unregistered mandate is never eligible for dispatch.
        """
        self._engine.status.sync_pending_registrations()
        rows = self._engine.store.list_mandates(active_only=True, registered_only=True)
        if not rows:
            return ()
        by_digest = {r["mandate_digest"]: r for r in rows}

        # Prefer a registered mandate granting both action_kind and recipient_authority_id.
        for row in reversed(rows):
            b = row["body"]
            if (
                action_kind.value in b["allowed_actions"]
                and recipient_authority_id in b["recipient_rules"]
            ):
                return _mandate_chain_for(row, by_digest)
        # Fallback: latest registered active mandate so gate produces exact denial reasons.
        return _mandate_chain_for(rows[-1], by_digest)

    def _stored_observation_for_draft(
        self,
        *,
        body: DraftIntentRequest,
        term_cid: str,
        slot: str,
        expected_meas: str,
    ) -> dict[str, Any] | None:
        """Return the stored statement that this draft signs instead of a new one, or None."""
        existing_obs = self._engine.store.get_observation(f"{term_cid}:{slot}")
        if existing_obs is None:
            return None
        ex_stmt = existing_obs["statement"]
        ex_signers = {s.get("ctx", {}).get("account_id") for s in existing_obs.get("signatures", [])}
        # Ruling 19 ("One body per coordinate"): a node signs the body again that it has signed before.
        # It co-signs the statement of the other party only if that one signed it and every field fits.
        already_signed_by_self = (
            self._stands(existing_obs)
            and ex_stmt.get("subject_ref") == term_cid
            and ex_stmt.get("observation_slot") == slot
        )
        can_cosign_peer = (
            ex_stmt.get("subject_ref") == term_cid
            and ex_stmt.get("observation_slot") == slot
            and ex_stmt.get("kind") == slot
            and ex_stmt.get("measurements_digest") == expected_meas
            and body.recipient_authority_id in ex_signers
        )
        return dict(ex_stmt) if already_signed_by_self or can_cosign_peer else None

    def _another_statement_arrived(
        self, body: DraftIntentRequest, term_cid: str | None, gate_eval: GateEvaluation
    ) -> bool:
        """Say whether an observation draft would now sign another statement than the gate has seen."""
        if body.action_kind is not ActionKind.OBSERVE or term_cid is None:
            return False
        evaluated = gate_eval.effect_payload
        stored = self._stored_observation_for_draft(
            body=body,
            term_cid=term_cid,
            slot=str(evaluated["observation_slot"]),
            expected_meas=str(evaluated["measurements_digest"]),
        )
        return stored is not None and stored != evaluated

    def _build_proposed_effect(
        self,
        *,
        body: DraftIntentRequest,
        pinned_entry: PinnedTermsEntry | None,
        all_in_total: str | None,
        ledger_epoch: int,
        signed_until: int,
    ) -> tuple[ProposedEffect | None, str]:
        """Build the exact outbound wire effect BEFORE gate evaluation (Ruling 14 / Findings 2, 19)."""
        kind = body.action_kind
        term_cid = body.proposed_params.term_cid
        ledger_issuer = self._engine.genesis.ledger_issuer()

        registration = body.proposed_params.registration
        verdict = body.proposed_params.verdict
        if registration is not None:
            if pinned_entry is None:
                return None, "ledger"
            terms = pinned_entry.terms
            publication = lookup_publication(self._engine.genesis, terms["completion_predicate_digest"])
            if publication is None or publication.authority != self._engine.account_id:
                return None, "ledger"
            if kind is ActionKind.PUBLISH and verdict is None:
                records = publication.catalogue
            elif (
                kind is ActionKind.ATTEST
                and verdict is not None
                and publication.matches_terms(terms)
                and self._resolve_bond_payee(terms) == body.recipient_authority_id
                and (verdict == "SATISFIED" or registration == "completion.attestation")
            ):
                records = publication.consultation(terms, body.recipient_authority_id, verdict)
            else:
                return None, "ledger"
            if registration not in records:
                return None, "ledger"
            return ProposedEffect(registration, records[registration], ledger_issuer), "ledger"
        if verdict is not None:
            return None, "ledger"

        if kind is ActionKind.DISCOVER:
            payload = build_interest_env(
                topic_prefix="offer",
                coarse_scope=body.purpose,
                max_results=10,
            )["payload"]
            return ProposedEffect("route.interest", payload, body.recipient_authority_id), "border_interest"

        if kind is ActionKind.PUBLISH:
            synopsis: dict[str, Any] = {"purpose": body.purpose}
            if pinned_entry is not None and term_cid is not None:
                synopsis = {
                    "term_cid": term_cid,
                    "terms": dict(pinned_entry.terms),
                }
            topic = f"offer-{self._engine.account_id}"
            # Two offers by the same authority must remain individually addressable.
            if term_cid:
                topic = f"{topic[:82]}-{term_cid[5:29]}"
            payload = build_advert_env(
                revision=1,
                topic=topic,
                coarse_scope=body.purpose,
                availability_hint="open",
                app_synopsis=synopsis,
            )["payload"]
            return ProposedEffect("route.advert", payload, body.recipient_authority_id), "border_interest"

        if kind is ActionKind.QUOTE_OFFER:
            if pinned_entry is None or term_cid is None:
                return None, "border_quotes"
            terms = pinned_entry.terms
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
            payload = build_quote_env(
                lines=lines,
                total=total,
                amount_breakdown_digest=term_cid,
                term_cid=term_cid,
                expires_at=body.expires_at,
                asset_id=terms["asset_id"],
                exponent=int(terms["exponent"]),
            )["payload"]
            return ProposedEffect("commerce.quote", payload, body.recipient_authority_id), "border_quotes"

        if kind is ActionKind.QUOTE_ACCEPT:
            if pinned_entry is None or term_cid is None or all_in_total is None:
                return None, "border_quotes"
            terms = pinned_entry.terms
            quote_row = self._engine.store.get_quote_for_terms(term_cid)
            if (
                quote_row is not None
                and quote_row["issuer_account_id"] == body.recipient_authority_id
                and quote_row["quote_digest"] == pinned_entry.quote_digest
            ):
                quote_payload = quote_row["quote"]
            else:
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
            payload = build_acceptance_env(
                term_cid=term_cid,
                quote_payload=quote_payload,
                max_total=all_in_total,
                asset_id=terms["asset_id"],
                exponent=int(terms["exponent"]),
            )["payload"]
            return ProposedEffect("commerce.acceptance", payload, body.recipient_authority_id), "border_quotes"

        if kind is ActionKind.PAY_HOLD:
            if pinned_entry is None:
                return None, "ledger"
            return ProposedEffect("terms", dict(pinned_entry.terms), ledger_issuer), "ledger"

        if kind is ActionKind.DISPUTE_SUBMIT:
            if pinned_entry is None:
                return None, "ledger"
            return disputes.prepare(self._engine, body, pinned_entry.terms, ledger_epoch, signed_until)

        if kind is ActionKind.OBSERVE:
            if term_cid is None:
                return None, "border_consultations"
            terms = pinned_entry.terms if pinned_entry is not None else None
            slot = (
                terms["observation_slots"][0]
                if terms is not None and terms.get("observation_slots")
                else body.purpose
            )
            expected_meas = (
                terms["completion_predicate_digest"]
                if terms is not None
                else digest_text(record_digest("draft_intent", self._to_wire_draft(body)))
            )
            if terms is not None and terms["rights_dependencies"]:
                publication = lookup_publication(self._engine.genesis, terms["completion_predicate_digest"])
                payee = self._resolve_bond_payee(terms)
                if not payee or not publication or not publication.matches_terms(terms):
                    return None, "border_consultations"
                receipt = publication.consultation(terms, payee, "SATISFIED")["rights.use_receipt"]
                expected_meas = record_id("rights.use_receipt", receipt)
                try:
                    actual = self._engine.ledger.get_rights_record(expected_meas)
                except (LedgerClientError, httpx.HTTPError, OSError):
                    return None, "border_consultations"
                if actual.body != receipt or actual.account_id != publication.authority:
                    return None, "border_consultations"
            stmt = self._stored_observation_for_draft(
                body=body,
                term_cid=term_cid,
                slot=slot,
                expected_meas=expected_meas,
            )
            if stmt is None:
                stmt = validate(
                    "obs.statement",
                    {
                        "schema": "wwaa-poc/obs.statement/1",
                        "subject_ref": term_cid,
                        "role": body.purpose,
                        "kind": slot,
                        "observed_at": format_index(ledger_epoch),
                        "measurements_digest": expected_meas,
                        "previous_digest": None,
                        "observation_slot": slot,
                    },
                )
            # Ruling 19: obs.statement is addressed to the genesis ledger issuer while
            # delivered to the counterparty's border (body.recipient_authority_id).
            return ProposedEffect("obs.statement", stmt, ledger_issuer), "border_consultations"

        if kind is ActionKind.HOLD_RELEASE:
            if pinned_entry is None or term_cid is None:
                return None, "ledger"
            terms = pinned_entry.terms
            self._engine.border.find_provider_holds(term_cid)
            holds = self._engine.store.list_known_holds(term_cid=term_cid)
            # Ruling 23: only the payee releases a refundable hold before its time limit.
            # Do not draft a payer-side release, and do not fall back to the terms line.
            open_holds = [
                h
                for h in holds
                if h["state"] == "OPEN" and h.get("payee_account_id") == self._engine.account_id
            ]
            if not open_holds:
                return None, "ledger"
            target_hold = open_holds[-1]
            payload = build_hold_instruction_env(
                hold_id=target_hold["hold_id"],
                op="HOLD_RELEASE",
                amount=target_hold["principal_amount"],
                basis_digest=target_hold["release_rule_digest"],
                asset_id=terms["asset_id"],
                exponent=int(terms["exponent"]),
            )["payload"]
            return ProposedEffect("vouch.instruction", payload, ledger_issuer), "ledger"

        return None, "border_consultations"

    def evaluate_only(
        self,
        body: DraftIntentRequest,
        *,
        proposed_effect: ProposedEffect | None = None,
        app_id: str | None = None,
        exclude_reserved_op_id: str | None = None,
    ) -> tuple[GateEvaluation, str, int, tuple[SignedMandate, ...], str, AccountStateSnapshot | None]:
        """Run the pure deterministic broker gate on a pre-built ``ProposedEffect`` without mutating state."""
        wire_draft = self._to_wire_draft(body, app_id=app_id)
        op_id = operation_id_for_draft(wire_draft)
        account_state, watermark, ledger_epoch, exec_domain = self._engine.status.get_gate_context()
        mandate_chain = self._select_mandate_chain(body.action_kind, body.recipient_authority_id)
        budget_ledger = self._engine.store.load_budget_ledger(self._engine.account_id)
        if exclude_reserved_op_id is not None:
            budget_ledger = BudgetLedger(
                spent=budget_ledger.spent,
                reservations=tuple(
                    (rid, res)
                    for rid, res in budget_ledger.reservations
                    if res.operation_id != exclude_reserved_op_id
                ),
                confirmed_ids=budget_ledger.confirmed_ids,
                confirmed_term_cids=budget_ledger.confirmed_term_cids,
            )

        pinned_map: dict[str, PinnedTermsEntry] = {}
        all_in_total_str: str | None = None
        term_cid = body.proposed_params.term_cid
        if term_cid is not None:
            quote_row = self._engine.store.get_quote_for_terms(term_cid)
            verified_quote_digest = (
                str(quote_row["quote_digest"])
                if quote_row is not None and quote_row["issuer_account_id"] == body.recipient_authority_id
                else None
            )
            row = self._engine.store.get_pinned_terms(term_cid)
            if row is not None:
                src = row.get("source_account_id")
                # Enforce counterparty binding on peer-sourced terms for buyer commitments.
                counterparty_ok = (
                    src in {None, self._engine.account_id, body.recipient_authority_id}
                    or body.action_kind not in {ActionKind.QUOTE_ACCEPT, ActionKind.PAY_HOLD}
                )
                if counterparty_ok:
                    all_in_total_str = str(row["all_in_total"])
                    pinned_map[term_cid] = PinnedTermsEntry(
                        terms=row["terms"],
                        expires_at=None,
                        carry_amount=parse_amount(row["carry_total"]),
                        payee_account_id=self._resolve_bond_payee(row["terms"]),
                        quote_digest=verified_quote_digest,
                    )
            elif body.action_kind in {ActionKind.QUOTE_ACCEPT, ActionKind.ATTEST}:
                # Candidate terms from a verified advert issued by recipient_authority_id (not yet pinned).
                found = self._find_advert_terms(term_cid, issuer_account_id=body.recipient_authority_id)
                if found is not None:
                    cand_pinned, _issuer = found
                    _prevs, all_in_cand, carry_tot = compute_terms_previews(
                        cand_pinned.terms, opened_epoch=ledger_epoch
                    )
                    all_in_total_str = str(all_in_cand)
                    pinned_map[term_cid] = PinnedTermsEntry(
                        terms=cand_pinned.terms,
                        expires_at=None,
                        carry_amount=carry_tot,
                        payee_account_id=self._resolve_bond_payee(cand_pinned.terms),
                        quote_digest=verified_quote_digest,
                    )

        # Resolve mandate-level target audience (wire audience comes from proposed_effect.audience).
        target_audience = body.recipient_authority_id
        if mandate_chain:
            leaf_aud = mandate_chain[-1].body["audience"]
            if leaf_aud == "mesh":
                target_audience = f"mesh:{body.recipient_authority_id}"

        pinned_entry = pinned_map.get(term_cid) if term_cid is not None else None
        if proposed_effect is not None:
            resolved_effect: ProposedEffect | None = proposed_effect
            target_kind = "border_spine" if proposed_effect.payload_type == "access.release" else "border_consultations"
        else:
            signed_until = parse_index(body.expires_at)
            if mandate_chain:
                signed_until = min(signed_until, parse_index(mandate_chain[-1].body["expires_at"]))
            resolved_effect, target_kind = self._build_proposed_effect(
                body=body,
                pinned_entry=pinned_entry,
                all_in_total=all_in_total_str,
                ledger_epoch=ledger_epoch,
                signed_until=signed_until,
            )

        # Whoever admits a fault of its own needs the owner's word once the cost passes the limit.
        owner_word: dict[str, Any] = {}
        if (
            resolved_effect is not None
            and account_state is not None
            and admitted_fault_cost(
                resolved_effect.payload_type, resolved_effect.payload, self._engine.account_id
            ) is not None
        ):
            owner_word = self._engine.approvals.owner_word_on_fault(
                resolved_effect.payload, operation_id=op_id
            )
            prior = disputes.received(self._engine, dict(resolved_effect.payload))
            if prior is not None:
                owner_word["counterparty_expires_at"] = int(prior["ctx"]["validity_and_fence"]["expires_at"])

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
            ledger_issuer=self._engine.genesis.ledger_issuer(),
            **owner_word,
        )
        gate_eval = gate_evaluate(wire_draft, snapshot, proposed_effect=resolved_effect)
        return gate_eval, op_id, ledger_epoch, mandate_chain, target_kind, account_state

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
        raw_pid = raw_draft.get("proposal_id")
        if isinstance(raw_pid, str) and len(raw_pid) <= 128 and _ID_RE.fullmatch(raw_pid) is not None:
            proposal_id = raw_pid
        else:
            proposal_id = f"untyped-{op_id[:16]}"
        raw_action = raw_draft.get("action_kind")
        try:
            action_kind = ActionKind(raw_action)
        except ValueError:
            action_kind = ActionKind.TRANSFER

        intent_digest = digest_text(digest(tag_for("action_intent"), dumps(raw_draft)))
        term_cid: str | None = None
        pp = raw_draft.get("proposed_params")
        if isinstance(pp, dict):
            raw_tc = pp.get("term_cid")
            if isinstance(raw_tc, str) and _DIGEST_RE.fullmatch(raw_tc) is not None:
                term_cid = raw_tc

        # Validate response model BEFORE persisting anything so malformed fields can never poison the store.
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
        self._engine.store.save_idempotency(
            "submit_draft", idempotency_key, body_digest, 200, resp.model_dump(mode="json")
        )
        return resp

    def _release_budget_reservation(self, reservation_record: dict[str, Any] | None) -> None:
        """Release a single budget reservation idempotently when signing or ledger execution fails."""
        if not reservation_record or not reservation_record.get("reservation_id"):
            return
        with self._engine.store.write_tx():
            budget_ledger = self._engine.store.load_budget_ledger(self._engine.account_id)
            try:
                updated = budget_release(budget_ledger, str(reservation_record["reservation_id"]))
                self._engine.store.save_budget_ledger(updated)
            except BudgetError:
                pass

    def _settle_fault_reservation(self, op: dict[str, Any], fault_cost: str | None) -> None:
        """The ledger has booked an admitted fault: what it did cost is spent, the rest is free again.

        An answer without a cost counts the whole reservation as spent. A second
        call changes nothing, because a reservation is confirmed only once.
        """
        info = op.get("budget_reservation")
        if op["action_kind"] != ActionKind.DISPUTE_SUBMIT.value or not info:
            return
        with self._engine.store.write_tx():
            try:
                self._engine.store.save_budget_ledger(budget_confirm(
                    self._engine.store.load_budget_ledger(self._engine.account_id),
                    str(info["reservation_id"]),
                    settled_amount=None if fault_cost is None else parse_amount(fault_cost),
                ))
            except BudgetError:
                pass
        op["exposure"] = []

    def _must_look_again(self, body: DraftIntentRequest, op_id: str, gate_eval: GateEvaluation) -> bool:
        """Say whether this draft already has its answer, or another statement has arrived."""
        return self._finished_meanwhile(body, op_id) or (
            body.action_kind is ActionKind.OBSERVE
            and self._another_statement_arrived(body, body.proposed_params.term_cid, gate_eval)
        )

    def _finished_meanwhile(self, body: DraftIntentRequest, op_id: str) -> bool:
        """Say whether a poll, the export or another request has finished this draft.

        For an observation signed bytes are enough: nobody may sign a second statement.
        """
        stored = self._engine.store.get_operation(op_id)
        return stored is not None and (
            stored["stage"] in _RESOLVED_STAGES
            or (body.action_kind is ActionKind.OBSERVE and stored["dispatched_envelope"] is not None)
        )

    def _changed_since(self, op_id: str, seen: Mapping[str, Any] | None) -> bool:
        """Say whether the stored operation is no longer the one that this request relies on.

        The same draft can come again while this request is at work. The gate may then ask the owner,
        or reserve under another mandate, and the stage alone does not show that.
        """
        stored = self._engine.store.get_operation(op_id)
        if stored is None or seen is None:
            return stored is not seen
        return any(stored[name] != seen[name] for name in ("stage", "decision", "budget_reservation"))

    def ended_operation(self, op_id: str) -> dict[str, Any] | None:
        """Return the stored operation if it has its final answer. Nothing may be sent for it any more."""
        stored = self._engine.store.get_operation(op_id)
        return stored if stored is not None and stored["stage"] in _RESOLVED_STAGES else None

    def end_unsent_operations(self, ledger_epoch: int, *, every: ReasonCode | None = None) -> None:
        """End the operations that were stored and never signed, and give back what they reserved.

        A stop leaves them behind, and the app may never send the same draft again. A poll ends
        those whose draft the gate would refuse as expired. ``every`` ends all of them, for that
        reason. An operation with signed bytes is never ended here: somebody may have received them.
        """
        store = self._engine.store
        for op in store.reserved_operations_without_envelope():
            expires_at = op["draft_expires_at"]
            if every is None and (expires_at is None or ledger_epoch < expires_at):
                continue
            with store.write_tx():
                # A request that is still at work may have signed it since the list was read.
                row = store.get_operation(op["operation_id"])
                if row is None or row["stage"] != Stage.RESERVED.value or row["dispatched_envelope"] is not None:
                    continue
                self.save_outcome(
                    row, OpEvent.DENY, epoch=ledger_epoch, from_stage=Stage.RESERVED,
                    reasons=(every or ReasonCode.MANDATE_EXPIRED,), flow_log=True,
                )

    def _sign_and_save_dispatched(
        self,
        *,
        body: DraftIntentRequest,
        op_id: str,
        op_state: Operation,
        op_record: dict[str, Any],
        gate_eval: GateEvaluation,
        account_state: AccountStateSnapshot | None,
        reservation_record: dict[str, Any] | None,
        intent_digest: str,
        ledger_epoch: int,
        idempotency_key: str,
        body_digest: str,
    ) -> dict[str, Any] | DraftDecisionResponse | None:
        """Look once more, sign once, and save the envelope together with an own statement.

        Returns the signed envelope, the answer after a refusal by the signer, or None if the
        gate has to look again.
        """
        term_cid = body.proposed_params.term_cid
        # The last look before the signature, also for an operation that was stored before a stop.
        # What arrives later meets a signed statement, and a second one must not be signed.
        if self._must_look_again(body, op_id, gate_eval):
            return None

        # Call the isolated delegate signer ONCE with the exact unchanged GateEvaluation (Ruling 14).
        sign_res = self._engine.signer.sign_gated_send(
            gate_eval,
            account_id=self._engine.account_id,
            public_keys=account_state.keys if account_state is not None else None,
        )
        if not sign_res.ok or sign_res.signature is None or sign_res.key_id is None:
            self._engine.store.increment_counter("signer_refuse_count")
            fail_code = sign_res.code or ReasonCode.VERIFICATION_UNAVAILABLE
            # Release the budget reservation ONCE on signer refusal (Finding #15), and with it the
            # operation: a resumed operation would otherwise go ahead without a reservation.
            with self._engine.store.write_tx():
                if self._changed_since(op_id, op_record):
                    # What this request had reserved is no longer its own to give back.
                    return None
                self._release_budget_reservation(reservation_record)
                op_state = self._advance(op_state, OpEvent.DENY, ledger_epoch)
                self._record_and_return_signer_refusal(
                    op_id=op_id,
                    body=body,
                    fail_code=fail_code,
                    stage=op_state.stage,
                    intent_digest=intent_digest,
                    ledger_epoch=ledger_epoch,
                )
            resp = DraftDecisionResponse(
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
            self._engine.store.save_idempotency(
                "submit_draft", idempotency_key, body_digest, 200, resp.model_dump(mode="json")
            )
            return resp

        signed_env = validate(
            "wwap.envelope",
            {
                "schema": "wwaa-poc/wwap.envelope/1",
                "v": 1,
                "type": gate_eval.effect_payload_type,
                "payload": dict(gate_eval.effect_payload),
                "att": [
                    {
                        "schema": "wwaa-poc/signature.block/1",
                        "alg": gate_eval.signed_context["suite_id"],
                        "key_id": sign_res.key_id,
                        "sig": sign_res.signature.hex(),
                        "ctx": dict(gate_eval.signed_context),
                    }
                ],
            },
        )

        # Boundary rule 10 + Finding #14: record allow_count == signer_accept_count and persist
        # DISPATCHED + signed_env BEFORE calling the network/target!
        # A stop before this transaction is safe: the signature was only in the memory of this process,
        # nobody else has it, and the next round may sign another statement (Ruling 19).
        try:
            with self._engine.store.write_tx():
                # While the signer worked, a poll or the export may have ended this operation, and the same
                # draft in another request may have signed it or changed what it rests on. Then the
                # signature of this request goes nowhere.
                if self._changed_since(op_id, op_record):
                    raise _LookAgainError
                self._engine.store.increment_counter("allow_count")
                self._engine.store.increment_counter("signer_accept_count")
                op_state = self._advance(op_state, OpEvent.DISPATCH, ledger_epoch)
                op_record["stage"] = Stage.DISPATCHED.value
                op_record["signer_invoked"] = True
                op_record["dispatched_envelope"] = signed_env
                self._engine.store.save_operation(op_record)
                # Ruling 19: after a stop the node must know every statement that it has signed.
                if (
                    body.action_kind is ActionKind.OBSERVE
                    and term_cid is not None
                    and not self._store_local_observation(
                        term_cid=term_cid, signed_env=signed_env, ledger_epoch=ledger_epoch
                    )
                ):
                    if self._another_statement_arrived(body, term_cid, gate_eval):
                        raise _LookAgainError
                    # The next round would sign the same again, so there is none.
                    raise ApiProblemError.from_api_error(
                        ApiErrorCode.REVISION_CONFLICT,
                        "another statement about this observation stands. Nothing was sent.",
                        reason_codes=(ReasonCode.EVIDENCE_EQUIVOCATED,), operation_id=op_id,
                    )
        except _LookAgainError:
            return None
        return signed_env

    def _draft_response_from_op(self, op: dict[str, Any]) -> DraftDecisionResponse:
        return DraftDecisionResponse(
            operation_id=op["operation_id"],
            original_operation_id=op["original_operation_id"],
            proposal_id=op["proposal_id"],
            decision=Decision(op["decision"]),
            sub_state=None if op["sub_state"] is None else SubState(op["sub_state"]),
            reason_codes=[ReasonCode(r) for r in op["reason_codes"]],
            stage=Stage(op["stage"]),
            action_intent_digest=op["action_intent_digest"],
            term_cid=op["term_cid"],
            approval=op["approval"],
            signer_invoked=bool(op["signer_invoked"]),
            bom_revision_digest=op["bom_revision_digest"],
            next_poll_ms=500 if op["stage"] == Stage.UNKNOWN.value else None,
        )

    def _pin_accepted_peer_terms(
        self,
        *,
        term_cid: str,
        counterparty_account_id: str,
        ledger_epoch: int,
    ) -> None:
        """Pin peer-advertised terms ONLY after this owner's ``QUOTE_ACCEPT`` is confirmed (Finding #11)."""
        if self._engine.store.get_pinned_terms(term_cid) is not None:
            return
        found = self._find_advert_terms(term_cid, issuer_account_id=counterparty_account_id)
        if found is None:
            return
        pinned, issuer = found
        previews, all_in_total, carry_total = compute_terms_previews(
            pinned.terms, opened_epoch=ledger_epoch
        )
        self._engine.store.save_pinned_terms(
            term_cid=pinned.term_cid,
            terms=pinned.terms,
            protocol_view=pinned.protocol_view,
            all_in_total=str(all_in_total),
            carry_total=str(carry_total),
            hold_previews=previews,
            signed=True,
            source_account_id=issuer,
            epoch=ledger_epoch,
        )

    def submit_draft(
        self,
        caller: CallerAuth,
        body: DraftIntentRequest,
        *,
        idempotency_key: str,
    ) -> DraftDecisionResponse:
        """Evaluate an unsigned draft; persist before signing; dispatch through the signer ONLY on ``ALLOW``."""
        body_digest = digest_text(digest(tag_for("draft_intent"), dumps(body.model_dump(mode="json"))))
        cached = self._engine.check_idempotency("submit_draft", idempotency_key, body_digest)
        if cached is not None:
            return DraftDecisionResponse.model_validate(cached)

        wire_draft = self._to_wire_draft(body, app_id=caller.app_id)
        op_state = begin_operation(wire_draft)
        op_id = op_state.operation_id
        term_cid = body.proposed_params.term_cid

        # One draft, one operation (Ruling 15 / Findings #13, #14): check existing op BEFORE gate/reserve/sign!
        existing_op = self._engine.store.get_operation(op_id)
        if existing_op is not None:
            existing_stage = existing_op["stage"]
            if existing_stage in {
                Stage.CONFIRMED.value,
                Stage.SETTLED.value,
                Stage.DENIED.value,
                Stage.UNKNOWN.value,
            }:
                resp = self._draft_response_from_op(existing_op)
                self._engine.store.save_idempotency(
                    "submit_draft",
                    idempotency_key,
                    body_digest,
                    200 if existing_stage in {Stage.CONFIRMED.value, Stage.SETTLED.value, Stage.DENIED.value} else 202,
                    resp.model_dump(mode="json"),
                )
                return resp
            if existing_stage == Stage.DISPATCHED.value and existing_op.get("dispatched_envelope") is not None:
                # A duplicate draft is a status request; only redeliver may send the stored bytes again.
                return self._resume_dispatched_operation(
                    op_record=existing_op,
                    idempotency_key=idempotency_key,
                    body_digest=body_digest,
                )

        resuming_reserved = (
            existing_op is not None
            and existing_op["stage"] == Stage.RESERVED.value
            and existing_op.get("dispatched_envelope") is None
        )

        # When resuming a RESERVED op after a pre-sign crash, evaluate against a budget snapshot
        # excluding this op's own persisted reservation, and NEVER reserve a second time.
        gate_eval, eval_op_id, ledger_epoch, mandate_chain, target_kind, account_state = self.evaluate_only(
            body,
            app_id=caller.app_id,
            exclude_reserved_op_id=op_id if resuming_reserved else None,
        )
        assert eval_op_id == op_id

        intent_digest = gate_eval.decision_record["action_intent_digest"]

        # DENY or INDETERMINATE: stop immediately; NEVER contact the isolated signer!
        if gate_eval.decision is not Decision.ALLOW:
            if resuming_reserved and existing_op is not None:
                if gate_eval.decision is not Decision.DENY and gate_eval.approval_intent is None:
                    # Preserve existing RESERVED row if status became temporarily unavailable.
                    resp = self._draft_response_from_op(self.ended_operation(op_id) or existing_op)
                    return resp
                op_state = Operation(operation_id=op_id, stage=Stage.RESERVED)
            handoff = None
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
            with self._engine.store.write_tx():
                stored = self._engine.store.get_operation(op_id)
                if stored is not None and self._changed_since(op_id, existing_op):
                    # A poll, the export or the same draft in another request was faster. Its answer
                    # stands, and what it has reserved is not for this request to give back.
                    return self._draft_response_from_op(stored)
                if gate_eval.approval_intent is not None:
                    # Not earlier: a request that comes too late must not ask the owner or withdraw a question.
                    assert account_state is not None
                    handoff = self._engine.approvals.ask_about_fault(
                        gate_eval,
                        operation_id=op_id,
                        policy_epoch=account_state.policy_state["policy_epoch"],
                        ledger_epoch=ledger_epoch,
                    )
                    op_record["approval"] = handoff.model_dump(mode="json")
                if gate_eval.decision is Decision.DENY:
                    op_state = self._advance(op_state, OpEvent.DENY, ledger_epoch)
                    op_record["stage"] = op_state.stage.value
                if resuming_reserved and existing_op is not None:
                    # Nothing was signed, so nothing can be on its way: the reservation ends here.
                    self._release_budget_reservation(existing_op["budget_reservation"])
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
                approval=handoff,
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

        # ALLOW path (Ruling 14: nothing between gate and signer builds, changes, or re-encodes bytes).
        assert gate_eval.signed_context is not None
        assert gate_eval.signed_context_bytes is not None
        assert gate_eval.effect_payload_type is not None
        assert gate_eval.effect_payload is not None
        assert gate_eval.action_intent is not None
        assert gate_eval.authorization is not None
        assert gate_eval.dispatch_envelope is None
        assert mandate_chain
        leaf_mandate = mandate_chain[-1].body

        # Check target route BEFORE reserving or signing (Finding #18).
        if target_kind != "ledger" and self._engine.peer_client_for(body.recipient_authority_id) is None:
            if resuming_reserved and existing_op is not None:
                # The stored operation cannot go back to DRAFT. It waits for the route, or for its end.
                return self._draft_response_from_op(self.ended_operation(op_id) or existing_op)
            refused_record = {
                "operation_id": op_id,
                "original_operation_id": op_id,
                "proposal_id": body.proposal_id,
                "action_kind": body.action_kind.value,
                "decision": Decision.INDETERMINATE.value,
                "sub_state": SubState.PENDING.value,
                "reason_codes": [ReasonCode.VERIFICATION_UNAVAILABLE.value],
                "stage": Stage.DRAFT.value,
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
                "target_kind": target_kind,
                "target_endpoint": body.recipient_authority_id,
                "recorded_epoch": ledger_epoch,
            }
            with self._engine.store.write_tx():
                stored = self._engine.store.get_operation(op_id)
                if stored is not None and self._changed_since(op_id, existing_op):
                    return self._draft_response_from_op(stored)
                op_state = self._advance(op_state, OpEvent.DENY, ledger_epoch)
                self._engine.store.save_operation(refused_record)
            self._engine.store.append_flow_log(
                operation_id=op_id,
                proposal_id=body.proposal_id,
                action_kind=body.action_kind.value,
                decision=Decision.INDETERMINATE.value,
                sub_state=SubState.PENDING.value,
                reason_codes=[ReasonCode.VERIFICATION_UNAVAILABLE.value],
                stage=Stage.DRAFT.value,
                action_intent_digest=intent_digest,
                term_cid=term_cid,
                signer_invoked=False,
                epoch=ledger_epoch,
            )
            resp = DraftDecisionResponse(
                operation_id=op_id,
                original_operation_id=op_id,
                proposal_id=body.proposal_id,
                decision=Decision.INDETERMINATE,
                sub_state=SubState.PENDING,
                reason_codes=[ReasonCode.VERIFICATION_UNAVAILABLE],
                stage=Stage.DRAFT,
                action_intent_digest=intent_digest,
                term_cid=term_cid,
                approval=None,
                signer_invoked=False,
                bom_revision_digest=None,
                next_poll_ms=500,
            )
            self._engine.store.save_idempotency(
                "submit_draft", idempotency_key, body_digest, 202, resp.model_dump(mode="json")
            )
            return resp

        # Written down BEFORE signing (Ruling 15 / Finding #14): persist RESERVED + budget reservation first!
        reservation_record: dict[str, Any] | None = None
        exposure: list[dict[str, Any]] = []
        res = gate_eval.budget_reservation
        if res is not None:
            reservation_record = {
                "reservation_id": res.reservation_id,
                "budget_authority_id": res.key.budget_authority_id,
                "asset_id": res.key.asset_id,
                "amount": str(res.amount),
                "fee_amount": str(res.fee_amount),
                "term_cid": res.term_cid,
            }
            exposure = [
                {
                    "asset_id": res.key.asset_id,
                    "exponent": FIXTURE_ASSET_EXPONENT,
                    "amount": str(res.amount),
                }
            ]
        if (
            resuming_reserved and existing_op is not None
            and existing_op["decision"] == Decision.ALLOW.value
            and existing_op["budget_reservation"] == reservation_record
        ):
            op_state = Operation(operation_id=op_id, stage=Stage.RESERVED)
            # The signer writes the digest of this evaluation into its log, not that of the first one,
            # and what it signs is not valid before this epoch.
            op_record = {**existing_op, "action_intent_digest": intent_digest, "recorded_epoch": ledger_epoch}
        else:
            try:
                # One transaction: a crash leaves the reservation and the operation, or neither.
                with self._engine.store.write_tx():
                    # Look before the operation is stored: another request, a poll or the export may
                    # have been faster, and an operation that has ended gets no new reservation.
                    if self._changed_since(op_id, existing_op) or self._must_look_again(body, op_id, gate_eval):
                        raise _LookAgainError
                    if resuming_reserved and existing_op is not None:
                        # The basis has changed since the crash, for example by a new mandate.
                        op_state = Operation(operation_id=op_id, stage=Stage.RESERVED)
                        self._release_budget_reservation(existing_op["budget_reservation"])
                    else:
                        op_state = self._advance(op_state, OpEvent.QUALIFY, ledger_epoch)
                        op_state = self._advance(op_state, OpEvent.RESERVE, ledger_epoch)
                    handoff = self._engine.approvals.approval_in_use(gate_eval, operation_id=op_id)
                    if res is not None:
                        limits = asset_limits_map(leaf_mandate["per_asset_limits"]) or {}
                        cap = limits[res.key.asset_id]
                        budget_ledger = self._engine.store.load_budget_ledger(self._engine.account_id)
                        updated_budget = budget_reserve(budget_ledger, res, cap)
                        self._engine.store.save_budget_ledger(updated_budget)
                    op_record = {
                        "operation_id": op_id,
                        "original_operation_id": op_id,
                        "proposal_id": body.proposal_id,
                        "action_kind": body.action_kind.value,
                        "decision": Decision.ALLOW.value,
                        "sub_state": None,
                        "reason_codes": [],
                        "stage": Stage.RESERVED.value,
                        "action_intent_digest": intent_digest,
                        "term_cid": term_cid,
                        "exposure": exposure,
                        "receipts": [],
                        "approval": None if handoff is None else handoff.model_dump(mode="json"),
                        "signer_invoked": False,
                        "reconciled": False,
                        "bom_revision_digest": None,
                        "budget_reservation": reservation_record,
                        "dispatched_envelope": None,
                        "target_kind": target_kind,
                        "target_endpoint": body.recipient_authority_id,
                        "draft_expires_at": parse_index(body.expires_at),
                        "recorded_epoch": ledger_epoch,
                    }
                    self._engine.store.save_operation(op_record)
            except _LookAgainError:
                # The next round takes that statement, or returns the answer that the draft has meanwhile.
                return self.submit_draft(caller, body, idempotency_key=idempotency_key)
            except (BudgetError, DecisionError):
                # Something else has used the limit since the gate looked. Let the gate look again.
                stored = self._engine.store.get_operation(op_id)
                if stored is not None and stored["stage"] not in {Stage.DRAFT.value, *_RESOLVED_STAGES}:
                    raise
                return self.submit_draft(caller, body, idempotency_key=idempotency_key)

        # The next round starts after the lock is free again.
        with self._observe_lock if body.action_kind is ActionKind.OBSERVE else nullcontext():
            signed_or_refusal = self._sign_and_save_dispatched(
                body=body,
                op_id=op_id,
                op_state=op_state,
                op_record=op_record,
                gate_eval=gate_eval,
                account_state=account_state,
                reservation_record=reservation_record,
                intent_digest=intent_digest,
                ledger_epoch=ledger_epoch,
                idempotency_key=idempotency_key,
                body_digest=body_digest,
            )
        if signed_or_refusal is None:
            return self.submit_draft(caller, body, idempotency_key=idempotency_key)
        if isinstance(signed_or_refusal, DraftDecisionResponse):
            return signed_or_refusal
        signed_env = signed_or_refusal

        # Ruling 19 ("One body per coordinate"): record our own observation block immediately
        # upon storing the signed envelope so the payee can complete the pair and settle
        # without waiting for the payer's border acknowledgement.
        if body.action_kind is ActionKind.OBSERVE and term_cid is not None:
            self._record_local_observation(
                term_cid=term_cid,
                signed_env=signed_env,
                ledger_epoch=ledger_epoch,
            )

        return self._dispatch_and_finalize(
            op_record=op_record,
            body=body,
            signed_env=signed_env,
            target_kind=target_kind,
            mandate_id=leaf_mandate["mandate_id"],
            ledger_epoch=ledger_epoch,
            idempotency_key=idempotency_key,
            body_digest=body_digest,
        )

    def _resume_dispatched_operation(
        self,
        *,
        op_record: dict[str, Any],
        idempotency_key: str,
        body_digest: str,
    ) -> DraftDecisionResponse:
        """Park an interrupted dispatch as ``UNKNOWN`` without signing or sending again."""
        self.save_outcome(
            op_record,
            OpEvent.LOSE_ACK,
            epoch=int(op_record["recorded_epoch"]),
            from_stage=Stage.DISPATCHED,
            flow_log=True,
        )
        resp = self._draft_response_from_op(op_record)
        self._engine.store.save_idempotency(
            "submit_draft",
            idempotency_key,
            body_digest,
            202,
            resp.model_dump(mode="json"),
        )
        return resp

    def _dispatch_and_finalize(
        self,
        *,
        op_record: dict[str, Any],
        body: DraftIntentRequest,
        signed_env: dict[str, Any],
        target_kind: str,
        mandate_id: str,
        ledger_epoch: int,
        idempotency_key: str,
        body_digest: str,
    ) -> DraftDecisionResponse:
        op_id = op_record["operation_id"]
        term_cid = body.proposed_params.term_cid
        intent_digest = op_record["action_intent_digest"]

        receipts: list[dict[str, Any]] = []
        bom_digest: str | None = None
        reasons: list[ReasonCode] = []
        event = OpEvent.LOSE_ACK

        drop_ack = self._engine.store.get_meta("drop_ack_once", "0") == "1"
        if drop_ack:
            self._engine.store.set_meta("drop_ack_once", "0")

        dispatch_error = False
        dispatch_result: Any = None
        try:
            dispatch_result = self._dispatch_signed_envelope(
                body=body,
                op_id=op_id,
                signed_env=signed_env,
                target_kind=target_kind,
                ledger_epoch=ledger_epoch,
            )
        except (httpx.HTTPError, LedgerClientError, ServiceClientError, OSError, TimeoutError, ValueError) as exc:
            logging.getLogger(__name__).warning("dispatch has no readable answer for %s: %s", op_id, exc)
            dispatch_error = True

        # Recording the holds signs a note in the node's memory, so it comes before the outcome.
        # A poll can settle the payment after the holds commit and before this one.
        if not (drop_ack or dispatch_error) and target_kind == "ledger":
            ledger_status = None if dispatch_result is None else getattr(dispatch_result, "status", None)
            if ledger_status == "FINAL":
                event = OpEvent.CONFIRM
                receipts = self._extract_ledger_receipts(dispatch_result)
                self._settle_fault_reservation(op_record, dispatch_result.fault_cost)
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
                        mandate_id=mandate_id,
                        epoch=ledger_epoch,
                    )
            elif ledger_status == "REJECTED":
                event = OpEvent.DENY
                reasons = (
                    list(dispatch_result.reason_codes)
                    if getattr(dispatch_result, "reason_codes", None)
                    else [ReasonCode.EFFECT_UNKNOWN]
                )
            # ACCEPTED, or no status, has no clear answer yet (Findings #3, #17).
        elif not (drop_ack or dispatch_error):
            accepted = dispatch_result is not None and bool(getattr(dispatch_result, "accepted", False))
            if accepted:
                event = OpEvent.CONFIRM
                if body.action_kind is ActionKind.QUOTE_ACCEPT and term_cid is not None:
                    self._pin_accepted_peer_terms(
                        term_cid=term_cid,
                        counterparty_account_id=body.recipient_authority_id,
                        ledger_epoch=ledger_epoch,
                    )
        self.save_outcome(
            op_record,
            event,
            epoch=ledger_epoch,
            from_stage=Stage.DISPATCHED,
            reasons=reasons,
            receipts=receipts,
            bom_digest=bom_digest,
            flow_log=True,
        )
        saved_stage = Stage(op_record["stage"])
        resp = DraftDecisionResponse(
            operation_id=op_id,
            original_operation_id=op_id,
            proposal_id=body.proposal_id,
            decision=Decision(op_record["decision"]),
            sub_state=None if op_record["sub_state"] is None else SubState(op_record["sub_state"]),
            reason_codes=[ReasonCode(r) for r in op_record["reason_codes"]],
            stage=saved_stage,
            action_intent_digest=intent_digest,
            term_cid=term_cid,
            approval=None,
            signer_invoked=True,
            bom_revision_digest=op_record.get("bom_revision_digest"),
            next_poll_ms=500 if saved_stage is Stage.UNKNOWN else None,
        )
        self._engine.store.save_idempotency(
            "submit_draft",
            idempotency_key,
            body_digest,
            200 if saved_stage in {Stage.CONFIRMED, Stage.SETTLED, Stage.DENIED} else 202,
            resp.model_dump(mode="json"),
        )
        return resp

    def _run_peer_post_confirm_hooks(self, op: dict[str, Any], ledger_epoch: int) -> None:
        """Pin terms or record an observation while the peer operation is still open.

        The hooks reach the network, so they run before the outcome is saved.
        A stop here leaves the stored stage unchanged.
        """
        term_cid = op.get("term_cid")
        signed_env = op.get("dispatched_envelope")
        if op["action_kind"] == ActionKind.QUOTE_ACCEPT.value and term_cid and op.get("target_endpoint"):
            self._pin_accepted_peer_terms(
                term_cid=str(term_cid),
                counterparty_account_id=str(op["target_endpoint"]),
                ledger_epoch=ledger_epoch,
            )
        elif op["action_kind"] == ActionKind.OBSERVE.value and term_cid and isinstance(signed_env, dict):
            self._record_local_observation(
                term_cid=str(term_cid),
                signed_env=signed_env,
                ledger_epoch=ledger_epoch,
            )

    def _policy_epoch_for_op(self, op: dict[str, Any]) -> str:
        signed_env = op.get("dispatched_envelope")
        if isinstance(signed_env, dict) and signed_env.get("att"):
            return str(signed_env["att"][0]["ctx"]["policy_epoch"])
        return self._engine.store.get_meta("policy_epoch", "1")

    @staticmethod
    def _ledger_receipt_view(receipt: Mapping[str, Any], checkpoint_seq: str | None) -> dict[str, Any]:
        return {
            "receipt_digest": digest_text(record_digest("vouch.receipt", receipt)),
            "accepted_contract_digest": receipt["accepted_contract_digest"],
            "allocation_digest": receipt["allocation_digest"],
            "status": receipt["status"],
            "finality_basis": receipt["finality_basis"],
            "checkpoint_seq": checkpoint_seq,
        }

    def save_outcome(
        self, op: dict[str, Any], event: OpEvent, *, epoch: int, from_stage: Stage,
        reasons: Sequence[ReasonCode] = (), receipts: Sequence[Mapping[str, Any]] = (),
        bom_digest: str | None = None, reconciled: bool = False, flow_log: bool = False,
    ) -> None:
        """Commit one outcome, or leave the stored row unchanged.

        The row is read again inside the transaction. ``op`` becomes that row:
        a poll may have changed other fields since the caller looked.
        """
        if event is OpEvent.CONFIRM:
            stage, decision, sub_state = Stage.CONFIRMED.value, Decision.ALLOW.value, None
            reason_codes: list[str] = []
        elif event is OpEvent.DENY:
            stage, decision, sub_state = Stage.DENIED.value, Decision.DENY.value, None
            reason_codes = [code.value for code in reasons] or [ReasonCode.EFFECT_UNKNOWN.value]
        else:
            stage, decision = Stage.UNKNOWN.value, Decision.INDETERMINATE.value
            sub_state, reason_codes = SubState.PENDING.value, [ReasonCode.EFFECT_UNKNOWN.value]
        store = self._engine.store
        with store.write_tx():
            row = store.get_operation(op["operation_id"])
            assert row is not None, "an outcome belongs to a stored operation"
            # Confirm of a settled payment adds what the poll does not have.
            # Any other resolved stage, or a row already at this stage, is left alone.
            faster = row["stage"] == Stage.SETTLED.value and event is OpEvent.CONFIRM
            closed = row["stage"] in _RESOLVED_STAGES or row["stage"] == stage
            if faster:
                kept = list(row.get("receipts") or [])
                known = {item.get("receipt_digest") for item in kept if isinstance(item, dict)}
                for item in receipts:
                    digest = item.get("receipt_digest")
                    if digest is not None and digest in known:
                        continue
                    kept.append(dict(item))
                    if digest is not None:
                        known.add(digest)
                row["receipts"] = kept
                # receipt.final may have named the record that the row already holds.
                if bom_digest is not None and not row.get("bom_revision_digest"):
                    row["bom_revision_digest"] = bom_digest
                # A poll of an earlier version left the decision open.
                row["decision"] = Decision.ALLOW.value
                row["sub_state"] = None
                row["reason_codes"] = []
                if reconciled:
                    row["reconciled"] = True
                store.save_operation(row)
            elif not closed:
                row["stage"] = stage
                row["decision"] = decision
                row["sub_state"] = sub_state
                # A finding against the owner outlives the outcome.
                findings = [code for code in row["reason_codes"] if ReasonCode(code) in FINDING_REASONS]
                row["reason_codes"] = [*reason_codes, *findings]
                if receipts:
                    row["receipts"] = [dict(item) for item in receipts]
                if bom_digest is not None:
                    row["bom_revision_digest"] = bom_digest
                if reconciled:
                    row["reconciled"] = True
                if event is OpEvent.DENY:
                    self._release_budget_reservation(row.get("budget_reservation"))
                    row["budget_reservation"] = None
                    row["exposure"] = []
                elif event is OpEvent.CONFIRM and row["action_kind"] == ActionKind.DISPUTE_SUBMIT.value:
                    row["exposure"] = []
                store.save_operation(row)
                store.append_operation_history(
                    operation_id=row["operation_id"],
                    from_stage=from_stage.value,
                    to_stage=stage,
                    event_name=event.value,
                    epoch=epoch,
                )
            if flow_log and (faster or not closed):
                # The trace that the gate let the payment pass, including when the poll won.
                store.append_flow_log(
                    operation_id=row["operation_id"],
                    proposal_id=row["proposal_id"],
                    action_kind=row["action_kind"],
                    decision=row["decision"],
                    sub_state=row.get("sub_state"),
                    reason_codes=list(row.get("reason_codes") or []),
                    stage=row["stage"],
                    action_intent_digest=row.get("action_intent_digest"),
                    term_cid=row.get("term_cid"),
                    signer_invoked=bool(row.get("signer_invoked")),
                    epoch=epoch,
                )
            if not faster and not closed:
                payload: dict[str, Any] = {
                    "operation_id": row["operation_id"],
                    "action_kind": row["action_kind"],
                    "stage": row["stage"],
                    "decision": row["decision"],
                }
                if reconciled:
                    payload["reconciled"] = True
                self._engine.emit_event(
                    kind="operation.updated",
                    operation_id=row["operation_id"],
                    term_cid=row.get("term_cid"),
                    verification={
                        "verified": True,
                        "sender_authority_id": self._engine.account_id,
                        "policy_epoch": self._policy_epoch_for_op(row),
                        "checkpoint_seq": None,
                    },
                    payload=payload,
                )
            op.clear()
            op.update(row)

    def _apply_ledger_reconcile_final(
        self,
        op: dict[str, Any],
        *,
        receipt_dict: dict[str, Any] | None,
        checkpoint_seq: str | None,
        fault_cost: str | None,
        ledger_epoch: int,
        from_stage: Stage = Stage.UNKNOWN,
    ) -> None:
        op_id = op["operation_id"]
        self._settle_fault_reservation(op, fault_cost)
        receipts: list[dict[str, Any]] = []
        if isinstance(receipt_dict, dict):
            receipts = [self._ledger_receipt_view(receipt_dict, checkpoint_seq)]
        # Recording the holds signs a note in the node's memory, so it comes before
        # the stage commit. A poll may settle the payment in that window.
        # A carried payment already has the verified frozen ledger row. A
        # status lookup must not reopen it or move its original carry anchor.
        bom: str | None = None
        if (op["action_kind"] == ActionKind.PAY_HOLD.value and op.get("term_cid")
                and op_id != self._engine.store.get_meta("transferred_operation")):
            self._record_payer_holds_for_terms(
                term_cid=op["term_cid"],
                payee_account_id=str(op.get("target_endpoint") or ""),
                operation_id=op_id,
                ledger_epoch=ledger_epoch,
            )
            mandates = self._engine.store.list_mandates(active_only=True)
            mandate_id = mandates[-1]["mandate_id"] if mandates else "mandate-unknown"
            bom = self._build_spending_bom(
                op_id=op_id,
                term_cid=op["term_cid"],
                mandate_id=mandate_id,
                epoch=ledger_epoch,
            )
        self.save_outcome(
            op, OpEvent.CONFIRM, epoch=ledger_epoch, from_stage=from_stage,
            receipts=receipts, bom_digest=bom, reconciled=True,
        )

    def _apply_ledger_reconcile_rejected(
        self,
        op: dict[str, Any],
        *,
        reasons: list[ReasonCode],
        ledger_epoch: int,
        from_stage: Stage = Stage.UNKNOWN,
    ) -> None:
        self.save_outcome(
            op, OpEvent.DENY, epoch=ledger_epoch, from_stage=from_stage,
            reasons=reasons, reconciled=True,
        )

    def reconcile_operation(
        self,
        caller: CallerAuth,
        operation_id: str,
        body: ReconcileRequest,
        *,
        idempotency_key: str,
    ) -> OperationResponse:
        """Ask the ledger or the peer for the recorded outcome of an ``UNKNOWN`` operation.

        This is a status query. It signs no request and sends none again. A
        payment that a poll has settled gets the evidence it still lacks,
        unless this node took it over from another one.
        """
        body_digest = digest_text(
            digest(tag_for("draft_intent"), dumps({"op": operation_id, "body": body.model_dump(mode="json")}))
        )
        cached = self._engine.check_idempotency("reconcile_operation", idempotency_key, body_digest)
        if cached is not None:
            return OperationResponse.model_validate(cached)

        op = self._engine.store.get_operation(operation_id)
        if op is None:
            raise ApiProblemError.not_found(f"operation {operation_id} not found")
        # A poll can settle a payment before its receipt and spending digest are saved.
        if op["stage"] == Stage.UNKNOWN.value or (
            op["stage"] == Stage.SETTLED.value
            and op["action_kind"] == ActionKind.PAY_HOLD.value
            and not op.get("bom_revision_digest")
            and op["operation_id"] != self._engine.store.get_meta("transferred_operation")
        ):
            self._apply_recorded_outcome(op, self._engine.status.current_ledger_epoch(allow_cached=True))
        elif op["stage"] not in _RESOLVED_STAGES:
            return self._op_row_to_response(op)

        # A poll may have settled the payment meanwhile, also when the ledger gave no answer here.
        resp = self._op_row_to_response(self._engine.store.get_operation(operation_id) or op)
        self._engine.store.save_idempotency(
            "reconcile_operation", idempotency_key, body_digest, 200, resp.model_dump(mode="json")
        )
        return resp

    def redeliver_operation(
        self,
        caller: CallerAuth,
        operation_id: str,
        body: RedeliverRequest,
        *,
        idempotency_key: str,
    ) -> OperationResponse:
        """Send the stored signed bytes of an ``UNKNOWN`` operation again, under the same operation id.

        The first copy may never have arrived, so this call can be the first
        execution. It therefore needs the original intent digest, an explicit
        confirmation and authority that is still current. A refusal sends
        nothing and leaves the operation ``UNKNOWN``.
        """
        body_digest = digest_text(
            digest(tag_for("draft_intent"), dumps({"op": operation_id, "body": body.model_dump(mode="json")}))
        )
        cached = self._engine.check_idempotency("redeliver_operation", idempotency_key, body_digest)
        if cached is not None:
            return OperationResponse.model_validate(cached)

        op = self._engine.store.get_operation(operation_id)
        if op is None:
            raise ApiProblemError.not_found(f"operation {operation_id} not found")
        if op["action_intent_digest"] != body.intent_digest:
            raise _redelivery_refused(
                operation_id, "intent_digest is not the intent of this operation. Read the operation and try again."
            )
        if op["stage"] not in _RESOLVED_STAGES:
            self._require_redeliverable(op)
            ledger_epoch = self._engine.status.current_ledger_epoch(allow_cached=True)
            still_running = self._apply_recorded_outcome(op, ledger_epoch)
            op = self._engine.store.get_operation(operation_id) or op  # a poll may have settled the payment
            if op["stage"] == Stage.UNKNOWN.value and not still_running:
                self._require_current_authority(op)
                self._send_again(op, ledger_epoch)

        resp = self._op_row_to_response(self._engine.store.get_operation(operation_id) or op)
        self._engine.store.save_idempotency(
            "redeliver_operation", idempotency_key, body_digest, 200, resp.model_dump(mode="json")
        )
        return resp

    def _require_redeliverable(self, op: dict[str, Any]) -> None:
        op_id = op["operation_id"]
        if op["stage"] != Stage.UNKNOWN.value:
            raise _redelivery_refused(
                op_id, f"stage is {op['stage']}. Only an operation with an UNKNOWN outcome can be sent again."
            )
        if op_id == self._engine.store.get_meta("transferred_operation"):
            raise _redelivery_refused(
                op_id, "this payment was sent by the node it was transferred from. Reconcile it instead."
            )
        # A settlement from the evidence of both parties has an envelope without a signature.
        envelope = op.get("dispatched_envelope")
        if not isinstance(envelope, dict) or not envelope.get("att"):
            raise _redelivery_refused(op_id, "this node holds no signed bytes for the operation. Reconcile it instead.")
        if self._another_own_statement_stands(op):
            raise _redelivery_refused(
                op_id, "this node has signed another statement about the same observation. Nothing was sent.",
                reasons=(ReasonCode.EQUIVOCATION_PROVEN,),
            )

    def _require_current_authority(self, op: dict[str, Any]) -> None:
        """Refuse unless the authority that signed the stored bytes still holds."""
        op_id = op["operation_id"]
        ctx = op["dispatched_envelope"]["att"][0]["ctx"]
        account_state, watermark, ledger_epoch, _domain = self._engine.status.get_gate_context()
        if (
            account_state is None
            or watermark is None
            or not 0 <= ledger_epoch - watermark.observed_epoch <= watermark.max_status_age
        ):
            raise ApiProblemError.from_api_error(
                ApiErrorCode.VERIFICATION_UNAVAILABLE,
                "account status is not current, so nothing was sent. Try again when the ledger can be reached.",
                reason_codes=(ReasonCode.STATUS_WATERMARK_STALE,),
                operation_id=op_id,
            )
        reasons: list[ReasonCode] = []
        if ledger_epoch >= int(ctx["validity_and_fence"]["expires_at"]):
            reasons.append(ReasonCode.VALIDITY_EXPIRED)
        if ctx["policy_epoch"] != account_state.policy_state["policy_epoch"]:
            reasons.append(ReasonCode.POLICY_EPOCH_SUPERSEDED)
        fence = account_state.active_writer_fence
        if fence is not None and self._engine.store.get_meta("writer_fence") != fence:
            reasons.append(ReasonCode.WRITER_FENCED)
        rows = self._engine.store.list_mandates(active_only=True, registered_only=True)
        by_digest = {r["mandate_digest"]: r for r in rows}
        mandate = by_digest.get(str(ctx["mandate_digest"]))
        if mandate is None:
            reasons.append(ReasonCode.MANDATE_EXPIRED)
        else:
            checked = verify_mandate_chain(
                _mandate_chain_for(mandate, by_digest), account_state, ledger_epoch=ledger_epoch,
            )
            reasons.extend(r for r in checked.reason_codes if r not in reasons)
        if reasons:
            raise _redelivery_refused(
                op_id, "the authority behind this operation has ended. Nothing was sent.", reasons=reasons,
            )

    def _send_again(self, op: dict[str, Any], ledger_epoch: int) -> None:
        """Send the stored bytes once and apply the answer. No clear answer leaves the row ``UNKNOWN``."""
        op_id = op["operation_id"]
        target_kind = str(op["target_kind"])
        # The row remains UNKNOWN while the bytes are out, so a crash here loses nothing.
        with self._engine.store.write_tx():
            row = self._engine.store.get_operation(op_id)
            if row is None or row["stage"] != Stage.UNKNOWN.value:
                return  # a poll or another request was faster, so there is nothing left to send
            attempt = self._advance(
                Operation(operation_id=op_id, stage=Stage.UNKNOWN), OpEvent.REDISPATCH, ledger_epoch
            )
        try:
            answer = self._send_envelope(
                op_id=op_id,
                signed_env=op["dispatched_envelope"],
                target_kind=target_kind,
                target_account_id=str(op.get("target_endpoint") or ""),
            )
        except (httpx.HTTPError, LedgerClientError, ServiceClientError, OSError, ValueError) as exc:
            logging.getLogger(__name__).warning("redelivery of %s has no readable answer: %s", op_id, exc)
            self._advance(attempt, OpEvent.LOSE_ACK, ledger_epoch)
            # A peer refuses a nonce it has already seen, whether or not it applied the effect.
            if ReasonCode.NONCE_REPLAY in getattr(exc, "reason_codes", ()):
                self._apply_recorded_outcome(op, ledger_epoch)
            return

        if target_kind != "ledger":
            if answer is not None and bool(answer.accepted):
                self._apply_peer_confirmed(op, ledger_epoch=ledger_epoch, from_stage=attempt.stage)
                return
        elif answer is not None and answer.status == "FINAL":
            self._apply_ledger_reconcile_final(
                op,
                receipt_dict=answer.receipt,
                checkpoint_seq=answer.checkpoint_seq,
                fault_cost=answer.fault_cost,
                ledger_epoch=ledger_epoch,
                from_stage=attempt.stage,
            )
            return
        elif answer is not None and answer.status == "REJECTED":
            self._apply_ledger_reconcile_rejected(
                op, reasons=list(answer.reason_codes), ledger_epoch=ledger_epoch, from_stage=attempt.stage,
            )
            return
        self._advance(attempt, OpEvent.LOSE_ACK, ledger_epoch)

    def _apply_recorded_outcome(self, op: dict[str, Any], ledger_epoch: int) -> bool:
        """Look up the recorded outcome and apply a final answer to ``op``. Send nothing.

        Return True when the ledger has accepted the operation but not finalised it.
        """
        op_state = Operation(operation_id=op["operation_id"], stage=Stage.UNKNOWN)
        if op.get("target_kind") != "ledger":
            peer = self._engine.peer_client_for(str(op.get("target_endpoint") or ""))
            if peer is not None:
                found = wwap_reconcile(op_state, lambda oid: _peer_answer(peer, oid))
                if found.outcome is ReconcileOutcome.CONFIRMED:
                    self._apply_peer_confirmed(op, ledger_epoch=ledger_epoch)
            return False

        accepted = False

        def _lookup_ledger(oid: str) -> LookupAnswer:
            nonlocal accepted
            try:
                status = self._engine.ledger.get_ledger_operation(oid, account_id=self._engine.account_id)
            except (LedgerClientError, httpx.HTTPError, OSError, ValueError):
                return LookupAnswer(verdict=LookupVerdict.UNRESOLVED)
            if status.status == "FINAL":
                return LookupAnswer(
                    verdict=LookupVerdict.FINAL,
                    record={
                        "receipt": status.receipt,
                        "checkpoint_seq": status.checkpoint_seq,
                        "fault_cost": status.fault_cost,
                    },
                )
            if status.status == "REJECTED":
                return LookupAnswer(
                    verdict=LookupVerdict.REJECTION,
                    record={"reason_codes": [r.value for r in status.reason_codes]},
                )
            accepted = status.status == "ACCEPTED"
            return LookupAnswer(verdict=LookupVerdict.UNRESOLVED)

        found = wwap_reconcile(op_state, _lookup_ledger)
        if found.outcome is ReconcileOutcome.CONFIRMED and found.effect is not None:
            self._apply_ledger_reconcile_final(
                op,
                receipt_dict=found.effect.get("receipt"),
                checkpoint_seq=found.effect.get("checkpoint_seq"),
                fault_cost=found.effect.get("fault_cost"),
                ledger_epoch=ledger_epoch,
            )
        elif found.outcome is ReconcileOutcome.DENIED:
            raw_codes = (found.effect or {}).get("reason_codes") or []
            self._apply_ledger_reconcile_rejected(
                op, reasons=[ReasonCode(c) for c in raw_codes], ledger_epoch=ledger_epoch,
            )
        return accepted

    def _apply_peer_confirmed(
        self, op: dict[str, Any], *, ledger_epoch: int, from_stage: Stage = Stage.UNKNOWN
    ) -> None:
        # Hooks reach the network, so they run before the store lock. They read
        # the operation while it is still open; a stop here leaves it open.
        self._run_peer_post_confirm_hooks(op, ledger_epoch)
        self.save_outcome(
            op, OpEvent.CONFIRM, epoch=ledger_epoch, from_stage=from_stage, reconciled=True,
        )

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

    def _dispatch_signed_envelope(
        self,
        *,
        body: DraftIntentRequest,
        op_id: str,
        signed_env: dict[str, Any],
        target_kind: str,
        ledger_epoch: int,
    ) -> Any:
        # A registration for the ledger is also a PUBLISH. It is not an offer for other nodes.
        if body.action_kind is ActionKind.PUBLISH and target_kind != "ledger":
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

        return self._send_envelope(
            op_id=op_id,
            signed_env=signed_env,
            target_kind=target_kind,
            target_account_id=body.recipient_authority_id,
        )

    def _send_envelope(
        self,
        *,
        op_id: str,
        signed_env: dict[str, Any],
        target_kind: str,
        target_account_id: str,
    ) -> Any:
        """Send stored signed bytes to their one target. The first send and a redelivery share this path."""
        if target_kind == "ledger":
            if signed_env["type"] == "dispute.disposition":
                prior = disputes.received(self._engine, signed_env["payload"])
                if not prior:
                    return None
                signed_env = validate("wwap.envelope", {
                    **signed_env, "att": [prior, signed_env["att"][0]],
                })
            return self._engine.ledger.submit_ledger_op(
                LedgerOpRequest(
                    operation_id=op_id,
                    envelope=signed_env,
                    await_finality=True,
                    wait_ms=self._engine.config.ledger_wait_ms,
                ),
                idempotency_key=f"idem-{op_id[:64]}",
            )

        peer = self._engine.peer_client_for(target_account_id)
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
        if target_kind == "border_spine":
            return peer.post_spine_episode(signed_env)
        return peer.post_consultations(signed_env)

    def _extract_ledger_receipts(self, ledger_resp: Any) -> list[dict[str, Any]]:
        if ledger_resp is None or ledger_resp.receipt is None:
            return []
        return [self._ledger_receipt_view(ledger_resp.receipt, ledger_resp.checkpoint_seq)]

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
        # All holds or none: the payment counts as settled, and its cost as spent, once every known
        # hold of it is closed. After a crash between two records the node would forget the second.
        with self._engine.store.write_tx():
            known = {h["hold_id"] for h in self._engine.store.list_known_holds(term_cid=term_cid)}
            for line in terms.get("holds", []):
                hid = line["hold_id"]
                if hid in known:
                    continue  # a later reconcile must not open it again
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
        # Promote our ledger-finalized hold and pinned-terms records into SPINE STATE (closed list).
        self._engine.memory.promote_own_state_record(
            fact=NodeVerifiedStateFact.LEDGER_FINALIZED_HOLDS,
            object_id=f"holds-{operation_id[:24]}",
            payload={
                "operation_id": operation_id,
                "term_cid": term_cid,
                "hold_ids": [line["hold_id"] for line in terms.get("holds", [])],
            },
            epoch=ledger_epoch,
        )
        self._engine.memory.promote_own_state_record(
            fact=NodeVerifiedStateFact.FINALIZED_PINNED_TERMS,
            object_id=f"terms-{term_cid[5:21]}",
            payload={"term_cid": term_cid, "protocol_view": pinned["protocol_view"]},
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

    def _store_local_observation(
        self,
        *,
        term_cid: str,
        signed_env: dict[str, Any],
        ledger_epoch: int,
    ) -> bool:
        """Save this node's own signed statement, without settling anything. False if another one stands."""
        stmt = signed_env["payload"]
        slot = stmt["observation_slot"]
        stmt_digest = payload_digest_for("obs.statement", stmt)
        return self._engine.border.store_observation_signature(
            term_cid=term_cid,
            slot=slot,
            statement=stmt,
            statement_digest=stmt_digest,
            signature_block=signed_env["att"][0],
            epoch=ledger_epoch,
        ) is not None

    def remember_signed_statements(self) -> None:
        """Enter every statement that this node has signed and that is missing in the observations.

        An earlier version saved the statement after the envelope, so a stop could leave it out.
        It could even sign two different ones. The one in the observations stands, or else the
        earliest; the owner is told of the other one, and it is never sent again.
        """
        for op in self._engine.store.observe_operations_with_envelope():
            envelope = op["dispatched_envelope"]
            if envelope["type"] != "obs.statement":
                continue  # The settlement of an observation has the same action kind.
            obs_key = f"{op['term_cid']}:{envelope['payload']['observation_slot']}"
            known = self._engine.store.get_observation(obs_key)
            if known is None or not self._stands(known):
                self._store_local_observation(
                    term_cid=op["term_cid"], signed_env=envelope, ledger_epoch=int(op["recorded_epoch"])
                )
            if self._another_own_statement_stands(op):
                self._tell_of_a_second_statement(op, envelope["payload"]["observation_slot"])

    def _stands(self, observation: Mapping[str, Any]) -> bool:
        """Say whether a stored statement binds this node: it has signed it, or both parties have settled by it."""
        signers = {s.get("ctx", {}).get("account_id") for s in observation["signatures"]}
        return bool(observation["settled"]) or self._engine.account_id in signers

    def _another_own_statement_stands(self, op: Mapping[str, Any]) -> bool:
        """Say whether this node stands by another statement than the one this operation has signed."""
        envelope = op["dispatched_envelope"]
        if envelope["type"] != "obs.statement":
            return False
        known = self._engine.store.get_observation(f"{op['term_cid']}:{envelope['payload']['observation_slot']}")
        return (
            known is not None
            and self._stands(known)
            and known["statement_digest"] != payload_digest_for("obs.statement", envelope["payload"])
        )

    def _tell_of_a_second_statement(self, op: dict[str, Any], slot: str) -> None:
        """Warn the owner at every start, and mark and announce the operation once."""
        pinned = self._engine.store.get_pinned_terms(op["term_cid"])
        hold_id = None if pinned is None else self._engine.border.hold_id_for_slot(pinned["terms"], slot)
        logging.getLogger(__name__).warning(
            "this node has signed two different statements about slot %s of hold %s; the ledger takes them as proof "
            "against the owner; the statement of operation %s is not sent again",
            slot, hold_id, op["operation_id"],
        )
        found = ReasonCode.EQUIVOCATION_PROVEN.value
        if found in op["reason_codes"]:
            return
        op["reason_codes"] = [*op["reason_codes"], found]
        with self._engine.store.write_tx():
            self._engine.store.save_operation(op)
            self._engine.emit_event(
                kind="operation.updated",
                operation_id=op["operation_id"],
                term_cid=op["term_cid"],
                verification={
                    "verified": True,
                    "sender_authority_id": self._engine.account_id,
                    "policy_epoch": self._policy_epoch_for_op(op),
                    "checkpoint_seq": None,
                },
                # No stage and no action: an app would show it as another confirmed observation.
                payload={
                    "operation_id": op["operation_id"],
                    "reason": found,
                    "hold_id": hold_id,
                    "observation_slot": slot,
                },
            )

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
            exposure=[
                MoneyAmount(
                    asset_id=e["asset_id"],
                    exponent=int(e["exponent"]),
                    amount=e["amount"],
                    amount_display=display_amount(e["amount"], e["asset_id"]),
                )
                for e in op["exposure"]
            ],
            receipts=[ReceiptSummary.model_validate(r) for r in op["receipts"]],
            approval=op["approval"],
            signer_invoked=bool(op["signer_invoked"]),
            reconciled=bool(op["reconciled"]),
            bom_revision_digest=op["bom_revision_digest"],
            next_poll_ms=500 if op["stage"] == Stage.UNKNOWN.value else None,
        )


__all__ = ["GateRunner"]

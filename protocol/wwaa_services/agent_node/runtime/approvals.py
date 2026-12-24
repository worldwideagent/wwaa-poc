"""Owner-approval request lifecycle and cold-root verification.

An admitted fault that can cost more than the mandate's limit has left is asked
here too. The owner then approves one exact intent and nothing else.

Owner-only acts (issuing a root mandate, bumping the policy epoch / client
rebind, promoting into SPINE Procedures) always hand off to the trusted owner
console on its own origin (``WWAA_CONSOLE_ORIGIN``) and are accepted back only
after verifying the cold-root signature against the block-attested cold-root
public key from the ledger (spec CLI-008..012, p.368).
"""

from __future__ import annotations

import base64
import secrets
import threading
from collections.abc import Mapping
from typing import TYPE_CHECKING, Any

from wwaa_core.actions import ActionKind
from wwaa_core.broker import (
    GateEvaluation,
    OwnerActionApproval,
    action_approval_record,
    action_intent_digest_with_effect,
    check_action_approval,
)
from wwaa_core.canonical import dumps, format_index, loads_strict, parse_index
from wwaa_core.dst import FIXTURE_ASSET_EXPONENT, digest, digest_text, tag_for
from wwaa_core.errors import ApiErrorCode, ReasonCode, Stage
from wwaa_core.mandates import (
    CHILD_SIGN_SUITE,
    DEFAULT_DENIED_RIGHTS_ACTIONS,
    ROOT_SIGN_SUITE,
    build_root_mandate,
    canonical_mandate_bytes,
    key_id_for_record,
    keyset_commitment,
    keyset_with_new_key,
    make_key_record,
    mandate_digest,
    verify_signature_block,
)
from wwaa_core.spine import HeadConflict
from wwaa_core.types import record_digest, validate
from wwaa_core.types.signing import SignPurpose
from wwaa_core.wwap import OpEvent

from wwaa_services.agent_node.api_contract import (
    ApiProblemError,
    ApprovalHandoff,
    ApprovalStatusName,
    CallerAuth,
    MandateRequestInput,
    MandateRequestResponse,
)
from wwaa_services.agent_node.border_contract import ServiceProblemError
from wwaa_services.agent_node.mesh_contract import (
    ActionApprovalCard,
    ApprovalRequestCardResponse,
    ApprovalRequestsListResponse,
    ApprovalRequestSummary,
    AssetLimitSummary,
    MandateApprovalCard,
    OpenAmountSummary,
    OwnerApprovalAck,
    OwnerApprovalSubmission,
    PolicyUpdateApprovalCard,
)
from wwaa_services.agent_node.runtime.status import StatusUnavailableError
from wwaa_services.isolated_signer.client import SignerClientError
from wwaa_services.ledger_node.contract import (
    AccountStatusResponse,
    LedgerClientError,
    LedgerOpRequest,
    PolicyUpdateRequest,
)

if TYPE_CHECKING:
    from wwaa_services.agent_node.runtime.engine import AgentNodeEngine

_EXPECTED_PURPOSE: dict[str, SignPurpose] = {
    "auth.mandate": SignPurpose.ROOT_MANDATE,
    "auth.policy_update": SignPurpose.POLICY_UPDATE,
    "client.rebind": SignPurpose.POLICY_UPDATE,
    "spine.owner_approval": SignPurpose.APPROVAL,
}

# A key change waits a day of the ledger for the owner. After that a new key is prepared.
_KEY_CHANGE_OPEN_EPOCHS = 24
_APPLIED_UPDATE = "applied_policy_update"


class ApprovalManager:
    """Creates, serves, verifies, and applies owner-approved cold-root records."""

    def __init__(self, engine: AgentNodeEngine) -> None:
        self._engine = engine
        self._resolution_lock = threading.RLock()

    def request_mandate(
        self,
        caller: CallerAuth,
        body: MandateRequestInput,
        *,
        idempotency_key: str,
    ) -> MandateRequestResponse:
        """Build a canonical root mandate draft and return an owner-console hand-off."""
        body_digest = digest_text(digest(tag_for("app_schema"), dumps(body.model_dump(mode="json"))))
        cached = self._engine.check_idempotency("request_mandate", idempotency_key, body_digest)
        if cached is not None:
            return MandateRequestResponse.model_validate(cached)

        try:
            status = self._engine.status.get_account_status(self._engine.account_id, respect_pause=True)
        except StatusUnavailableError as exc:
            raise ApiProblemError.from_api_error(
                ApiErrorCode.VERIFICATION_UNAVAILABLE,
                f"cannot build mandate request without attested account status: {exc}",
            ) from exc

        epoch = self._engine.status.current_ledger_epoch(allow_cached=True)
        cold_root_key_id = status.keyset["cold_root_key_id"]
        policy_digest = status.policy_state["active_policy_root"]
        runtime_entry = self._engine.genesis.runtimes.get(self._engine.config.runtime_id)
        # After a key change the ledger's label of this node names the new key, not the one of genesis.
        bound = status.delegate_bindings.get(self._engine.node_id)
        if bound:
            delegate_key_id = bound[0]
        elif runtime_entry is not None and runtime_entry.delegate_key_id is not None:
            delegate_key_id = runtime_entry.delegate_key_id
        elif status.keyset["delegate_key_ids"]:
            delegate_key_id = status.keyset["delegate_key_ids"][0]
        else:
            raise ApiProblemError.from_api_error(
                ApiErrorCode.VERIFICATION_UNAVAILABLE,
                "cannot build mandate request without an enrolled runtime delegate key",
            )
        delegate_id = delegate_key_id.removeprefix("s512:")
        audience = body.recipient_rules[0] if len(body.recipient_rules) == 1 else "mesh"
        mandate_id = f"mandate-{secrets.token_hex(6)}"
        transferred = self._engine.store.get_meta("transferred_authority")
        budget_authority_id = body.budget_authority_id or transferred or f"budget-{mandate_id}"
        per_action_limits_payload = [lim.model_dump(mode="json") for lim in body.per_action_limits]

        try:
            mandate_body = build_root_mandate(
                mandate_id=mandate_id,
                principal_id=self._engine.account_id,
                delegate_id=delegate_id,
                delegate_key_id=delegate_key_id,
                audience=audience,
                policy_digest=policy_digest,
                allowed_actions=body.allowed_actions,
                recipient_rules=body.recipient_rules,
                purpose_rules=body.purpose_rules,
                data_scope=body.data_scope,
                per_asset_limits=[lim.model_dump(mode="json") for lim in body.per_asset_limits],
                fee_limits=[lim.model_dump(mode="json") for lim in body.fee_limits],
                per_action_limits=per_action_limits_payload,
                budget_authority_id=budget_authority_id,
                expires_at=body.expires_at,
                issuer_key_id=cold_root_key_id,
                depth_remaining=1,
                window_epochs=body.window_epochs,
                allow_ai_training=ActionKind.AI_TRAINING in body.allowed_actions,
                allow_redistribution=ActionKind.REDISTRIBUTE in body.allowed_actions,
            )
        except ValueError as exc:
            raise ApiProblemError.from_api_error(ApiErrorCode.SCHEMA_INVALID, str(exc)) from exc

        canonical_bytes = canonical_mandate_bytes(mandate_body)
        req_digest = mandate_digest(mandate_body)
        allowed_names = set(mandate_body["allowed_actions"])
        denied_rights = [
            ActionKind(a)
            for a in sorted(DEFAULT_DENIED_RIGHTS_ACTIONS)
            if a not in allowed_names
        ]
        card = MandateApprovalCard(
            mandate_id=mandate_id,
            delegate_id=delegate_id,
            policy_digest=policy_digest,
            allowed_actions=[ActionKind(a) for a in mandate_body["allowed_actions"]],
            denied_rights_actions=denied_rights,
            recipient_rules=list(mandate_body["recipient_rules"]),
            purpose_rules=list(mandate_body["purpose_rules"]),
            data_scope=list(mandate_body["data_scope"]),
            per_asset_limits=[
                AssetLimitSummary(
                    asset_id=row["asset_id"],
                    exponent=FIXTURE_ASSET_EXPONENT,
                    max_amount=row["max_amount"],
                )
                for row in mandate_body["per_asset_limits"]
            ],
            fee_limits=[
                AssetLimitSummary(
                    asset_id=row["asset_id"],
                    exponent=FIXTURE_ASSET_EXPONENT,
                    max_amount=row["max_amount"],
                )
                for row in mandate_body["fee_limits"]
            ],
            budget_authority_id=budget_authority_id,
            window_epochs=mandate_body["budget_window_and_refund_rule"]["window_epochs"],
            expires_at=mandate_body["expires_at"],
        )
        self._engine.store.save_approval_request(
            approval_request_digest=req_digest,
            kind="MANDATE_ISSUE",
            subject_digest=req_digest,
            status="PENDING",
            expires_at=mandate_body["expires_at"],
            card=card.model_dump(mode="json"),
            canonical_payload_b64=base64.b64encode(canonical_bytes).decode("ascii"),
            canonical_payload_digest=req_digest,
            epoch=epoch,
        )
        handoff = self._make_handoff(
            approval_request_digest=req_digest,
            kind="MANDATE_ISSUE",
            expires_at=mandate_body["expires_at"],
            status="PENDING",
        )
        resp = MandateRequestResponse(
            decision="INDETERMINATE",
            sub_state="NEEDS_APPROVAL",
            reason_codes=[ReasonCode.APPROVAL_REQUIRED],
            approval=handoff,
        )
        self._engine.store.save_idempotency(
            "request_mandate", idempotency_key, body_digest, 202, resp.model_dump(mode="json")
        )
        return resp

    def create_policy_update_request(
        self,
        *,
        kind: str,
        policy_update_body: dict[str, Any],
        expires_at: str,
        new_delegate_key: dict[str, Any] | None = None,
    ) -> ApprovalHandoff:
        """Persist a pending ``EPOCH_BUMP`` or ``CLIENT_REBIND`` approval request."""
        record_type = "client.rebind" if kind == "CLIENT_REBIND" else "auth.policy_update"
        validated = validate(record_type, policy_update_body)
        canonical_bytes = dumps(validated)
        req_digest = digest_text(record_digest(record_type, validated))
        epoch = self._engine.status.current_ledger_epoch(allow_cached=True)
        card = PolicyUpdateApprovalCard(
            expected_policy_epoch=validated["expected_policy_epoch"],
            policy_epoch=validated["policy_epoch"],
            active_policy_root=validated.get("active_policy_root"),
            keyset_commitment=validated.get("keyset_commitment"),
            new_delegate_key_id=(
                key_id_for_record(new_delegate_key) if new_delegate_key else validated.get("new_delegate_key_id")
            ),
            new_delegate_key=new_delegate_key,
            writer_fence=validated.get("writer_fence"),
            predecessor_update_digest=validated.get("predecessor_update_digest"),
        )
        self._engine.store.save_approval_request(
            approval_request_digest=req_digest,
            kind=kind,
            subject_digest=req_digest,
            status="PENDING",
            expires_at=expires_at,
            card=card.model_dump(mode="json"),
            canonical_payload_b64=base64.b64encode(canonical_bytes).decode("ascii"),
            canonical_payload_digest=req_digest,
            epoch=epoch,
        )
        return self._make_handoff(
            approval_request_digest=req_digest,
            kind=kind,
            expires_at=expires_at,
            status="PENDING",
        )

    def request_key_change(self) -> ApprovalRequestSummary:
        """Let the signer prepare a new working key, and ask the owner to put it in place of every old one.

        The owner starts this from the console when a working key may be in other hands. Nothing
        changes before the cold root has signed. A request that is still open is returned again:
        a second prepared key would replace the one which the owner is about to sign for.
        """
        engine = self._engine
        if engine._standby:
            raise ServiceProblemError.from_reason(
                ReasonCode.PRINCIPAL_MISMATCH, "this node acts for no account yet, so it has no key to change"
            )
        with self._resolution_lock:
            try:
                status = engine.status.get_account_status(engine.account_id, respect_pause=False)
                epoch = engine.status.current_ledger_epoch(allow_cached=False)
            except StatusUnavailableError as exc:
                raise ServiceProblemError.from_reason(
                    ReasonCode.VERIFICATION_UNAVAILABLE, f"attested ledger status unavailable: {exc}"
                ) from exc
            self.catch_up_policy_update(status)
            policy = status.policy_state
            for row in engine.store.list_approvals(status="PENDING"):
                if (
                    row["kind"] == "EPOCH_BUMP"
                    and row["card"]["expected_policy_epoch"] == policy["policy_epoch"]
                    and epoch < parse_index(row["expires_at"])
                ):
                    digest_ = row["approval_request_digest"]
                    break
            else:
                staged = engine.signer.prepare_rotation(account_id=engine.account_id)
                if not staged.ok or staged.public_key is None:
                    raise ServiceProblemError.from_reason(
                        staged.code or ReasonCode.VERIFICATION_UNAVAILABLE, "the signer prepared no new key"
                    )
                key = make_key_record(CHILD_SIGN_SUITE, staged.public_key)
                keyset = keyset_with_new_key(status.keyset, key_id_for_record(key))
                digest_ = self.create_policy_update_request(
                    kind="EPOCH_BUMP",
                    policy_update_body={
                        "schema": "wwaa-poc/auth.policy_update/1",
                        "account_id": engine.account_id,
                        "expected_policy_epoch": policy["policy_epoch"],
                        "policy_epoch": keyset["policy_epoch"],
                        "active_policy_root": policy["active_policy_root"],
                        "predecessor_update_digest": policy.get("update_digest"),
                        "keyset_commitment": keyset_commitment(keyset),
                    },
                    expires_at=format_index(epoch + _KEY_CHANGE_OPEN_EPOCHS),
                    new_delegate_key=key,
                ).approval_request_digest
        return ApprovalRequestSummary(
            approval_request_digest=digest_, kind="EPOCH_BUMP", account_id=engine.account_id, status="PENDING"
        )

    def catch_up_policy_update(self, status: AccountStatusResponse) -> None:
        """Apply a policy update that the ledger has and this node has missed.

        The owner console goes to the ledger first, so that a stolen key stops even if this node
        does not answer. When the message to this node is lost, its signer would otherwise go on
        with a key that nobody accepts any more. The signer checks the owner's signature again.
        """
        env = status.active_update
        if env is None or env["type"] != "auth.policy_update" or env["payload"]["account_id"] != self._engine.account_id:
            return
        update_digest = digest_text(record_digest("auth.policy_update", env["payload"]))
        with self._resolution_lock:
            if self._engine.store.get_meta(_APPLIED_UPDATE) == update_digest:
                return
            epoch = self._engine.status.current_ledger_epoch(allow_cached=True)
            signature = env["att"][0]
            self._apply_verified_policy_update("auth.policy_update", env["payload"], signature, status, epoch)
            if self._engine.store.resolve_approval(
                approval_request_digest=update_digest,
                status="APPROVED",
                signed_record_type="auth.policy_update",
                signed_record=env["payload"],
                signature=signature,
                verified_cold_root_key_id=signature["key_id"],
            ):
                self._emit_approval_resolved(update_digest, "APPROVED")

    def _fault_questions(self, hold_id: str) -> list[dict[str, Any]]:
        """Return what the owner was asked about faults on one hold, newest first."""
        return [
            row for row in self._engine.store.list_approvals()
            if row["kind"] == "ACTION_APPROVAL"
            and row["card"]["action"]["disposition"]["hold_id"] == hold_id
        ]

    def owner_word_on_fault(self, disposition: Mapping[str, Any], *, operation_id: str) -> dict[str, Any]:
        """Return what the owner has said about this fault, as the gate's snapshot takes it.

        A "no" refuses this disposition under any proposal id. Every other one on the same
        hold then goes to the owner too, or a slightly lower amount would get past that "no".
        Neither ends with a new mandate or policy epoch: nobody has asked the owner again.

        One operation can have several approvals: a new mandate gives the same draft another
        intent, and a later one can bring the first back. The gate takes the one that fits.
        """
        subject = digest_text(record_digest("dispute.disposition", dict(disposition)))
        rows = self._fault_questions(str(disposition["hold_id"]))
        refused = [row["card"]["disposition_digest"] for row in rows if row["status"] == "REJECTED"]
        return {
            "owner_refused": subject in refused,
            "owner_decides": bool(refused),
            "owner_approvals": tuple(
                OwnerActionApproval(row["signed_record"], row["signature"])
                for row in rows
                if row["status"] == "APPROVED" and row["card"]["operation_id"] == operation_id
            ),
        }

    def ask_about_fault(
        self, gate_eval: GateEvaluation, *, operation_id: str, policy_epoch: str, ledger_epoch: int
    ) -> ApprovalHandoff:
        """Put one admitted fault before the owner.

        While a question about the same hold is open, no second one is asked. Otherwise a
        payer could fill the owner's inbox with one proposal after another. An approved
        finding is not asked about again once the approved draft has gone ahead.
        """
        intent, disposition = gate_eval.approval_intent, gate_eval.approval_payload
        assert intent is not None and disposition is not None
        request = action_intent_digest_with_effect(intent)
        subject = digest_text(record_digest("dispute.disposition", disposition))
        with self._engine.store.write_tx():
            for row in self._fault_questions(disposition["hold_id"]):
                same = row["card"]["disposition_digest"] == subject
                if (
                    row["approval_request_digest"] == request
                    or row["card"]["policy_epoch"] != policy_epoch
                    or row["status"] not in ({"PENDING", "APPROVED"} if same else {"PENDING"})
                    or ledger_epoch >= parse_index(row["expires_at"])
                ):
                    continue
                if row["card"]["operation_id"] == operation_id:
                    # The same draft now has another intent, for example under a new mandate. An answer
                    # to the old question would approve something that nobody will send.
                    self._engine.store.resolve_approval(
                        approval_request_digest=row["approval_request_digest"], status="EXPIRED"
                    )
                    continue
                asked_for = self._engine.store.get_operation(row["card"]["operation_id"])
                stage = Stage.DRAFT.value if asked_for is None else asked_for["stage"]
                # The app may have lost an approved draft that it never sent again. Another draft
                # cannot use that approval, so it must not wait for it either.
                over = {Stage.DENIED.value} if row["status"] == "PENDING" else {Stage.DENIED.value, Stage.DRAFT.value}
                if stage not in over:
                    return self.get_approval_handoff(row["approval_request_digest"])
            card = ActionApprovalCard(
                action_kind=ActionKind(intent["action_kind"]),
                recipient_authority_id=intent["recipient_authority_id"],
                term_cid=intent["term_cid"],
                all_in_asset_limits=[
                    AssetLimitSummary(
                        asset_id=row["asset_id"], exponent=FIXTURE_ASSET_EXPONENT, max_amount=row["max_amount"]
                    )
                    for row in intent["all_in_asset_limits"]
                ],
                expires_at=intent["expires_at"],
                disposition=disposition,
            )
            question = {
                "operation_id": operation_id,
                "policy_epoch": policy_epoch,
                "disposition_digest": subject,
                "action": card.model_dump(mode="json"),
            }
            self._engine.store.save_approval_request(
                approval_request_digest=request,
                kind="ACTION_APPROVAL",
                subject_digest=request,
                status="PENDING",
                expires_at=intent["expires_at"],
                card=question,
                canonical_payload_b64=base64.b64encode(dumps(intent)).decode("ascii"),
                canonical_payload_digest=request,
                epoch=ledger_epoch,
            )
            # The same intent has the same digest, also after its question was withdrawn.
            self._engine.store.ask_again(request, card=question, epoch=ledger_epoch)
            return self.get_approval_handoff(request)

    def approval_in_use(self, gate_eval: GateEvaluation, *, operation_id: str) -> ApprovalHandoff | None:
        """Return the approval an operation goes ahead on, and withdraw a question it no longer needs."""
        intent = gate_eval.action_intent
        if intent is None or intent["action_kind"] != ActionKind.DISPUTE_SUBMIT.value:
            return None
        for row in self._engine.store.list_approvals(status="PENDING"):
            if row["kind"] == "ACTION_APPROVAL" and row["card"]["operation_id"] == operation_id:
                self._engine.store.resolve_approval(
                    approval_request_digest=row["approval_request_digest"], status="EXPIRED"
                )
        if gate_eval.owner_approval is None:
            return None
        return self.get_approval_handoff(action_intent_digest_with_effect(intent))

    def _make_handoff(
        self,
        *,
        approval_request_digest: str,
        kind: str,
        expires_at: str,
        status: str,
    ) -> ApprovalHandoff:
        return ApprovalHandoff(
            approval_request_digest=approval_request_digest,
            kind=kind,  # type: ignore[arg-type]
            url=f"{self._engine.config.console_origin}/approve/{approval_request_digest}",
            account_id=self._engine.account_id,
            node_id=self._engine.node_id,
            expires_at=expires_at,
            status=status,  # type: ignore[arg-type]
        )

    def get_approval_handoff(self, approval_request_digest: str) -> ApprovalHandoff:
        row = self._engine.store.get_approval(approval_request_digest)
        if row is None:
            raise ApiProblemError.not_found(f"approval {approval_request_digest} not found")
        return self._make_handoff(
            approval_request_digest=row["approval_request_digest"],
            kind=row["kind"],
            expires_at=row["expires_at"],
            status=row["status"],
        )

    def list_approval_requests(
        self,
        *,
        status: ApprovalStatusName | None = None,
    ) -> ApprovalRequestsListResponse:
        """List stored approval request summaries for the owner console inbox."""
        try:
            self.catch_up_policy_update(
                self._engine.status.get_account_status(self._engine.account_id, respect_pause=False)
            )
        except (StatusUnavailableError, ServiceProblemError, SignerClientError):
            pass  # The list is a plain read. The next draft tries again and says what is wrong.
        rows = self._engine.store.list_approvals(status=status)
        return ApprovalRequestsListResponse(
            requests=[
                ApprovalRequestSummary(
                    approval_request_digest=r["approval_request_digest"],
                    kind=r["kind"],
                    account_id=self._engine.account_id,
                    status=r["status"],
                )
                for r in rows
            ],
            open_amounts=self._open_amounts(),
        )

    def _open_amounts(self) -> list[OpenAmountSummary]:
        """Return what is set aside until an operation has a final result, oldest first."""
        store = self._engine.store
        found: list[OpenAmountSummary] = []

        def add(op: dict[str, Any] | None, asset_id: str, amount: int, *, approved: bool) -> None:
            if op is None or amount == 0:
                return
            since = [
                row["recorded_epoch"] for row in store.get_operation_history(op["operation_id"])
                if row["event_name"] == OpEvent.RESERVE.value
            ]
            found.append(OpenAmountSummary(
                account_id=self._engine.account_id,
                operation_id=op["operation_id"],
                action_kind=ActionKind(op["action_kind"]),
                stage=Stage(op["stage"]),
                asset_id=asset_id,
                exponent=FIXTURE_ASSET_EXPONENT,
                amount=str(amount),
                since_epoch=format_index(since[-1] if since else op["recorded_epoch"]),
                approved_by_owner=approved,
            ))

        for _, held in store.load_budget_ledger(self._engine.account_id).reservations:
            # Only ``amount`` counts against the limit. It includes the fee.
            add(store.get_operation(held.operation_id), held.key.asset_id, held.amount, approved=False)
        for row in store.list_approvals(status="APPROVED"):
            if row["kind"] != "ACTION_APPROVAL":
                continue
            op = store.get_operation(row["card"]["operation_id"])
            if (
                op is not None
                and Stage(op["stage"]) in {Stage.RESERVED, Stage.DISPATCHED, Stage.UNKNOWN}
                and (op["approval"] or {}).get("approval_request_digest") == row["approval_request_digest"]
            ):
                for limit in row["card"]["action"]["all_in_asset_limits"]:
                    add(op, limit["asset_id"], int(limit["max_amount"]), approved=True)
        return sorted(found, key=lambda entry: (int(entry.since_epoch), entry.operation_id))

    def get_approval_request_card(self, approval_request_digest: str) -> ApprovalRequestCardResponse:
        """Return canonical bytes and typed card fields for ``owner-console``."""
        row = self._engine.store.get_approval(approval_request_digest)
        if row is None:
            raise ServiceProblemError.not_found(f"approval request {approval_request_digest} not found")
        kind = row["kind"]
        card = row["card"]
        return ApprovalRequestCardResponse(
            approval_request_digest=row["approval_request_digest"],
            kind=kind,
            subject_digest=row["subject_digest"],
            account_id=self._engine.account_id,
            node_id=self._engine.node_id,
            expires_at=row["expires_at"],
            status=row["status"],
            canonical_payload_b64=row["canonical_payload_b64"],
            canonical_payload_digest=row["canonical_payload_digest"],
            mandate_card=MandateApprovalCard.model_validate(card) if kind == "MANDATE_ISSUE" else None,
            promotion_card=None,
            promotion_target=card.get("target") if kind == "PROMOTION_APPROVAL" else None,
            promotion_payload=card.get("payload") if kind == "PROMOTION_APPROVAL" else None,
            policy_card=(
                PolicyUpdateApprovalCard.model_validate(card)
                if kind in {"EPOCH_BUMP", "CLIENT_REBIND"}
                else None
            ),
            action_card=ActionApprovalCard.model_validate(card["action"]) if kind == "ACTION_APPROVAL" else None,
            untrusted_app_label=None,
        )

    def submit_owner_approval(
        self,
        body: OwnerApprovalSubmission,
        *,
        idempotency_key: str,
    ) -> OwnerApprovalAck:
        """Verify a cold-root-signed approval result against attested keys and apply it."""
        # One writer per node. Serialize the pending check with the potentially
        # slow adjudicator call so a parallel rejection cannot win after commit.
        with self._resolution_lock:
            return self._resolve(body, idempotency_key=idempotency_key)

    def _resolve(self, body: OwnerApprovalSubmission, *, idempotency_key: str) -> OwnerApprovalAck:
        body_digest = digest_text(digest(tag_for("app_schema"), dumps(body.model_dump(mode="json"))))
        cached = self._engine.check_service_idempotency("owner_approval", idempotency_key, body_digest)
        if cached is not None:
            return OwnerApprovalAck.model_validate(cached)

        req = self._engine.store.get_approval(body.approval_request_digest)
        if req is None:
            raise ServiceProblemError.not_found(
                f"approval request {body.approval_request_digest} not found"
            )

        # Single-use, immutable, kind-matched, unexpired checks (Ruling 15 / Findings #24, #25).
        if req["status"] != "PENDING":
            raise ServiceProblemError(
                code="REVISION_CONFLICT",
                status=409,
                title="Approval Already Resolved",
                detail=f"approval request {body.approval_request_digest} is already {req['status']}",
            )
        if body.kind != req["kind"]:
            raise ServiceProblemError(
                code="SCHEMA_INVALID",
                status=400,
                title="Approval Kind Mismatch",
                detail=f"submission kind {body.kind!r} does not match stored request kind {req['kind']!r}",
            )
        try:
            current_epoch = self._engine.status.current_ledger_epoch(allow_cached=False)
        except StatusUnavailableError as exc:
            raise ServiceProblemError.from_reason(
                ReasonCode.VERIFICATION_UNAVAILABLE,
                f"cannot verify approval expiry without ledger clock: {exc}",
            ) from exc
        # An approved intent is good up to its expiry, not including it. The gate counts the same way.
        last_epoch = parse_index(req["expires_at"]) - (body.kind == "ACTION_APPROVAL")
        if current_epoch > last_epoch:
            raise ServiceProblemError.from_reason(
                ReasonCode.VALIDITY_EXPIRED,
                f"approval request expired at epoch {req['expires_at']} (current {current_epoch})",
            )

        if body.outcome == "REJECTED":
            # Stated limitation (Ruling 15): mesh REJECTED submissions are not cold-root signed;
            # guarded UPDATE ensures only PENDING requests can transition and cold-root evidence is never wiped.
            updated = self._engine.store.resolve_approval(
                approval_request_digest=body.approval_request_digest,
                status="REJECTED",
                rejection_note=body.rejection_note,
            )
            if not updated:
                raise ServiceProblemError(
                    code="REVISION_CONFLICT",
                    status=409,
                    title="Approval Already Resolved",
                    detail=f"approval request {body.approval_request_digest} is no longer PENDING",
                )
            if body.kind == "PROMOTION_APPROVAL":
                prop = self._engine.store.find_promotion_by_approval(body.approval_request_digest)
                if prop is not None:
                    prop.update(status="REJECTED", reason_codes=[])
                    self._engine.store.save_promotion_proposal(prop)
            self._emit_approval_resolved(body.approval_request_digest, "REJECTED")
            ack = OwnerApprovalAck(
                approval_request_digest=body.approval_request_digest,
                accepted=True,
                status="REJECTED",
                verified_cold_root_key_id=None,
                reason_codes=[],
            )
            self._engine.store.save_idempotency(
                "owner_approval", idempotency_key, body_digest, 200, ack.model_dump(mode="json")
            )
            return ack

        assert body.signed_record_type is not None
        assert body.signed_record is not None
        assert body.signature is not None

        try:
            status = self._engine.status.get_account_status(self._engine.account_id, respect_pause=False)
        except StatusUnavailableError as exc:
            raise ServiceProblemError.from_reason(
                ReasonCode.VERIFICATION_UNAVAILABLE,
                f"attested ledger status unavailable: {exc}",
            ) from exc

        cold_root_key_id = status.keyset["cold_root_key_id"]
        cold_root_key = status.keys.get(cold_root_key_id)
        if cold_root_key is None:
            raise ServiceProblemError.from_reason(
                ReasonCode.KEY_NOT_IN_KEYSET,
                "attested cold-root public key is missing",
            )

        rec_digest = digest_text(record_digest(body.signed_record_type, body.signed_record))
        expected_digest = req["canonical_payload_digest"]
        if body.kind == "ACTION_APPROVAL":
            # The owner signs a record that names the intent. The request keeps the intent itself.
            intent = loads_strict(base64.b64decode(req["canonical_payload_b64"]), reject_noncanonical=True)
            expected_digest = digest_text(record_digest("spine.owner_approval", action_approval_record(intent)))
            why = check_action_approval(
                OwnerActionApproval(body.signed_record, body.signature),
                action_intent=intent,
                cold_root_key=cold_root_key,
                cold_root_key_id=cold_root_key_id,
                policy_epoch=parse_index(status.policy_state["policy_epoch"]),
                execution_domain_digest=status.execution_domain_digest,
            )
            if why:
                raise ServiceProblemError.from_reason(
                    why[0], "the signed approval is not one of exactly this action", extra_reasons=why
                )
        if rec_digest != expected_digest:
            raise ServiceProblemError.from_reason(
                ReasonCode.EVIDENCE_SIGNATURE_INVALID,
                "signed record digest does not match approval request canonical bytes",
            )

        expected_purpose = _EXPECTED_PURPOSE[body.signed_record_type]
        sig_reasons = verify_signature_block(
            body.signature,
            expected_purpose=expected_purpose,
            expected_payload_digest=rec_digest,
            expected_suite=ROOT_SIGN_SUITE,
            key_record=cold_root_key,
            expected_key_id=cold_root_key_id,
        )
        if sig_reasons:
            fail_code = (
                ReasonCode.MANDATE_ISSUER_NOT_COLD_ROOT
                if body.signed_record_type == "auth.mandate"
                and body.signature.get("key_id") != cold_root_key_id
                else (
                    ReasonCode.POLICY_UPDATE_NOT_COLD_ROOT
                    if body.signed_record_type in {"auth.policy_update", "client.rebind"}
                    else sig_reasons[0]
                )
            )
            raise ServiceProblemError.from_reason(
                fail_code,
                f"cold-root signature verification failed: {[r.value for r in sig_reasons]}",
                extra_reasons=sig_reasons,
            )

        epoch = self._engine.status.current_ledger_epoch(allow_cached=True)

        # Act on the verified cold-root approval.
        if body.signed_record_type == "auth.mandate":
            self._apply_verified_mandate(body.signed_record, body.signature, rec_digest, epoch)
        elif body.signed_record_type in {"auth.policy_update", "client.rebind"}:
            self._apply_verified_policy_update(
                body.signed_record_type,
                body.signed_record,
                body.signature,
                status,
                epoch,
            )
        elif body.signed_record_type == "spine.owner_approval" and body.kind == "PROMOTION_APPROVAL":
            try:
                self._engine.memory.commit_owner_approved_promotion(
                    approval_request_digest=body.approval_request_digest,
                    owner_approval=body.signed_record,
                    owner_signature=body.signature,
                    ledger_epoch=epoch,
                )
            except HeadConflict as exc:
                # SPINE has recorded the conflict and consumed this approval.
                self._engine.store.resolve_approval(
                    approval_request_digest=body.approval_request_digest,
                    status="REJECTED",
                    rejection_note="REVISION_CONFLICT",
                )
                self._emit_approval_resolved(body.approval_request_digest, "REJECTED")
                raise ServiceProblemError(
                    code="REVISION_CONFLICT", status=409,
                    title="Promotion conflict", detail="the target head changed before approval",
                ) from exc

        updated = self._engine.store.resolve_approval(
            approval_request_digest=body.approval_request_digest,
            status="APPROVED",
            signed_record_type=body.signed_record_type,
            signed_record=body.signed_record,
            signature=body.signature,
            verified_cold_root_key_id=cold_root_key_id,
        )
        if not updated:
            raise ServiceProblemError(
                code="REVISION_CONFLICT",
                status=409,
                title="Approval Already Resolved",
                detail=f"approval request {body.approval_request_digest} was already resolved",
            )
        self._emit_approval_resolved(body.approval_request_digest, "APPROVED")
        ack = OwnerApprovalAck(
            approval_request_digest=body.approval_request_digest,
            accepted=True,
            status="APPROVED",
            verified_cold_root_key_id=cold_root_key_id,
            reason_codes=[],
        )
        self._engine.store.save_idempotency(
            "owner_approval", idempotency_key, body_digest, 200, ack.model_dump(mode="json")
        )
        return ack

    def _apply_verified_mandate(
        self,
        mandate_body: dict[str, Any],
        sig_block: dict[str, Any],
        m_digest: str,
        epoch: int,
    ) -> None:
        self._engine.store.save_mandate(
            mandate_digest=m_digest,
            mandate_id=mandate_body["mandate_id"],
            parent_digest=mandate_body["attenuation"]["parent_mandate_digest"],
            body=mandate_body,
            signature=sig_block,
            epoch=epoch,
            active=True,
            ledger_registered=False,
            ledger_registration_status="UNREGISTERED",
        )
        # Ruling 18 / Amendment 4: register the cold-root-signed mandate with the ledger
        # (zero-posting registration envelope) BEFORE any dispatch under it.
        reg_op_id = f"reg-mandate-{m_digest[5:21]}"
        reg_envelope = validate(
            "wwap.envelope",
            {
                "schema": "wwaa-poc/wwap.envelope/1",
                "v": 1,
                "type": "auth.mandate",
                "payload": mandate_body,
                "att": [sig_block],
            },
        )
        registered = False
        reg_status = "UNREGISTERED"
        reg_reasons: list[str] = []
        try:
            resp = self._engine.ledger.submit_ledger_op(
                LedgerOpRequest(
                    operation_id=reg_op_id,
                    envelope=reg_envelope,
                    await_finality=True,
                    wait_ms=self._engine.config.ledger_wait_ms,
                ),
                idempotency_key=f"idem-{reg_op_id}",
            )
        except LedgerClientError as exc:
            reg_status = "REJECTED" if exc.status_code < 500 else "UNKNOWN"
            reg_reasons = [r.value for r in exc.reason_codes] or [
                ReasonCode.VERIFICATION_UNAVAILABLE.value
            ]
        except Exception:
            reg_status = "UNKNOWN"
            reg_reasons = [ReasonCode.VERIFICATION_UNAVAILABLE.value]
        else:
            reg_status = resp.status
            reg_reasons = [r.value for r in resp.reason_codes]
            if resp.status == "FINAL":
                registered = True
        self._engine.store.update_mandate_registration(
            mandate_digest=m_digest,
            ledger_registered=registered,
            ledger_registration_status=reg_status,
            ledger_registration_op_id=reg_op_id,
            ledger_registration_reasons=reg_reasons,
        )

        # Record a SPINE revision for the approved mandate (object_id = mandate_id) so BOMs can cite it.
        rev = self._engine.memory.spine.capture(
            mandate_body["mandate_id"],
            {
                "mandate_id": mandate_body["mandate_id"],
                "mandate_digest": m_digest,
                "budget_authority_id": mandate_body["budget_authority_id"],
                "expires_at": mandate_body["expires_at"],
            },
            capabilities=("ingest",),
            author_principal=self._engine.account_id,
            purpose="protocol:mandate",
            compartment="PRIVATE",
            valid_from=format_index(epoch),
        )
        self._engine.store.set_meta(f"mandate_rev:{mandate_body['mandate_id']}", rev.revision_id)

    def _apply_verified_policy_update(
        self,
        record_type: str,
        policy_body: dict[str, Any],
        cold_sig: dict[str, Any],
        status: Any,
        epoch: int,
    ) -> None:
        """Apply a cold-root policy update ledger-FIRST, then isolated signer (Finding #7)."""
        update_digest = digest_text(record_digest(record_type, policy_body))
        new_epoch = parse_index(policy_body["policy_epoch"])
        current = status.active_update
        already_on_ledger = (
            current is not None
            and current["type"] == record_type
            and digest_text(record_digest(record_type, current["payload"])) == update_digest
        )
        request = self._engine.store.get_approval(update_digest)
        new_key = None if request is None else request["card"].get("new_delegate_key")
        keys: dict[str, Any] = {}
        if new_key is not None and not already_on_ledger:
            key_id = key_id_for_record(new_key)
            keys = {"new_keyset": keyset_with_new_key(status.keyset, key_id), "new_keys": {key_id: new_key}}
        # The signer takes the key that this keyset names, also when this node no longer has the request.
        new_keyset = keys.get("new_keyset", status.keyset) if record_type == "auth.policy_update" else None

        # 1. Commit to the ledger FIRST (skipping if owner-console or a prior retry already finalized it).
        checkpoint_seq: str | None = status.checkpoint_seq
        if not already_on_ledger:
            try:
                resp = self._engine.ledger.submit_policy_update(
                    PolicyUpdateRequest(
                        record_type=record_type,  # type: ignore[arg-type]
                        body=policy_body,
                        signature=cold_sig,
                        **keys,
                        await_finality=True,
                        wait_ms=self._engine.config.ledger_wait_ms,
                    ),
                    idempotency_key=f"idem-polupd-{update_digest[:24]}",
                )
            except LedgerClientError as exc:
                self._engine.store.save_policy_update_registration(
                    update_digest=update_digest,
                    record_type=record_type,
                    expected_policy_epoch=str(policy_body["expected_policy_epoch"]),
                    policy_epoch=str(policy_body["policy_epoch"]),
                    ledger_registration_status="UNKNOWN" if exc.status_code >= 500 else "REJECTED",
                    ledger_registration_reasons=(
                        [r.value for r in exc.reason_codes]
                        or [
                            ReasonCode.VERIFICATION_UNAVAILABLE.value
                            if exc.status_code >= 500
                            else ReasonCode.POLICY_EPOCH_CAS_CONFLICT.value
                        ]
                    ),
                )
                raise ServiceProblemError(
                    code="VERIFICATION_UNAVAILABLE" if exc.status_code >= 500 else "POLICY_EPOCH_CAS_CONFLICT",
                    status=exc.status_code,
                    title="Ledger Policy Update Failed",
                    detail=f"ledger rejected or failed policy update before signer advance: {exc}",
                    reason_codes=exc.reason_codes,
                    retryable=exc.status_code >= 500,
                ) from exc
            except Exception as exc:
                self._engine.store.save_policy_update_registration(
                    update_digest=update_digest,
                    record_type=record_type,
                    expected_policy_epoch=str(policy_body["expected_policy_epoch"]),
                    policy_epoch=str(policy_body["policy_epoch"]),
                    ledger_registration_status="UNKNOWN",
                    ledger_registration_reasons=[ReasonCode.VERIFICATION_UNAVAILABLE.value],
                )
                raise ServiceProblemError.from_reason(
                    ReasonCode.VERIFICATION_UNAVAILABLE,
                    f"ledger unavailable during policy update: {exc}",
                ) from exc
            if resp.status == "REJECTED":
                self._engine.store.save_policy_update_registration(
                    update_digest=update_digest,
                    record_type=record_type,
                    expected_policy_epoch=str(policy_body["expected_policy_epoch"]),
                    policy_epoch=str(policy_body["policy_epoch"]),
                    ledger_registration_status="REJECTED",
                    ledger_registration_reasons=[r.value for r in resp.reason_codes],
                )
                code = resp.reason_codes[0] if resp.reason_codes else ReasonCode.POLICY_EPOCH_CAS_CONFLICT
                raise ServiceProblemError.from_reason(code, "ledger rejected policy update")
            if resp.status != "FINAL":
                self._engine.store.save_policy_update_registration(
                    update_digest=update_digest,
                    record_type=record_type,
                    expected_policy_epoch=str(policy_body["expected_policy_epoch"]),
                    policy_epoch=str(policy_body["policy_epoch"]),
                    ledger_registration_status=resp.status,
                    ledger_registration_reasons=[r.value for r in resp.reason_codes],
                )
                raise ServiceProblemError.from_reason(
                    ReasonCode.VERIFICATION_UNAVAILABLE,
                    f"ledger policy update not yet finalized (status={resp.status})",
                )
            checkpoint_seq = self._checked_checkpoint(resp.checkpoint_seq, without_change=status.checkpoint_seq)

        self._engine.store.update_policy_update_registration(
            update_digest=update_digest,
            ledger_registration_status="FINAL",
            ledger_registration_reasons=(),
        )

        # 2. Only AFTER the ledger is finalized at new_epoch, advance the isolated signer.
        delegate_key_id = status.keyset["delegate_key_ids"][0]
        suite_id = status.keys[delegate_key_id]["suite_id"]
        ack_ctx = validate(
            "signed.context",
            {
                "schema": "wwaa-poc/signed.context/1",
                "protocol_id": "wwaa-poc",
                "profile_version": "1",
                "suite_id": suite_id,
                "execution_domain_digest": status.execution_domain_digest,
                "account_id": policy_body["account_id"],
                "policy_epoch": format_index(new_epoch),
                "authority_id": f"delegate-{self._engine.config.runtime_id}",
                "purpose": SignPurpose.POLICY_ACK.value,
                "audience": self._engine.genesis.ledger_issuer(),
                "operation_id": f"polupd-{new_epoch}-{secrets.token_hex(4)}",
                "nonce": secrets.token_bytes(32).hex(),
                "validity_and_fence": {
                    "not_before": format_index(epoch),
                    "expires_at": format_index(epoch + 168),
                    "writer_fence": policy_body.get("writer_fence"),
                },
                "keyset_commitment": policy_body.get("keyset_commitment", status.policy_state["keyset_commitment"]),
                "payload_digest": update_digest,
            },
        )
        sign_res = self._engine.signer.apply_policy_update(
            account_id=policy_body["account_id"],
            m=ack_ctx,
            policy_update=policy_body,
            cold_root_signature=cold_sig,
            new_keyset=new_keyset,
        )
        if not sign_res.ok:
            # Idempotent retry: accept if signer is already at new_epoch.
            stats_res = self._engine.signer.get_stats("delegate", account_id=policy_body["account_id"])
            signer_epoch = None if not stats_res.stats else str(stats_res.stats.get("policy_epoch"))
            if signer_epoch != format_index(new_epoch):
                raise ServiceProblemError.from_reason(
                    sign_res.code or ReasonCode.POLICY_EPOCH_CAS_CONFLICT,
                    "isolated signer refused policy update",
                )
        if new_keyset is not None:
            active = self._engine.signer.get_public("delegate", account_id=policy_body["account_id"])
            if active.key_id not in new_keyset["delegate_key_ids"]:
                raise ServiceProblemError.from_reason(
                    ReasonCode.KEY_NOT_IN_KEYSET, "the signer holds another working key than the owner enrolled"
                )
        new_epoch_str = format_index(new_epoch)
        # One transaction: a stop leaves the mark and the event, or neither. An approval that is
        # sent again after a stop finds the mark and tells nothing.
        with self._engine.store.write_tx():
            if self._engine.store.get_meta(_APPLIED_UPDATE) != update_digest:
                self._engine.store.set_meta(_APPLIED_UPDATE, update_digest)
                self._engine.store.set_meta("policy_epoch", new_epoch_str)
                self._engine.emit_event(
                    kind="policy.epoch_changed",
                    verification={
                        "verified": checkpoint_seq is not None,
                        "sender_authority_id": self._engine.genesis.ledger_issuer(),
                        "policy_epoch": new_epoch_str,
                        "checkpoint_seq": checkpoint_seq,
                    },
                    payload={"policy_epoch": new_epoch_str, "record_type": record_type},
                )
        if record_type == "client.rebind" and self._engine._standby:
            bound_account = policy_body.get("account_id")
            if isinstance(bound_account, str):
                self._engine.bind_runtime(bound_account)

    def _checked_checkpoint(self, reported_seq: str | None, *, without_change: str) -> str | None:
        """Sequence of a checked checkpoint that covers a change, or None.

        It is at or above the one that the ledger names, and later than the checkpoint at
        which this node still saw the account without the change.
        """
        if reported_seq is None:
            return None
        required_seq = max(parse_index(reported_seq), parse_index(without_change) + 1)
        try:
            latest = self._engine.status._covering_checkpoint(required_seq)
        except StatusUnavailableError:
            return None
        return str(latest.body["sequence"])

    def _emit_approval_resolved(self, approval_request_digest: str, status_val: str) -> None:
        row = self._engine.store.get_approval(approval_request_digest)
        if row is not None and row["kind"] == "ACTION_APPROVAL":
            # The draft that waits for this answer shows it too.
            op = self._engine.store.get_operation(row["card"]["operation_id"])
            if op is not None and op["stage"] == Stage.DRAFT.value:
                op["approval"] = self.get_approval_handoff(approval_request_digest).model_dump(mode="json")
                self._engine.store.save_operation(op)
        self._engine.emit_event(
            kind="approval.resolved",
            verification={
                "verified": True,
                "sender_authority_id": self._engine.account_id,
                "policy_epoch": self._engine.store.get_meta("policy_epoch", "1"),
                "checkpoint_seq": None,
            },
            payload={
                "approval_request_digest": approval_request_digest,
                "status": status_val,
            },
        )


__all__ = ["ApprovalManager"]

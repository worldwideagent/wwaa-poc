"""Sealed delivery creation and recipient-only opening via the isolated KEM socket.

- ``create_sealed`` evaluates a ``DELIVER_SEALED`` gate draft, verifies hold
  finality on ``term_cid``, seals opaque plaintext to the recipient's
  block-attested FrodoKEM-640-SHAKE public key using
  ``wwaa_core.wwap.seal_to_recipient``, signs the ``access.release`` envelope
  once on the delegate socket, and dispatches it to the recipient's border.
- ``open_sealed`` answers HTTP 404 ``NOT_FOUND`` for any node other than the
  named recipient (Ruling 9), checks hold finality on ``term_cid``, decapsulates
  exclusively through ``kem.sock`` (``KEM_DECAPSULATE``), and returns the
  decrypted plaintext once with ``Cache-Control: no-store`` (set by
  ``api_contract``). Plaintext is NEVER written to SQLite, SPINE, events, or logs.
"""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING

import httpx
from wwaa_core.actions import ActionKind
from wwaa_core.broker.effects import ProposedEffect
from wwaa_core.canonical import CanonicalError, dumps, loads_strict, parse_hex
from wwaa_core.dst import digest, digest_text, tag_for
from wwaa_core.errors import ApiErrorCode, Decision, ReasonCode, Stage, SubState
from wwaa_core.types import validate
from wwaa_core.wwap import (
    DeliveryError,
    MemoryNonceStore,
    operation_id_for_draft,
    seal_to_recipient,
)
from wwaa_core.wwap import open_sealed as wwap_open_sealed
from wwaa_core.wwap.messages import sealed_delivery as build_sealed_envelope

from wwaa_services.agent_node.api_contract import (
    CLOSED_HOLD_STATES,
    ApiProblemError,
    CallerAuth,
    DraftIntentRequest,
    DraftProposedParams,
    SealedCreateRequest,
    SealedCreateResponse,
    SealedOpenRequest,
    SealedOpenResponse,
)
from wwaa_services.agent_node.border_contract import ServiceClientError
from wwaa_services.agent_node.runtime.status import StatusUnavailableError

if TYPE_CHECKING:
    from wwaa_services.agent_node.runtime.engine import AgentNodeEngine


class SealedManager:
    """Seals and opens opaque access payloads without persisting plaintext."""

    def __init__(self, engine: AgentNodeEngine) -> None:
        self._engine = engine

    def _has_finalized_hold(self, term_cid: str) -> bool:
        """Return True only when at least one hold for ``term_cid`` is finalized on the ledger."""
        # Check known holds on this node first, refreshing from the ledger.
        known = self._engine.store.list_known_holds(term_cid=term_cid)
        if known:
            for row in known:
                try:
                    lh = self._engine.ledger.get_ledger_hold(row["hold_id"])
                    if lh.state in {"OPEN", "FROZEN", *CLOSED_HOLD_STATES}:
                        return True
                except Exception:
                    continue
        # Fallback: inspect pinned terms hold lines directly on the ledger.
        pinned = self._engine.store.get_pinned_terms(term_cid)
        if pinned is not None:
            for line in pinned["terms"].get("holds", []):
                try:
                    lh = self._engine.ledger.get_ledger_hold(line["hold_id"])
                    if lh.term_cid == term_cid and lh.state in {"OPEN", "FROZEN", *CLOSED_HOLD_STATES}:
                        return True
                except Exception:
                    continue
        return False

    def create_sealed(
        self,
        caller: CallerAuth,
        body: SealedCreateRequest,
        *,
        idempotency_key: str,
    ) -> SealedCreateResponse:
        """Gate-check, FrodoKEM-seal, sign, and dispatch an ``access.release`` envelope."""
        # Hash only non-plaintext metadata + digest of plaintext for idempotency (never persist plaintext).
        body_digest = digest_text(digest(tag_for("sealed.kdf"), dumps(body.model_dump(mode="json"))))
        cached = self._engine.check_idempotency("create_sealed", idempotency_key, body_digest)
        if cached is not None:
            return SealedCreateResponse.model_validate(cached)

        if not self._has_finalized_hold(body.term_cid):
            unfinal_hex = digest(
                tag_for("sealed.kdf"),
                dumps({"unfinal": True, "idem": idempotency_key, "body": body_digest}),
            ).hex()
            resp = SealedCreateResponse(
                sealed_id=None,
                operation_id=f"sealed-unfinal-{unfinal_hex[:24]}",
                decision=Decision.DENY,
                sub_state=None,
                reason_codes=[ReasonCode.TERMS_NOT_PINNED],
                stage=Stage.DENIED,
                signer_invoked=False,
            )
            self._engine.store.save_idempotency(
                "create_sealed", idempotency_key, body_digest, 202, resp.model_dump(mode="json")
            )
            return resp

        # Gate check via the deterministic broker on the pre-built FrodoKEM-sealed ProposedEffect (Ruling 14).
        purpose = self._resolve_sealed_purpose()
        data_scope = self._resolve_sealed_data_scope()
        # Deterministic proposal_id derived from (idempotency_key, body_digest) for crash-safe retries (Finding #21).
        det_hex = digest(tag_for("sealed.kdf"), dumps({"idem": idempotency_key, "body": body_digest})).hex()
        draft_req = DraftIntentRequest(
            proposal_id=f"sealed-{det_hex[:24]}",
            action_kind=ActionKind.DELIVER_SEALED,
            purpose=purpose,
            data_scope=data_scope,
            recipient_authority_id=body.recipient_authority_id,
            proposed_params=DraftProposedParams(term_cid=body.term_cid, in_reply_to=body.in_reply_to),
            expires_at=body.valid_expires_at,
            source_manifest_digest=None,
        )
        wire_draft = self._engine.gate_runner._to_wire_draft(draft_req, app_id=caller.app_id)
        op_id = operation_id_for_draft(wire_draft)
        sealed_id = f"sealed-{op_id[:24]}"

        # Check existing operation row before sealing/gating/signing (crash recovery / dedup).
        existing_op = self._engine.store.get_operation(op_id)
        if existing_op is not None and existing_op["stage"] in {
            Stage.CONFIRMED.value,
            Stage.SETTLED.value,
            Stage.DENIED.value,
            Stage.UNKNOWN.value,
        }:
            resp = SealedCreateResponse(
                sealed_id=sealed_id if existing_op["stage"] in {Stage.CONFIRMED.value, Stage.SETTLED.value, Stage.UNKNOWN.value} else None,
                operation_id=op_id,
                decision=Decision(existing_op["decision"]),
                sub_state=None if existing_op["sub_state"] is None else SubState(existing_op["sub_state"]),
                reason_codes=[ReasonCode(r) for r in existing_op["reason_codes"]],
                stage=Stage(existing_op["stage"]),
                signer_invoked=bool(existing_op["signer_invoked"]),
            )
            self._engine.store.save_idempotency(
                "create_sealed", idempotency_key, body_digest, 202, resp.model_dump(mode="json")
            )
            return resp

        if (
            existing_op is not None
            and existing_op["stage"] == Stage.DISPATCHED.value
            and existing_op.get("dispatched_envelope") is not None
        ):
            peer_client = self._engine.peer_client_for(body.recipient_authority_id)
            if peer_client is None:
                resp = SealedCreateResponse(
                    sealed_id=None,
                    operation_id=op_id,
                    decision=Decision.INDETERMINATE,
                    sub_state=SubState.PENDING,
                    reason_codes=[ReasonCode.VERIFICATION_UNAVAILABLE],
                    stage=Stage.UNKNOWN,
                    signer_invoked=True,
                )
                self._engine.store.save_idempotency(
                    "create_sealed", idempotency_key, body_digest, 202, resp.model_dump(mode="json")
                )
                return resp
            op_record = dict(existing_op)
            signed_env = existing_op["dispatched_envelope"]
            intent_digest = str(existing_op["action_intent_digest"])
            ledger_epoch = self._engine.status.current_ledger_epoch(allow_cached=True)
        else:
            # Look up recipient's attested FrodoKEM key and build ProposedEffect BEFORE gate evaluation.
            try:
                recip_status = self._engine.status.get_account_status(
                    body.recipient_authority_id, respect_pause=False
                )
            except StatusUnavailableError as exc:
                raise ApiProblemError.from_api_error(
                    ApiErrorCode.VERIFICATION_UNAVAILABLE,
                    f"attested recipient status unavailable: {exc}",
                ) from exc

            kem_key_id = recip_status.keyset.get("kem_key_id")
            if not kem_key_id or kem_key_id not in recip_status.keys:
                raise ApiProblemError.from_api_error(
                    ApiErrorCode.VERIFICATION_UNAVAILABLE,
                    f"recipient {body.recipient_authority_id} has no attested KEM key",
                )
            kem_pk_bytes = parse_hex(recip_status.keys[kem_key_id]["public_key"])
            plaintext_bytes = dumps(dict(body.plaintext))
            box = seal_to_recipient(
                recipient_kem_public_key=kem_pk_bytes,
                plaintext=plaintext_bytes,
                term_cid=body.term_cid,
                operation_id=op_id,
                recipient_key_id=kem_key_id,
            )
            unsigned_env = build_sealed_envelope(
                order_ref=body.term_cid,
                sender_authority_id=self._engine.account_id,
                recipient_authority_id=body.recipient_authority_id,
                resource_ref=body.resource_ref or body.term_cid,
                not_before=body.valid_not_before,
                expires_at=body.valid_expires_at,
                revocation_rule_digest=body.term_cid,
                box=box,
            )
            proposed = ProposedEffect(
                payload_type="access.release",
                payload=unsigned_env["payload"],
                audience=body.recipient_authority_id,
            )
            gate_eval, eval_op_id, ledger_epoch, _mandate_chain, _target_kind, account_state = (
                self._engine.gate_runner.evaluate_only(
                    draft_req,
                    proposed_effect=proposed,
                    app_id=caller.app_id,
                )
            )
            assert eval_op_id == op_id

            if gate_eval.decision is not Decision.ALLOW:
                self._engine.store.append_flow_log(
                    operation_id=op_id,
                    proposal_id=draft_req.proposal_id,
                    action_kind=ActionKind.DELIVER_SEALED.value,
                    decision=gate_eval.decision.value,
                    sub_state=None if gate_eval.sub_state is None else gate_eval.sub_state.value,
                    reason_codes=[r.value for r in gate_eval.reason_codes],
                    stage=Stage.DENIED.value if gate_eval.decision is Decision.DENY else Stage.DRAFT.value,
                    action_intent_digest=gate_eval.decision_record["action_intent_digest"],
                    term_cid=body.term_cid,
                    signer_invoked=False,
                    epoch=ledger_epoch,
                )
                resp = SealedCreateResponse(
                    sealed_id=None,
                    operation_id=op_id,
                    decision=gate_eval.decision,
                    sub_state=gate_eval.sub_state,
                    reason_codes=list(gate_eval.reason_codes),
                    stage=Stage.DENIED if gate_eval.decision is Decision.DENY else Stage.DRAFT,
                    signer_invoked=False,
                )
                self._engine.store.save_idempotency(
                    "create_sealed", idempotency_key, body_digest, 202, resp.model_dump(mode="json")
                )
                return resp

            # Verify peer border route exists BEFORE signing (Finding #18).
            peer_client = self._engine.peer_client_for(body.recipient_authority_id)
            if peer_client is None:
                resp = SealedCreateResponse(
                    sealed_id=None,
                    operation_id=op_id,
                    decision=Decision.INDETERMINATE,
                    sub_state=SubState.PENDING,
                    reason_codes=[ReasonCode.VERIFICATION_UNAVAILABLE],
                    stage=Stage.DRAFT,
                    signer_invoked=False,
                )
                self._engine.store.save_idempotency(
                    "create_sealed", idempotency_key, body_digest, 202, resp.model_dump(mode="json")
                )
                return resp

            assert gate_eval.signed_context is not None
            assert gate_eval.effect_payload_type == "access.release"
            assert gate_eval.effect_payload is not None
            intent_digest = gate_eval.decision_record["action_intent_digest"]

            # Persist RESERVED operation row BEFORE signing (plaintext is NEVER stored).
            op_record = {
                "operation_id": op_id,
                "original_operation_id": op_id,
                "proposal_id": draft_req.proposal_id,
                "action_kind": ActionKind.DELIVER_SEALED.value,
                "decision": Decision.ALLOW.value,
                "sub_state": None,
                "reason_codes": [],
                "stage": Stage.RESERVED.value,
                "action_intent_digest": intent_digest,
                "term_cid": body.term_cid,
                "exposure": [],
                "receipts": [],
                "approval": None,
                "signer_invoked": False,
                "reconciled": False,
                "bom_revision_digest": None,
                "budget_reservation": None,
                "dispatched_envelope": None,
                "target_kind": "border_spine",
                "target_endpoint": body.recipient_authority_id,
                "recorded_epoch": ledger_epoch,
            }
            if existing_op is None:
                self._engine.store.save_operation(op_record)

            # Hand the exact unchanged GateEvaluation to sign_gated_send (Ruling 14).
            sign_res = self._engine.signer.sign_gated_send(
                gate_eval,
                account_id=self._engine.account_id,
                public_keys=account_state.keys if account_state is not None else None,
            )
            if not sign_res.ok or sign_res.signature is None or sign_res.key_id is None:
                self._engine.store.increment_counter("signer_refuse_count")
                code = sign_res.code or ReasonCode.VERIFICATION_UNAVAILABLE
                op_record["stage"] = Stage.DENIED.value
                op_record["decision"] = Decision.DENY.value
                op_record["reason_codes"] = [code.value]
                op_record["signer_invoked"] = True
                self._engine.store.save_operation(op_record)
                resp = SealedCreateResponse(
                    sealed_id=None,
                    operation_id=op_id,
                    decision=Decision.DENY,
                    sub_state=None,
                    reason_codes=[code],
                    stage=Stage.DENIED,
                    signer_invoked=True,
                )
                self._engine.store.save_idempotency(
                    "create_sealed", idempotency_key, body_digest, 202, resp.model_dump(mode="json")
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
            # Persist DISPATCHED + ciphertext-only signed_env BEFORE network dispatch.
            with self._engine.store.write_tx():
                self._engine.store.increment_counter("allow_count")
                self._engine.store.increment_counter("signer_accept_count")
                op_record["stage"] = Stage.DISPATCHED.value
                op_record["signer_invoked"] = True
                op_record["dispatched_envelope"] = signed_env
                self._engine.store.save_operation(op_record)

        # Dispatch ciphertext-only signed access.release envelope to recipient's border.
        final_stage = Stage.CONFIRMED
        final_decision = Decision.ALLOW
        final_sub_state: SubState | None = None
        final_reasons: list[ReasonCode] = []
        try:
            border_resp = peer_client.post_spine_episode(signed_env)
            if not border_resp.accepted:
                final_stage = Stage.UNKNOWN
                final_decision = Decision.INDETERMINATE
                final_sub_state = SubState.PENDING
                final_reasons = [ReasonCode.EFFECT_UNKNOWN]
        except (ServiceClientError, httpx.HTTPError, OSError, TimeoutError) as exc:
            logging.getLogger(__name__).warning("sealed delivery dispatch failed for %s: %s", op_id, exc)
            final_stage = Stage.UNKNOWN
            final_decision = Decision.INDETERMINATE
            final_sub_state = SubState.PENDING
            final_reasons = [ReasonCode.EFFECT_UNKNOWN]

        op_record["stage"] = final_stage.value
        op_record["decision"] = final_decision.value
        op_record["sub_state"] = None if final_sub_state is None else final_sub_state.value
        op_record["reason_codes"] = [r.value for r in final_reasons]
        self._engine.store.save_operation(op_record)

        self._engine.store.append_flow_log(
            operation_id=op_id,
            proposal_id=draft_req.proposal_id,
            action_kind=ActionKind.DELIVER_SEALED.value,
            decision=final_decision.value,
            sub_state=None if final_sub_state is None else final_sub_state.value,
            reason_codes=[r.value for r in final_reasons],
            stage=final_stage.value,
            action_intent_digest=intent_digest,
            term_cid=body.term_cid,
            signer_invoked=True,
            epoch=ledger_epoch,
        )
        policy_epoch = str(
            signed_env["att"][0]["ctx"]["policy_epoch"]
            if isinstance(signed_env, dict) and signed_env.get("att")
            else self._engine.store.get_meta("policy_epoch", "1")
        )
        self._engine.emit_event(
            kind="operation.updated",
            operation_id=op_id,
            term_cid=body.term_cid,
            verification={
                "verified": True,
                "sender_authority_id": self._engine.account_id,
                "policy_epoch": policy_epoch,
                "checkpoint_seq": None,
            },
            payload={
                "operation_id": op_id,
                "action_kind": ActionKind.DELIVER_SEALED.value,
                "stage": final_stage.value,
                "decision": final_decision.value,
            },
        )
        resp = SealedCreateResponse(
            sealed_id=sealed_id,
            operation_id=op_id,
            decision=final_decision,
            sub_state=final_sub_state,
            reason_codes=final_reasons,
            stage=final_stage,
            signer_invoked=True,
        )
        self._engine.store.save_idempotency(
            "create_sealed", idempotency_key, body_digest, 202, resp.model_dump(mode="json")
        )
        return resp

    def open_sealed(
        self,
        caller: CallerAuth,
        sealed_id: str,
        body: SealedOpenRequest,
        *,
        idempotency_key: str,
    ) -> SealedOpenResponse:
        """Open a sealed delivery addressed to this node's owner only (Ruling 9).

        Answers HTTP 404 ``NOT_FOUND`` for any node other than the named
        recipient. Decapsulates inside ``kem.sock`` and never persists or logs
        the opened plaintext.
        """
        record = self._engine.store.get_sealed_delivery(sealed_id)
        if record is None or record["recipient_authority_id"] != self._engine.account_id:
            raise ApiProblemError.not_found(f"sealed delivery {sealed_id} not found")

        term_cid = record["term_cid"]
        if not self._has_finalized_hold(term_cid):
            raise ApiProblemError.from_api_error(
                ApiErrorCode.VERIFICATION_UNAVAILABLE,
                "cannot open sealed delivery before its hold is finalized on the ledger",
            )

        envelope = record["envelope"]
        sender_id = record["sender_authority_id"]
        try:
            sender_snap, ledger_epoch = self._engine.status.get_peer_envelope_snapshot(sender_id)
            my_status = self._engine.status.get_account_status(self._engine.account_id, respect_pause=False)
        except StatusUnavailableError as exc:
            raise ApiProblemError.from_api_error(
                ApiErrorCode.VERIFICATION_UNAVAILABLE,
                f"attested status unavailable for sealed open: {exc}",
            ) from exc

        my_kem_key_id = my_status.keyset.get("kem_key_id")
        if not my_kem_key_id:
            raise ApiProblemError.from_api_error(
                ApiErrorCode.VERIFICATION_UNAVAILABLE,
                "local account has no attested KEM key",
            )

        sender_key_id = envelope["att"][0]["key_id"]
        sender_key_rec = sender_snap.keys.get(sender_key_id)
        if sender_key_rec is None:
            raise ApiProblemError.from_api_error(
                ApiErrorCode.VERIFICATION_UNAVAILABLE,
                "sender signing key not found in attested snapshot",
            )

        def _decapsulate(ct_bytes: bytes) -> bytes:
            res = self._engine.signer.kem_decapsulate(
                account_id=self._engine.account_id,
                kem_ciphertext=ct_bytes,
                envelope=envelope,
                sender_key=sender_key_rec,
            )
            if not res.ok or res.shared_secret is None:
                self._engine.store.increment_counter("kem_refuse_count")
                raise DeliveryError(f"KEM decapsulation refused: {res.code}")
            self._engine.store.increment_counter("kem_accept_count")
            return res.shared_secret

        try:
            plaintext_bytes = wwap_open_sealed(
                envelope,
                snapshot=sender_snap,
                audience=self._engine.account_id,
                ledger_epoch=ledger_epoch,
                nonce_store=MemoryNonceStore(),
                decapsulate=_decapsulate,
                term_cid=term_cid,
                operation_id=record["operation_id"],
                recipient_key_id=my_kem_key_id,
            )
            decoded = loads_strict(plaintext_bytes, reject_noncanonical=True)
        except (DeliveryError, CanonicalError) as exc:
            raise ApiProblemError.from_api_error(
                ApiErrorCode.VERIFICATION_UNAVAILABLE,
                f"sealed delivery could not be opened: {exc}",
            ) from exc

        if not isinstance(decoded, dict):
            raise ApiProblemError.from_api_error(
                ApiErrorCode.SCHEMA_INVALID,
                "sealed delivery plaintext must decode to a JSON object",
            )

        self._engine.store.mark_sealed_opened(sealed_id)
        return SealedOpenResponse(
            sealed_id=sealed_id,
            term_cid=term_cid,
            sender_authority_id=sender_id,
            episode_digest=record["episode_digest"],
            plaintext=decoded,
        )

    def _resolve_sealed_purpose(self) -> str:
        mandates = self._engine.store.list_mandates(active_only=True, registered_only=True)
        if not mandates:
            mandates = self._engine.store.list_mandates(active_only=True)
        for m in mandates:
            if ActionKind.DELIVER_SEALED.value in m["body"]["allowed_actions"]:
                rules = m["body"]["purpose_rules"]
                if rules:
                    return str(rules[0])
        return "protocol:sealed_delivery"

    def _resolve_sealed_data_scope(self) -> list[str]:
        mandates = self._engine.store.list_mandates(active_only=True, registered_only=True)
        if not mandates:
            mandates = self._engine.store.list_mandates(active_only=True)
        for m in mandates:
            if ActionKind.DELIVER_SEALED.value in m["body"]["allowed_actions"]:
                scopes = m["body"]["data_scope"]
                if scopes:
                    return [str(scopes[0])]
        return ["protocol:sealed_payload"]


__all__ = ["SealedManager"]

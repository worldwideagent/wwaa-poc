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

import secrets
from typing import TYPE_CHECKING

from wwaa_core.actions import ActionKind
from wwaa_core.canonical import CanonicalError, dumps, loads_strict, parse_hex
from wwaa_core.dst import digest, digest_text, tag_for
from wwaa_core.errors import ApiErrorCode, Decision, ReasonCode, Stage
from wwaa_core.wwap import (
    DeliveryError,
    MemoryNonceStore,
    attach_signature,
    prepare_signed_context,
    seal_to_recipient,
)
from wwaa_core.wwap import open_sealed as wwap_open_sealed
from wwaa_core.wwap.messages import sealed_delivery as build_sealed_envelope

from wwaa_services.agent_node.api_contract import (
    ApiProblemError,
    CallerAuth,
    DraftIntentRequest,
    DraftProposedParams,
    SealedCreateRequest,
    SealedCreateResponse,
    SealedOpenRequest,
    SealedOpenResponse,
)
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
                    if lh.state in {"OPEN", "FROZEN", "SETTLED", "RELEASED"}:
                        return True
                except Exception:
                    continue
        # Fallback: inspect pinned terms hold lines directly on the ledger.
        pinned = self._engine.store.get_pinned_terms(term_cid)
        if pinned is not None:
            for line in pinned["terms"].get("holds", []):
                try:
                    lh = self._engine.ledger.get_ledger_hold(line["hold_id"])
                    if lh.term_cid == term_cid and lh.state in {"OPEN", "FROZEN", "SETTLED", "RELEASED"}:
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
            return SealedCreateResponse(
                sealed_id=None,
                operation_id=f"sealed-unfinal-{secrets.token_hex(6)}",
                decision=Decision.DENY,
                sub_state=None,
                reason_codes=[ReasonCode.TERMS_NOT_PINNED],
                stage=Stage.DENIED,
                signer_invoked=False,
            )

        # Gate check via the deterministic broker before touching the signer.
        purpose = self._resolve_sealed_purpose()
        data_scope = self._resolve_sealed_data_scope()
        draft_req = DraftIntentRequest(
            proposal_id=f"sealed-{secrets.token_hex(6)}",
            action_kind=ActionKind.DELIVER_SEALED,
            purpose=purpose,
            data_scope=data_scope,
            recipient_authority_id=body.recipient_authority_id,
            proposed_params=DraftProposedParams(term_cid=body.term_cid, in_reply_to=body.in_reply_to),
            expires_at=body.valid_expires_at,
            source_manifest_digest=None,
        )
        gate_eval, op_id, ledger_epoch, _mandate_chain = self._engine.gate_runner.evaluate_only(
            draft_req,
            zero_amount=True,
        )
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

        # Look up the recipient's block-attested FrodoKEM public key from the ledger.
        try:
            recip_status = self._engine.status.get_account_status(
                body.recipient_authority_id, respect_pause=False
            )
            my_status = self._engine.status.get_account_status(self._engine.account_id, respect_pause=False)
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

        assert gate_eval.signed_context is not None
        material = prepare_signed_context(
            suite_id=gate_eval.signed_context["suite_id"],
            execution_domain_digest=my_status.execution_domain_digest,
            account_id=self._engine.account_id,
            policy_epoch=my_status.policy_state["policy_epoch"],
            authority_id=gate_eval.signed_context["authority_id"],
            audience=body.recipient_authority_id,
            operation_id=op_id,
            nonce=parse_hex(gate_eval.signed_context["nonce"]),
            not_before=body.valid_not_before,
            expires_at=body.valid_expires_at,
            keyset_commitment=my_status.policy_state["keyset_commitment"],
            payload_type="access.release",
            payload=unsigned_env["payload"],
            writer_fence=my_status.active_writer_fence,
        )

        self._engine.store.increment_counter("allow_count")
        sign_res = self._engine.signer.sign_wwap_envelope(
            account_id=self._engine.account_id,
            m=material.canonical_bytes,
            payload_type="access.release",
            payload=unsigned_env["payload"],
        )
        if not sign_res.ok or sign_res.signature is None or sign_res.key_id is None:
            self._engine.store.increment_counter("signer_refuse_count")
            code = sign_res.code or ReasonCode.VERIFICATION_UNAVAILABLE
            return SealedCreateResponse(
                sealed_id=None,
                operation_id=op_id,
                decision=Decision.DENY,
                sub_state=None,
                reason_codes=[code],
                stage=Stage.DENIED,
                signer_invoked=True,
            )
        self._engine.store.increment_counter("signer_accept_count")
        signed_env = attach_signature(
            unsigned_env,
            material,
            key_id=sign_res.key_id,
            signature=sign_res.signature,
        )

        sealed_id = f"sealed-{op_id[:24]}"
        # Dispatch ciphertext-only signed access.release envelope to recipient's border.
        peer_client = self._engine.peer_client_for(body.recipient_authority_id)
        if peer_client is not None:
            peer_client.post_spine_episode(signed_env)

        self._engine.store.append_flow_log(
            operation_id=op_id,
            proposal_id=draft_req.proposal_id,
            action_kind=ActionKind.DELIVER_SEALED.value,
            decision=Decision.ALLOW.value,
            sub_state=None,
            reason_codes=[],
            stage=Stage.CONFIRMED.value,
            action_intent_digest=gate_eval.decision_record["action_intent_digest"],
            term_cid=body.term_cid,
            signer_invoked=True,
            epoch=ledger_epoch,
        )
        resp = SealedCreateResponse(
            sealed_id=sealed_id,
            operation_id=op_id,
            decision=Decision.ALLOW,
            sub_state=None,
            reason_codes=[],
            stage=Stage.CONFIRMED,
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
                self._engine.store.increment_counter("signer_refuse_count")
                raise DeliveryError(f"KEM decapsulation refused: {res.code}")
            self._engine.store.increment_counter("signer_accept_count")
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
        mandates = self._engine.store.list_mandates(active_only=True)
        for m in mandates:
            if ActionKind.DELIVER_SEALED.value in m["body"]["allowed_actions"]:
                rules = m["body"]["purpose_rules"]
                if rules:
                    return str(rules[0])
        return "protocol:sealed_delivery"

    def _resolve_sealed_data_scope(self) -> list[str]:
        mandates = self._engine.store.list_mandates(active_only=True)
        for m in mandates:
            if ActionKind.DELIVER_SEALED.value in m["body"]["allowed_actions"]:
                scopes = m["body"]["data_scope"]
                if scopes:
                    return [str(scopes[0])]
        return ["protocol:sealed_payload"]


__all__ = ["SealedManager"]

"""Inbound WWAP border verification, Episode capture, and event emission.

Every inbound envelope on the mesh listener (port 7000) is verified with
``wwaa_core.wwap.verify_envelope`` against the sender's block-attested ledger
snapshot (never trusting keys or epochs inside the envelope). A stale watermark
answers ``INDETERMINATE / STATUS_WATERMARK_STALE`` (HTTP 503). Admitted
envelopes are captured exclusively as unpromoted SPINE ``EPISODES`` and
surfaced to the owner's application via the pull-based event feed.
"""

from __future__ import annotations

import logging
import secrets
from typing import TYPE_CHECKING, Any

from wwaa_core.canonical import parse_amount, parse_index
from wwaa_core.dst import digest_text
from wwaa_core.errors import Decision, ReasonCode, Stage
from wwaa_core.types import SchemaError, record_digest, validate
from wwaa_core.vouch.holds import carry_buffer
from wwaa_core.wwap import (
    attach_signature,
    prepare_signed_context,
    verify_cosigned,
    verify_envelope,
)
from wwaa_core.wwap import pin as pin_terms
from wwaa_core.wwap.envelope import payload_digest_for
from wwaa_core.wwap.messages import hold_instruction as build_hold_instruction_env

from wwaa_services.agent_node.border_contract import (
    BorderEnvelopeResponse,
    BorderNotificationsResponse,
    BorderOperationStatusResponse,
    ServiceProblemError,
)
from wwaa_services.agent_node.runtime.status import StatusUnavailableError
from wwaa_services.ledger_node.contract import LedgerOpRequest

if TYPE_CHECKING:
    from wwaa_services.agent_node.runtime.engine import AgentNodeEngine


def _reason_from_str(code: str | None) -> ReasonCode:
    if code is None:
        return ReasonCode.VERIFICATION_UNAVAILABLE
    try:
        return ReasonCode(code)
    except ValueError:
        return ReasonCode.EVIDENCE_SIGNATURE_INVALID


class BorderIntake:
    """Admits, verifies, captures, and routes inbound peer WWAP envelopes."""

    def __init__(self, engine: AgentNodeEngine) -> None:
        self._engine = engine

    def handle_envelope(self, channel: str, envelope: dict[str, Any]) -> BorderEnvelopeResponse:
        """Verify one inbound ``wwap.envelope`` against attested ledger state."""
        att = envelope.get("att") or []
        if len(att) != 1:
            raise ServiceProblemError.from_reason(
                ReasonCode.EVIDENCE_SIGNATURE_INVALID,
                "inbound WWAP envelope must carry exactly one signature block",
            )
        ctx = att[0]["ctx"]
        sender_account_id: str = ctx["account_id"]
        operation_id: str = ctx["operation_id"]

        try:
            sender_snapshot, ledger_epoch = self._engine.status.get_peer_envelope_snapshot(
                sender_account_id
            )
        except StatusUnavailableError as exc:
            raise ServiceProblemError.from_reason(
                ReasonCode.STATUS_WATERMARK_STALE,
                f"attested sender status unavailable: {exc}",
                operation_id=operation_id,
            ) from exc

        result = verify_envelope(
            envelope,
            snapshot=sender_snapshot,
            audience=self._engine.account_id,
            ledger_epoch=ledger_epoch,
            nonce_store=self._engine.nonce_store,
        )
        if result.decision is Decision.INDETERMINATE:
            raise ServiceProblemError.from_reason(
                _reason_from_str(result.reason_code),
                f"border halted with INDETERMINATE ({result.reason_code})",
                operation_id=result.operation_id or operation_id,
            )
        if result.decision is not Decision.ALLOW or result.envelope is None:
            raise ServiceProblemError.from_reason(
                _reason_from_str(result.reason_code),
                f"border rejected inbound envelope ({result.reason_code})",
                operation_id=result.operation_id or operation_id,
            )

        env = result.envelope
        env_type: str = env["type"]
        payload: dict[str, Any] = env["payload"]
        sender_policy_epoch = str(sender_snapshot.policy_state["policy_epoch"])

        episode_digest, reply_envelope = self._process_admitted(
            channel=channel,
            env_type=env_type,
            payload=payload,
            envelope=env,
            sender_account_id=sender_account_id,
            sender_policy_epoch=sender_policy_epoch,
            operation_id=operation_id,
            ledger_epoch=ledger_epoch,
        )

        self._engine.store.append_border_notification(
            operation_id=operation_id,
            envelope_type=env_type,
            envelope=env,
        )
        return BorderEnvelopeResponse(
            accepted=True,
            operation_id=operation_id,
            stage=Stage.CONFIRMED,
            decision=Decision.ALLOW,
            sub_state=None,
            reason_codes=[],
            episode_digest=episode_digest,
            reply_envelope=reply_envelope,
        )

    def _process_admitted(
        self,
        *,
        channel: str,
        env_type: str,
        payload: dict[str, Any],
        envelope: dict[str, Any],
        sender_account_id: str,
        sender_policy_epoch: str,
        operation_id: str,
        ledger_epoch: int,
    ) -> tuple[str, dict[str, Any] | None]:
        verification = {
            "verified": True,
            "sender_authority_id": sender_account_id,
            "policy_epoch": sender_policy_epoch,
            "checkpoint_seq": None,
        }
        reply_envelope: dict[str, Any] | None = None

        if env_type == "route.advert":
            purpose = payload["coarse_scope"]
            synopsis = payload.get("app_synopsis") or {}
            term_cid: str | None = None
            if isinstance(synopsis, dict) and isinstance(synopsis.get("terms"), dict):
                term_cid = self._ingest_embedded_terms(
                    synopsis["terms"],
                    declared_term_cid=synopsis.get("term_cid"),
                    sender_account_id=sender_account_id,
                    ledger_epoch=ledger_epoch,
                )
            rev = self._engine.memory.capture_border_episode(
                object_id=f"advert-{payload['topic']}",
                payload=payload,
                author_principal=sender_account_id,
                purpose=purpose,
                valid_from=ledger_epoch,
            )
            self._engine.store.save_advert(
                advert_id=f"{sender_account_id}:{payload['topic']}:{payload['revision']}",
                term_cid=term_cid,
                issuer_account_id=sender_account_id,
                advert_payload=payload,
                episode_digest=rev.revision_id,
                epoch=ledger_epoch,
            )
            self._engine.emit_event(
                kind="episode.captured",
                operation_id=operation_id,
                episode_id=rev.revision_id,
                term_cid=term_cid,
                verification=verification,
                payload={"envelope_type": env_type, "purpose": purpose, "term_cid": term_cid},
            )
            return rev.revision_id, None

        if env_type == "route.interest":
            purpose = payload["coarse_scope"]
            rev = self._engine.memory.capture_border_episode(
                object_id=f"interest-{operation_id[:24]}",
                payload=payload,
                author_principal=sender_account_id,
                purpose=purpose,
                valid_from=ledger_epoch,
            )
            self._engine.emit_event(
                kind="request.quote",
                operation_id=operation_id,
                episode_id=rev.revision_id,
                verification=verification,
                payload={
                    "topic_prefix": payload["topic_prefix"],
                    "coarse_scope": purpose,
                    "max_results": payload["max_results"],
                },
            )
            # If this node already published a signed route.advert, attach it as a read-only reply.
            saved_reply = self._engine.store.get_meta("latest_signed_advert_envelope")
            if saved_reply:
                from wwaa_core.canonical import loads_strict

                reply_envelope = loads_strict(saved_reply.encode("utf-8"), reject_noncanonical=True)
            return rev.revision_id, reply_envelope

        if env_type == "commerce.quote":
            term_cid = payload["term_cid"]
            purpose = payload["lines"][0]["label"] if payload.get("lines") else "protocol:quote"
            quote_digest = payload_digest_for("commerce.quote", payload)
            rev = self._engine.memory.capture_border_episode(
                object_id=f"quote-{quote_digest[5:21]}",
                payload=payload,
                author_principal=sender_account_id,
                purpose=purpose,
                valid_from=ledger_epoch,
                valid_to=parse_index(payload["expires_at"]),
            )
            self._engine.store.save_quote(
                quote_digest=quote_digest,
                term_cid=term_cid,
                issuer_account_id=sender_account_id,
                quote_payload=payload,
                episode_digest=rev.revision_id,
                epoch=ledger_epoch,
            )
            self._engine.emit_event(
                kind="episode.captured",
                operation_id=operation_id,
                episode_id=rev.revision_id,
                term_cid=term_cid,
                verification=verification,
                payload={
                    "envelope_type": env_type,
                    "purpose": purpose,
                    "term_cid": term_cid,
                    "quote_digest": quote_digest,
                },
            )
            return rev.revision_id, None

        if env_type == "commerce.acceptance":
            rev = self._engine.memory.capture_border_episode(
                object_id=f"acceptance-{operation_id[:24]}",
                payload=payload,
                author_principal=sender_account_id,
                purpose="protocol:acceptance",
                valid_from=ledger_epoch,
            )
            quote_row = self._find_quote_by_digest(payload["quote_digest"])
            term_cid = quote_row["term_cid"] if quote_row is not None else None
            # Track the holds on the provider side so provider can observe/settle them.
            if term_cid is not None:
                self._record_provider_holds_for_terms(term_cid, sender_account_id, ledger_epoch)
            self._engine.emit_event(
                kind="notice.acceptance",
                operation_id=operation_id,
                episode_id=rev.revision_id,
                term_cid=term_cid,
                verification=verification,
                payload={
                    "quote_digest": payload["quote_digest"],
                    "max_total": payload["max_total"],
                    "term_cid": term_cid,
                },
            )
            return rev.revision_id, None

        if env_type == "access.release":
            # Ciphertext-only capture: never stores or touches plaintext.
            sealed_id = f"sealed-{operation_id[:24]}"
            term_cid = payload["order_ref"]
            ct_summary = {
                "sealed_id": sealed_id,
                "order_ref": term_cid,
                "sender_authority_id": payload["sender_authority_id"],
                "recipient_authority_id": payload["recipient_authority_id"],
                "resource_ref": payload["resource_ref"],
                "kem_suite": payload["kem_suite"],
                "aead_suite": payload["aead_suite"],
                "payload_digest": payload_digest_for("access.release", payload),
            }
            rev = self._engine.memory.capture_border_episode(
                object_id=sealed_id,
                payload=ct_summary,
                author_principal=sender_account_id,
                purpose="protocol:sealed_delivery",
                valid_from=parse_index(payload["valid_interval"]["not_before"]),
                valid_to=parse_index(payload["valid_interval"]["expires_at"]),
            )
            self._engine.store.save_sealed_delivery(
                sealed_id=sealed_id,
                operation_id=operation_id,
                term_cid=term_cid,
                sender_authority_id=payload["sender_authority_id"],
                recipient_authority_id=payload["recipient_authority_id"],
                episode_digest=rev.revision_id,
                envelope=envelope,
                epoch=ledger_epoch,
            )
            self._engine.emit_event(
                kind="sealed.received",
                operation_id=operation_id,
                episode_id=rev.revision_id,
                term_cid=term_cid,
                sealed_id=sealed_id,
                verification=verification,
                payload={
                    "sealed_id": sealed_id,
                    "term_cid": term_cid,
                    "sender_authority_id": payload["sender_authority_id"],
                },
            )
            return rev.revision_id, None

        if env_type == "obs.statement":
            term_cid = payload["subject_ref"]
            slot = payload["observation_slot"]
            stmt_digest = payload_digest_for("obs.statement", payload)
            rev = self._engine.memory.capture_border_episode(
                object_id=f"obs-{stmt_digest[5:21]}",
                payload=payload,
                author_principal=sender_account_id,
                purpose=payload["role"],
                valid_from=parse_index(payload["observed_at"]),
            )
            self.record_observation_signature(
                term_cid=term_cid,
                slot=slot,
                statement=payload,
                statement_digest=stmt_digest,
                signature_block=envelope["att"][0],
                epoch=ledger_epoch,
            )
            self._engine.emit_event(
                kind="request.observation",
                operation_id=operation_id,
                episode_id=rev.revision_id,
                term_cid=term_cid,
                verification=verification,
                payload={
                    "term_cid": term_cid,
                    "slot": slot,
                    "statement_digest": stmt_digest,
                },
            )
            return rev.revision_id, None

        # Generic fallback: capture any other valid WWAP record as an Episode.
        rev = self._engine.memory.capture_border_episode(
            object_id=f"ep-{operation_id[:24]}",
            payload=payload,
            author_principal=sender_account_id,
            purpose=f"protocol:{channel.replace('.', '_')}",
            valid_from=ledger_epoch,
        )
        self._engine.emit_event(
            kind="episode.captured",
            operation_id=operation_id,
            episode_id=rev.revision_id,
            verification=verification,
            payload={"envelope_type": env_type},
        )
        return rev.revision_id, None

    def record_observation_signature(
        self,
        *,
        term_cid: str,
        slot: str,
        statement: dict[str, Any],
        statement_digest: str,
        signature_block: dict[str, Any],
        epoch: int,
    ) -> None:
        """Merge a verified signature onto ``(term_cid, slot)`` and settle if co-signed on payee."""
        obs_key = f"{term_cid}:{slot}"
        existing = self._engine.store.get_observation(obs_key)
        sigs: list[dict[str, Any]] = []
        settled = False
        if existing is not None and existing["statement_digest"] == statement_digest:
            sigs = list(existing["signatures"])
            settled = bool(existing["settled"])

        key_id = signature_block["key_id"]
        if not any(s.get("key_id") == key_id for s in sigs):
            sigs.append(signature_block)

        self._engine.store.upsert_observation(
            obs_key=obs_key,
            term_cid=term_cid,
            slot=slot,
            statement=statement,
            statement_digest=statement_digest,
            signatures=sigs,
            settled=settled,
            epoch=epoch,
        )

        if not settled and len(sigs) >= 2:
            self._maybe_settle_cosigned_observation(
                obs_key=obs_key,
                term_cid=term_cid,
                slot=slot,
                statement=statement,
                statement_digest=statement_digest,
                sigs=sigs,
                epoch=epoch,
            )

    def _maybe_settle_cosigned_observation(
        self,
        *,
        obs_key: str,
        term_cid: str,
        slot: str,
        statement: dict[str, Any],
        statement_digest: str,
        sigs: list[dict[str, Any]],
        epoch: int,
    ) -> None:
        """Ruling 9 (*Settlement*): payee node instructs ``HOLD_SETTLE`` once co-signed."""
        holds = self._engine.store.list_known_holds(term_cid=term_cid)
        payee_holds = [
            h
            for h in holds
            if h["payee_account_id"] == self._engine.account_id and h["state"] == "OPEN"
        ]
        if not payee_holds:
            return
        primary_hold = payee_holds[0]
        payer_id = primary_hold["payer_account_id"]

        try:
            payer_status = self._engine.status.get_account_status(payer_id, respect_pause=False)
            payee_status = self._engine.status.get_account_status(
                self._engine.account_id, respect_pause=False
            )
        except StatusUnavailableError:
            return

        merged_keys: dict[str, dict[str, Any]] = {}
        merged_keys.update(payer_status.keys)
        merged_keys.update(payee_status.keys)
        payer_key_id = payer_status.keyset["delegate_key_ids"][0]
        payee_key_id = payee_status.keyset["delegate_key_ids"][0]

        cosigned_payload = validate(
            "obs.cosigned",
            {
                "schema": "wwaa-poc/obs.cosigned/1",
                "statement": statement,
                "att": sigs[:2],
            },
        )
        report = verify_cosigned(
            cosigned_payload,
            slot=slot,
            expected_key_ids=(payer_key_id, payee_key_id),
            keys=merged_keys,
        )
        if not report.ok:
            logging.getLogger(__name__).warning(
                "cosigned observation verification failed for %s: %s (missing=%s)",
                term_cid,
                report.reason_code,
                report.missing,
            )
            return

        # CR-NODE-09 shim: real two-signature SLH-DSA-128f obs.cosigned is ~70 KiB,
        # exceeding wwap.envelope's 65_536-byte payload cap. After verifying both
        # signatures with verify_cosigned above, dispatch a compact vouch.instruction
        # (HOLD_SETTLE) bound to record_digest("obs.cosigned", cosigned_payload).
        cosigned_digest = digest_text(record_digest("obs.cosigned", cosigned_payload))
        op_id = f"settle-{primary_hold['hold_id']}"
        unsigned_env = build_hold_instruction_env(
            hold_id=primary_hold["hold_id"],
            op="HOLD_SETTLE",
            amount=primary_hold["principal_amount"],
            basis_digest=cosigned_digest,
            asset_id=primary_hold["asset_id"],
            exponent=int(primary_hold["exponent"]),
        )
        settle_payload = unsigned_env["payload"]
        suite_id = payee_status.keys[payee_key_id]["suite_id"]
        material = prepare_signed_context(
            suite_id=suite_id,
            execution_domain_digest=payee_status.execution_domain_digest,
            account_id=self._engine.account_id,
            policy_epoch=payee_status.policy_state["policy_epoch"],
            authority_id=f"delegate-{self._engine.config.runtime_id}",
            audience=self._engine.genesis.ledger.issuer,
            operation_id=op_id,
            nonce=secrets.token_bytes(32),
            not_before=epoch,
            expires_at=epoch + 24,
            keyset_commitment=payee_status.policy_state["keyset_commitment"],
            payload_type="vouch.instruction",
            payload=settle_payload,
            writer_fence=payee_status.active_writer_fence,
        )
        sign_res = self._engine.signer.sign_wwap_envelope(
            account_id=self._engine.account_id,
            m=material.canonical_bytes,
            payload_type="vouch.instruction",
            payload=settle_payload,
        )
        if not sign_res.ok or sign_res.signature is None or sign_res.key_id is None:
            logging.getLogger(__name__).warning(
                "signer refused settlement envelope for %s: %s",
                op_id,
                sign_res,
            )
            self._engine.store.increment_counter("signer_refuse_count")
            return
        self._engine.store.increment_counter("signer_accept_count")
        signed_env = attach_signature(
            unsigned_env,
            material,
            key_id=sign_res.key_id,
            signature=sign_res.signature,
        )
        try:
            self._engine.ledger.submit_ledger_op(
                LedgerOpRequest(
                    operation_id=op_id,
                    envelope=signed_env,
                    await_finality=True,
                ),
                idempotency_key=f"idem-{op_id[:64]}",
            )
        except Exception as exc:
            logging.getLogger(__name__).warning(
                "ledger settlement submission failed for %s: %s",
                op_id,
                exc,
            )
            return

        self._engine.store.upsert_observation(
            obs_key=obs_key,
            term_cid=term_cid,
            slot=slot,
            statement=statement,
            statement_digest=statement_digest,
            signatures=sigs,
            settled=True,
            epoch=epoch,
        )
        self._engine.status.sync_holds_and_clock()

    def _ingest_embedded_terms(
        self,
        raw_terms: dict[str, Any],
        *,
        declared_term_cid: str | None,
        sender_account_id: str,
        ledger_epoch: int,
    ) -> str | None:
        try:
            validated = validate("terms", raw_terms)
            app_terms = validated["app_terms"]
            proto = {k: v for k, v in validated.items() if k != "app_terms"}
            pinned = pin_terms(proto, app_terms)
        except (SchemaError, TypeError, ValueError):
            return None
        if declared_term_cid is not None and pinned.term_cid != declared_term_cid:
            return None
        previews, all_in_total, carry_total = compute_terms_previews(validated, opened_epoch=ledger_epoch)
        self._engine.store.save_pinned_terms(
            term_cid=pinned.term_cid,
            terms=pinned.terms,
            protocol_view=pinned.protocol_view,
            all_in_total=str(all_in_total),
            carry_total=str(carry_total),
            hold_previews=previews,
            signed=True,
            source_account_id=sender_account_id,
            epoch=ledger_epoch,
        )
        return pinned.term_cid

    def _find_quote_by_digest(self, quote_digest: str) -> dict[str, Any] | None:
        for terms_row in self._engine.store.list_pinned_terms():
            q = self._engine.store.get_quote_for_terms(terms_row["term_cid"])
            if q is not None and q["quote_digest"] == quote_digest:
                return q
        return None

    def _record_provider_holds_for_terms(
        self,
        term_cid: str,
        payer_account_id: str,
        ledger_epoch: int,
    ) -> None:
        pinned = self._engine.store.get_pinned_terms(term_cid)
        if pinned is None:
            return
        terms = pinned["terms"]
        previews_by_id = {p["hold_id"]: p for p in pinned["hold_previews"]}
        for line in terms.get("holds", []):
            hid = line["hold_id"]
            prev = previews_by_id.get(hid)
            principal = line["amount"]
            carry = prev["carry_amount"] if prev else "0"
            locked = prev["locked_amount"] if prev else principal
            self._engine.store.upsert_known_hold(
                {
                    "hold_id": hid,
                    "term_cid": term_cid,
                    "payer_account_id": payer_account_id,
                    "payee_account_id": self._engine.account_id,
                    "asset_id": terms["asset_id"],
                    "exponent": int(terms["exponent"]),
                    "principal_amount": principal,
                    "carry_amount": carry,
                    "locked_amount": locked,
                    "max_hold_epochs": line["max_hold_epochs"],
                    "release_rule_digest": line["release_rule_digest"],
                    "opened_epoch": ledger_epoch,
                    "settled_at_epoch": None,
                    "state": "OPEN",
                    "operation_id": None,
                    "last_event_state": None,
                }
            )

    def get_border_operation(self, operation_id: str) -> BorderOperationStatusResponse:
        op = self._engine.store.get_operation(operation_id)
        if op is None:
            raise ServiceProblemError.not_found(f"operation {operation_id} not found")
        return BorderOperationStatusResponse(
            operation_id=op["operation_id"],
            original_operation_id=op["original_operation_id"],
            stage=Stage(op["stage"]),
            decision=Decision(op["decision"]),
            sub_state=None if op["sub_state"] is None else op["sub_state"],
            reason_codes=[ReasonCode(r) for r in op["reason_codes"]],
            receipts=[],
            retryable=op["stage"] == Stage.UNKNOWN.value,
        )

    def get_border_notifications(
        self,
        *,
        cursor: str | None = None,
        wait_ms: int = 0,
        limit: int = 50,
    ) -> BorderNotificationsResponse:
        after_seq = 0
        if cursor:
            try:
                after_seq = int(cursor)
            except ValueError as exc:
                raise ServiceProblemError(
                    code="SCHEMA_INVALID",
                    status=400,
                    title="Invalid Cursor",
                    detail=f"cursor must be an integer sequence, got {cursor!r}",
                ) from exc
        items, last_seq, has_more = self._engine.store.list_border_notifications(
            after_seq=after_seq, limit=limit
        )
        return BorderNotificationsResponse(
            notifications=items,  # type: ignore[arg-type]
            next_cursor=str(last_seq),
            has_more=has_more,
        )


def compute_terms_previews(
    validated_terms: dict[str, Any],
    *,
    opened_epoch: int,
) -> tuple[list[dict[str, Any]], int, int]:
    """Compute per-hold carry previews, all-in total, and total carry from typed ``protocol_terms`` only.

    Never reads ``app_terms.body`` (boundary rule 6).
    """
    holds = validated_terms.get("holds", [])
    previews: list[dict[str, Any]] = []
    carry_total = 0
    locked_total = 0
    for line in holds:
        principal = parse_amount(line["amount"])
        time_limit = parse_index(line["max_hold_epochs"])
        carry = carry_buffer(principal, opened_epoch, time_limit) if principal > 0 and time_limit > 0 else 0
        locked = principal + carry
        carry_total += carry
        locked_total += locked
        previews.append(
            {
                "hold_id": line["hold_id"],
                "principal_amount": str(principal),
                "carry_amount": str(carry),
                "locked_amount": str(locked),
                "max_hold_epochs": str(time_limit),
            }
        )
    fee_total = sum(parse_amount(f["amount"]) for f in validated_terms.get("fees", [])) + sum(
        parse_amount(r["fee"]) for r in validated_terms.get("rights_dependencies", [])
    )
    if holds:
        all_in_total = locked_total + fee_total
    else:
        all_in_total = parse_amount(validated_terms["price"]) + fee_total
    return previews, all_in_total, carry_total


__all__ = ["BorderIntake", "compute_terms_previews"]

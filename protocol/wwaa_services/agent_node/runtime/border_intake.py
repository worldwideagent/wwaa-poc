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
import sqlite3
import threading
from collections.abc import Mapping, Sequence
from typing import TYPE_CHECKING, Any

from wwaa_core.actions import ActionKind
from wwaa_core.canonical import parse_amount, parse_index
from wwaa_core.dst import digest_text
from wwaa_core.errors import Decision, ReasonCode, Stage, SubState
from wwaa_core.types import SchemaError, record_digest, validate
from wwaa_core.vouch.holds import open_hold
from wwaa_core.wwap import (
    MemoryNonceStore,
    verify_cosigned,
    verify_envelope,
)
from wwaa_core.wwap import pin as pin_terms
from wwaa_core.wwap.envelope import payload_digest_for
from wwaa_core.wwap.messages import hold_instruction as build_hold_instruction_env

from wwaa_services.agent_node.api_contract import CLOSED_HOLD_STATES
from wwaa_services.agent_node.border_contract import (
    BorderEnvelopeResponse,
    BorderNotificationsResponse,
    BorderOperationStatusResponse,
    ServiceProblemError,
)
from wwaa_services.agent_node.runtime import disputes
from wwaa_services.agent_node.runtime.display import display_amount
from wwaa_services.agent_node.runtime.status import StatusUnavailableError
from wwaa_services.ledger_node.contract import (
    LedgerClientError,
    LedgerEvidenceItem,
    LedgerHoldResponse,
    LedgerOpRequest,
    LedgerProblemError,
)

_STATEMENT_DIGEST_PREFIX = "s512:"
_HEX_DIGITS = frozenset("0123456789abcdef")

# A signed payload type selects a handler only on a channel that serves it.
# No generic fallback from an unrecognized channel to a privileged handler.
_CHANNEL_TYPES = {
    "route.interest": {"route.interest", "route.advert"},
    "route.interest.reply": {"route.advert"},
    "quotes": {"commerce.quote", "commerce.acceptance"},
    "consultations": {"obs.statement", "dispute.disposition", "completion.attestation"},
    "spine.episodes": {"access.release", "access.reseal_request"},
}

if TYPE_CHECKING:
    from wwaa_services.agent_node.runtime.engine import AgentNodeEngine


def _evidence_settlement_operation_id(statement_digest: str) -> str | None:
    """Operation id and Idempotency-Key for an evidence settlement.

    The ``s512:`` prefix does not fit an ident, so the 128 hex digits are the
    id (the same shape as ``operation_id_for_draft``). A predictable
    ``settle-<hold_id>`` is not used.
    """
    if not statement_digest.startswith(_STATEMENT_DIGEST_PREFIX):
        return None
    hex_id = statement_digest[len(_STATEMENT_DIGEST_PREFIX) :]
    if len(hex_id) != 128 or any(ch not in _HEX_DIGITS for ch in hex_id):
        return None
    return hex_id


def _ledger_error_status(exc: LedgerClientError | LedgerProblemError) -> int:
    if isinstance(exc, LedgerClientError):
        return exc.status_code
    return int(exc.status)


def _is_ledger_refusal(status_code: int) -> bool:
    """A 4xx answer is final, except 408, 425 and 429, which ask for another try, and 409."""
    return 400 <= status_code < 500 and status_code not in {408, 409, 425, 429}


def _frozen_slice_total(ledger_hold: LedgerHoldResponse) -> int:
    return sum(parse_amount(str(item.amount)) for item in ledger_hold.frozen_slices)


def _undisputed_settle_amount(ledger_hold: LedgerHoldResponse) -> str | None:
    """Principal minus frozen slices, or None when that remainder is not positive."""
    try:
        principal = parse_amount(str(ledger_hold.principal_amount))
        frozen = _frozen_slice_total(ledger_hold)
    except (ValueError, ArithmeticError):
        return None
    undisputed = principal - frozen
    if undisputed <= 0:
        return None
    return str(undisputed)


def _submitted_instruction_amount(op_record: Mapping[str, Any]) -> str:
    envelope = op_record.get("dispatched_envelope")
    if not isinstance(envelope, Mapping):
        return "0"
    payload = envelope.get("payload")
    if not isinstance(payload, Mapping):
        return "0"
    amount = payload.get("amount")
    return str(amount) if amount is not None else "0"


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
        self._evidence_settlement_lock = threading.Lock()
        # Observations with both signatures and no settlement operation yet, as "term_cid:slot".
        self._waiting_observations: set[str] = set()
        self._waiting_lock = threading.Lock()

    def _expected_border_audience(self, env_type: str) -> str:
        """Select the expected WWAP audience by declared envelope type (Ruling 19).

        ``obs.statement`` is addressed to the genesis ledger issuer so both
        parties' signature blocks verify against the same verifier when
        submitted as settlement evidence. The same applies to a bilateral
        disposition. Every other envelope type arriving
        at a peer border must name this node's account id.
        """
        if env_type in {"obs.statement", "dispute.disposition"}:
            return self._engine.genesis.ledger_issuer()
        return self._engine.account_id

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

        if sender_snapshot.execution_domain_digest != self._engine.genesis.ledger.execution_domain_digest:
            raise ServiceProblemError.from_reason(
                ReasonCode.STATUS_WATERMARK_STALE,
                "sender status lacks the verified local execution domain",
                operation_id=operation_id,
            )
        expected_audience = self._expected_border_audience(str(envelope.get("type", "")))
        result = verify_envelope(
            envelope,
            snapshot=sender_snapshot,
            audience=expected_audience,
            ledger_epoch=ledger_epoch,
            nonce_store=self._engine.nonce_store,
            allowed_types=_CHANNEL_TYPES.get(channel, ()),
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

        self._engine.store.save_inbound_border_op(
            operation_id=operation_id,
            sender_account_id=sender_account_id,
            envelope_type=env_type,
            stage=Stage.CONFIRMED.value,
            decision=Decision.ALLOW.value,
            reason_codes=[],
            episode_digest=episode_digest,
            epoch=ledger_epoch,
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
                # Validate embedded terms digest ONLY for advert indexing; NEVER pin on a peer's say-so (Ruling 15).
                term_cid = self._validate_embedded_terms_digest(
                    synopsis["terms"],
                    declared_term_cid=synopsis.get("term_cid"),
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
            quote_row = self._engine.store.find_quote_by_digest(payload["quote_digest"])
            term_cid = quote_row["term_cid"] if quote_row is not None else None
            # Only track holds for quotes this node itself issued, and NEVER overwrite existing known holds.
            if (
                term_cid is not None
                and quote_row is not None
                and quote_row["issuer_account_id"] == self._engine.account_id
            ):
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
                    "max_total_display": display_amount(payload["max_total"], payload["asset_id"]),
                    "term_cid": term_cid,
                },
            )
            return rev.revision_id, None

        if env_type == "access.release":
            # Verify payload principals match the authenticated envelope sender, this node, and order counterparty.
            term_cid = payload["order_ref"]
            if (
                payload["sender_authority_id"] != sender_account_id
                or payload["recipient_authority_id"] != self._engine.account_id
                or not self._is_verified_counterparty_for_terms(term_cid, sender_account_id)
            ):
                raise ServiceProblemError.from_reason(
                    ReasonCode.PRINCIPAL_MISMATCH,
                    "access.release sender/recipient does not match authenticated counterparty for order_ref",
                    operation_id=operation_id,
                )
            # Ciphertext-only capture: never stores or touches plaintext.
            sealed_id = f"sealed-{operation_id[:24]}"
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

        told: dict[str, Any] = {}
        if env_type == "dispute.disposition":
            self.find_provider_holds(payload["term_cid"])
            known = self._engine.store.get_known_hold(payload["hold_id"])
            if (
                not known
                or known["term_cid"] != payload["term_cid"]
                or known["payer_account_id"] != sender_account_id
                or payload["claimant_authority_id"] != sender_account_id
                or payload["respondent_authority_id"] != self._engine.account_id
                or known["payee_account_id"] != self._engine.account_id
                or payload.get("fault_authority_id", self._engine.account_id) != self._engine.account_id
            ):
                raise ServiceProblemError.from_reason(
                    ReasonCode.PRINCIPAL_MISMATCH, "disposition does not name the parties of this hold"
                )
            kept = disputes.keep(self._engine, envelope, ledger_epoch)
            if kept is None:
                raise ServiceProblemError.from_reason(
                    ReasonCode.BUDGET_EXCEEDED,
                    "max_fault_cost is not the most that this fault can cost",
                    operation_id=operation_id,
                )
            told = kept

        if env_type == "obs.statement":
            term_cid = payload["subject_ref"]
            slot = payload["observation_slot"]
            # Ruling 19: refuse BEFORE any Episode capture or event unless this node holds
            # pinned terms for subject_ref, the slot is declared in them, and the sender is
            # the counterparty named by those pinned terms or this node's known holds.
            if not self._is_valid_observation_from_peer(term_cid, slot, sender_account_id):
                raise ServiceProblemError.from_reason(
                    ReasonCode.PRINCIPAL_MISMATCH,
                    "obs.statement sender or slot does not match pinned terms and known counterparty",
                    operation_id=operation_id,
                )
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
                from_peer=True,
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

        # The remaining supported types are evidence only.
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
            payload={"envelope_type": env_type, **told},
        )
        return rev.revision_id, None

    def _is_verified_counterparty_for_terms(self, term_cid: str, peer_account_id: str) -> bool:
        """Return True if ``peer_account_id`` is a known party to ``term_cid`` on this node.

        Checks known holds, pinned terms (``source_account_id``), and an offer of this node
        that this peer has accepted, which counts before the payment. Having sent or received
        a ``commerce.quote`` naming the terms is NOT sufficient (Ruling 19).
        """
        if peer_account_id == self._engine.account_id:
            return False
        holds = self._engine.store.list_known_holds(term_cid=term_cid)
        for h in holds:
            if peer_account_id in {h["payer_account_id"], h["payee_account_id"]}:
                return True
        pinned = self._engine.store.get_pinned_terms(term_cid)
        if pinned is not None and pinned.get("source_account_id") == peer_account_id:
            return True
        return self._engine.store.offer_was_accepted_by(term_cid, peer_account_id)

    def _is_valid_observation_from_peer(
        self, term_cid: str, slot: str, sender_account_id: str
    ) -> bool:
        pinned = self._engine.store.get_pinned_terms(term_cid)
        if pinned is None:
            return False
        declared_slots = pinned["terms"].get("observation_slots") or []
        if slot not in declared_slots:
            return False
        self.find_provider_holds(term_cid)
        return self._is_verified_counterparty_for_terms(term_cid, sender_account_id)

    def store_observation_signature(
        self,
        *,
        term_cid: str,
        slot: str,
        statement: dict[str, Any],
        statement_digest: str,
        signature_block: dict[str, Any],
        epoch: int,
        from_peer: bool = False,
    ) -> tuple[list[dict[str, Any]], bool] | None:
        """Merge a verified signature onto ``(term_cid, slot)``; touch only the store.

        Never clobbers an existing settled or locally signed observation row with
        a conflicting statement digest.  Returns all signatures and whether the row
        is settled, or None if nothing was saved.
        """
        obs_key = f"{term_cid}:{slot}"
        # Read and save in one transaction: the signature of the other party can arrive at the same moment.
        with self._engine.store.write_tx():
            existing = self._engine.store.get_observation(obs_key)
            sigs: list[dict[str, Any]] = []
            settled = False
            if existing is not None:
                if existing["statement_digest"] != statement_digest:
                    if existing["settled"]:
                        return None
                    if from_peer:
                        # Never let a peer's conflicting statement overwrite an existing row (especially one we signed).
                        return None
                    # Local node authoring its own verified statement replaces only an unsigned/unsettled peer draft.
                    existing_accounts = {
                        s.get("ctx", {}).get("account_id") for s in existing["signatures"]
                    }
                    if self._engine.account_id in existing_accounts:
                        return None
                else:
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
            return sigs, settled

    def record_observation_signature(
        self,
        *,
        term_cid: str,
        slot: str,
        statement: dict[str, Any],
        statement_digest: str,
        signature_block: dict[str, Any],
        epoch: int,
        from_peer: bool = False,
    ) -> None:
        """Save a verified signature and submit evidence if co-signed on payee.

        NEVER invokes the delegate signer (Ruling 15).
        """
        stored = self.store_observation_signature(
            term_cid=term_cid,
            slot=slot,
            statement=statement,
            statement_digest=statement_digest,
            signature_block=signature_block,
            epoch=epoch,
            from_peer=from_peer,
        )
        if stored is None:
            return
        sigs, settled = stored
        if not settled and len(sigs) >= 2:
            obs_key = f"{term_cid}:{slot}"
            try_again = True  # Also if this attempt ends with an error: the next poll tries it.
            try:
                try_again = self._maybe_settle_cosigned_observation(
                    obs_key=obs_key,
                    term_cid=term_cid,
                    slot=slot,
                    statement=statement,
                    statement_digest=statement_digest,
                    sigs=sigs,
                    epoch=epoch,
                )
            finally:
                with self._waiting_lock:
                    if try_again:
                        self._waiting_observations.add(obs_key)
                    else:
                        self._waiting_observations.discard(obs_key)

    @staticmethod
    def hold_id_for_slot(pinned_terms: dict[str, Any], slot: str) -> str | None:
        """Name the hold that an observation of ``slot`` settles, from the terms alone."""
        declared_slots = pinned_terms.get("observation_slots") or []
        term_holds = pinned_terms.get("holds") or []
        if slot not in declared_slots or not term_holds:
            return None
        # Bind explicitly by settle_slot when any hold line declares one; otherwise fall back
        # strictly to the first (primary) hold line for legacy fixtures that omit settle_slot.
        for line in term_holds:
            if line.get("settle_slot") == slot:
                return str(line["hold_id"])
        if any(line.get("settle_slot") is not None for line in term_holds) or slot != declared_slots[0]:
            return None
        return str(term_holds[0]["hold_id"])

    def _select_bound_hold_for_slot(
        self,
        *,
        term_cid: str,
        slot: str,
        pinned_terms: dict[str, Any],
    ) -> dict[str, Any] | None:
        """Select the OPEN or FROZEN payee hold bound to ``slot``; never another hold line.

        A frozen slice leaves the hold open on the ledger, which reports state
        FROZEN. The undisputed remainder is still settleable by evidence.
        """
        bound_hold_id = self.hold_id_for_slot(pinned_terms, slot)
        if bound_hold_id is None:
            return None

        self.find_provider_holds(term_cid)
        known = self._engine.store.get_known_hold(bound_hold_id)
        if known is None:
            return None
        if known["term_cid"] != term_cid or known["payee_account_id"] != self._engine.account_id:
            return None
        if known["state"] not in ("OPEN", "FROZEN"):
            return None
        return known

    def _verify_cosigned_observation(
        self,
        *,
        statement: dict[str, Any],
        sig_blocks: list[dict[str, Any]],
        slot: str,
        expected_key_ids: tuple[str, str],
        keys: dict[str, dict[str, Any]],
        ledger_epoch: int,
        declared_slots: tuple[str, ...] | None = None,
    ) -> Any:
        """Verify a co-signed ``obs.statement`` against the genesis ledger issuer (Ruling 19).

        Uses a fresh in-memory nonce store because this node is not the audience;
        once-only settlement is enforced locally by ``is_observation_consumed``
        and the settle operation row, and authoritatively by the ledger.
        """
        cosigned_payload = validate(
            "obs.cosigned",
            {
                "schema": "wwaa-poc/obs.cosigned/1",
                "statement": statement,
                "att": list(sig_blocks[:2]),
            },
        )
        return verify_cosigned(
            cosigned_payload,
            slot=slot,
            expected_key_ids=expected_key_ids,
            keys=keys,
            ledger_epoch=ledger_epoch,
            verifier_id=self._engine.genesis.ledger_issuer(),
            nonce_store=MemoryNonceStore(),
            declared_slots=declared_slots,
        )

    def _waits_for_its_hold(self, term_cid: str, slot: str) -> bool:
        """Say whether this node is the payee by its own terms and does not know the hold of ``slot`` yet."""
        pinned = self._engine.store.get_pinned_terms(term_cid)
        if pinned is None or pinned["source_account_id"] != self._engine.account_id:
            return False
        hold_id = self.hold_id_for_slot(pinned["terms"], slot)
        return hold_id is not None and self._engine.store.get_known_hold(hold_id) is None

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
    ) -> bool:
        """Settle the bound hold via unsigned ``vouch.instruction`` + ``LedgerOpRequest.evidence`` (Rulings 15 & 19).

        Verifies the co-signed observation against the genesis ledger issuer and
        submits an unsigned ``HOLD_SETTLE`` instruction (``att: []``) together
        with ``evidence=[LedgerEvidenceItem(record_type="obs.cosigned", ...)]``
        to the ledger sequencer with ZERO delegate signer calls.

        Returns True only if the same call can succeed later: the hold is not known yet, the
        status or the hold could not be read, or ``epoch`` was read before the hour in which a
        signature was made. Everything else is final, or a settlement operation is stored and
        ``recover_evidence_settlements`` looks after it.
        """
        if self._engine.store.is_observation_consumed(statement_digest):
            return False
        pinned_row = self._engine.store.get_pinned_terms(term_cid)
        if pinned_row is None:
            return False
        pinned_terms = pinned_row["terms"]
        declared_slots = tuple(pinned_terms.get("observation_slots") or ())
        # Read before the search below: another poll can find the hold directly after it.
        hold_was_unknown = self._waits_for_its_hold(term_cid, slot)
        target_hold = self._select_bound_hold_for_slot(
            term_cid=term_cid,
            slot=slot,
            pinned_terms=pinned_terms,
        )
        if target_hold is None:
            return hold_was_unknown
        payer_id = target_hold["payer_account_id"]

        try:
            payer_status = self._engine.status.get_account_status(payer_id, respect_pause=False)
            payee_status = self._engine.status.get_account_status(
                self._engine.account_id, respect_pause=False
            )
        except StatusUnavailableError:
            return True

        merged_keys: dict[str, dict[str, Any]] = {}
        merged_keys.update(payer_status.keys)
        merged_keys.update(payee_status.keys)
        payer_key_id = payer_status.keyset["delegate_key_ids"][0]
        payee_key_id = payee_status.keyset["delegate_key_ids"][0]

        report = self._verify_cosigned_observation(
            statement=statement,
            sig_blocks=sigs[:2],
            slot=slot,
            expected_key_ids=(payer_key_id, payee_key_id),
            keys=merged_keys,
            ledger_epoch=epoch,
            declared_slots=declared_slots,
        )
        if not report.ok:
            logging.getLogger(__name__).warning(
                "cosigned observation verification failed for %s: %s (missing=%s)",
                term_cid,
                report.reason_code,
                report.missing,
            )
            return report.reason_code is ReasonCode.NOT_YET_VALID

        cosigned_payload = validate(
            "obs.cosigned",
            {
                "schema": "wwaa-poc/obs.cosigned/1",
                "statement": statement,
                "att": list(sigs[:2]),
            },
        )
        cosigned_digest = digest_text(record_digest("obs.cosigned", cosigned_payload))
        op_id = _evidence_settlement_operation_id(statement_digest)
        if op_id is None:
            return False
        # Amount is the ledger's undisputed principal (principal minus frozen slices).
        # A failed read must not fall back to the original store principal.
        try:
            open_hold_view = self._engine.ledger.get_ledger_hold(target_hold["hold_id"])
        except Exception:
            logging.getLogger(__name__).warning(
                "ledger hold read failed before evidence settlement of %s",
                target_hold["hold_id"],
            )
            return True
        if open_hold_view.state in CLOSED_HOLD_STATES:
            return False  # It closed while this node was not running, for example by its default.
        settle_amount = _undisputed_settle_amount(open_hold_view)
        if settle_amount is None:
            return False
        # Unsigned vouch.instruction (HOLD_SETTLE, att=[]) accompanied by self-authenticating
        # obs.cosigned evidence per SERVICE-CONTRACTS.md §10c & Ruling 15 (ZERO delegate signer calls).
        settle_env = build_hold_instruction_env(
            hold_id=target_hold["hold_id"],
            op="HOLD_SETTLE",
            amount=settle_amount,
            basis_digest=cosigned_digest,
            asset_id=target_hold["asset_id"],
            exponent=int(target_hold["exponent"]),
        )
        evidence_items = [
            LedgerEvidenceItem(record_type="obs.cosigned", body=cosigned_payload),
        ]
        op_record: dict[str, Any] = {
            "operation_id": op_id,
            "original_operation_id": op_id,
            "proposal_id": op_id,
            "action_kind": ActionKind.OBSERVE.value,
            "decision": Decision.INDETERMINATE.value,
            "sub_state": SubState.PENDING.value,
            "reason_codes": [ReasonCode.EFFECT_UNKNOWN.value],
            "stage": Stage.DISPATCHED.value,
            "action_intent_digest": statement_digest,
            "term_cid": term_cid,
            "exposure": [],
            "receipts": [],
            "approval": None,
            "signer_invoked": False,
            "reconciled": False,
            "bom_revision_digest": None,
            "budget_reservation": None,
            "dispatched_envelope": settle_env,
            "dispatched_evidence": [item.model_dump(mode="json") for item in evidence_items],
            "target_kind": "ledger",
            "target_endpoint": self._engine.genesis.ledger_issuer(),
            "recorded_epoch": epoch,
        }
        with self._engine.store.write_tx():
            if self._engine.store.get_operation(op_id) is not None:
                # Another request already owns or finished this settlement; do not regress or resend it.
                return False
            self._engine.store.save_operation(op_record)

        try:
            ledger_resp = self._engine.ledger.submit_ledger_op(
                LedgerOpRequest(
                    operation_id=op_id,
                    envelope=settle_env,
                    evidence=evidence_items,
                    await_finality=True,
                    wait_ms=self._engine.config.ledger_wait_ms,
                ),
                idempotency_key=op_id,
            )
        except (LedgerClientError, LedgerProblemError) as exc:
            if _ledger_error_status(exc) == 409:
                # Do not trust a pre-planted operation row. Reconcile from the hold.
                self._reconcile_evidence_settlement_conflict(
                    op_record=op_record,
                    hold_id=target_hold["hold_id"],
                    obs_key=obs_key,
                    term_cid=term_cid,
                    slot=slot,
                    statement=statement,
                    statement_digest=statement_digest,
                    sigs=sigs,
                    epoch=epoch,
                )
                return False
            status_code = _ledger_error_status(exc)
            is_reject = _is_ledger_refusal(status_code)
            op_record["stage"] = Stage.DENIED.value if is_reject else Stage.UNKNOWN.value
            op_record["decision"] = Decision.DENY.value if is_reject else Decision.INDETERMINATE.value
            op_record["sub_state"] = None if is_reject else SubState.PENDING.value
            reason_codes = list(exc.reason_codes)
            op_record["reason_codes"] = (
                [r.value for r in reason_codes] if reason_codes else [ReasonCode.EFFECT_UNKNOWN.value]
            )
            self._engine.store.save_operation(op_record)
            return False
        except Exception as exc:
            logging.getLogger(__name__).warning("ledger settlement submission error for %s: %s", op_id, exc)
            op_record["stage"] = Stage.UNKNOWN.value
            op_record["decision"] = Decision.INDETERMINATE.value
            op_record["sub_state"] = SubState.PENDING.value
            op_record["reason_codes"] = [ReasonCode.EFFECT_UNKNOWN.value]
            self._engine.store.save_operation(op_record)
            return False

        if ledger_resp.status == "REJECTED":
            op_record["stage"] = Stage.DENIED.value
            op_record["decision"] = Decision.DENY.value
            op_record["sub_state"] = None
            op_record["reason_codes"] = (
                [r.value for r in ledger_resp.reason_codes] or [ReasonCode.COSIGN_MISSING.value]
            )
            self._engine.store.save_operation(op_record)
            return False

        if ledger_resp.status != "FINAL":
            # ACCEPTED (not yet final) or any non-FINAL status remains UNKNOWN; hold remains OPEN.
            op_record["stage"] = Stage.UNKNOWN.value
            op_record["decision"] = Decision.INDETERMINATE.value
            op_record["sub_state"] = SubState.PENDING.value
            op_record["reason_codes"] = [ReasonCode.EFFECT_UNKNOWN.value]
            self._engine.store.save_operation(op_record)
            return False

        # FINAL from ledger: verify the hold shows the effect (full close, or remainder around a slice).
        try:
            lh = self._engine.ledger.get_ledger_hold(target_hold["hold_id"])
            hold_settled = self._evidence_settlement_applied(
                lh, str(settle_env["payload"]["amount"])
            )
        except Exception:
            hold_settled = ledger_resp.tx_id is not None

        if not hold_settled:
            # Ledger accepted the observation record without settling the hold: leave hold OPEN.
            self._park_evidence_settlement_unknown(op_record)
            return False

        receipts: list[dict[str, Any]] = []
        if ledger_resp.receipt is not None:
            rec = ledger_resp.receipt
            receipts.append(
                {
                    "receipt_digest": digest_text(record_digest("vouch.receipt", rec)),
                    "accepted_contract_digest": rec["accepted_contract_digest"],
                    "allocation_digest": rec["allocation_digest"],
                    "status": rec["status"],
                    "finality_basis": rec["finality_basis"],
                    "checkpoint_seq": ledger_resp.checkpoint_seq,
                }
            )
        op_record["stage"] = Stage.CONFIRMED.value
        op_record["decision"] = Decision.ALLOW.value
        op_record["sub_state"] = None
        op_record["reason_codes"] = []
        op_record["receipts"] = receipts
        self._engine.store.save_operation(op_record)
        self._engine.store.mark_observation_consumed(
            statement_digest=statement_digest,
            hold_id=target_hold["hold_id"],
            term_cid=term_cid,
            slot=slot,
            epoch=epoch,
        )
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
        return False

    def _evidence_settlement_applied(
        self,
        ledger_hold: LedgerHoldResponse,
        submitted_amount: str,
    ) -> bool:
        """True when the ledger hold shows the evidence settlement took effect.

        A full settlement closes the hold (SETTLED). Settling around a frozen
        slice leaves the hold open with principal equal to that slice, which
        the ledger still reports as FROZEN.
        """
        if ledger_hold.state == "SETTLED":
            return True
        try:
            principal = parse_amount(str(ledger_hold.principal_amount))
            frozen = _frozen_slice_total(ledger_hold)
            submitted = parse_amount(submitted_amount)
        except (ValueError, ArithmeticError):
            return False
        return frozen > 0 and principal == frozen and submitted > 0

    def _park_evidence_settlement_unknown(self, op_record: dict[str, Any]) -> None:
        op_record["stage"] = Stage.UNKNOWN.value
        op_record["decision"] = Decision.INDETERMINATE.value
        op_record["sub_state"] = SubState.PENDING.value
        op_record["reason_codes"] = [ReasonCode.EFFECT_UNKNOWN.value]
        self._engine.store.save_operation(op_record)

    def recover_evidence_settlements(self) -> None:
        """Recover stored evidence settlements whose first dispatch was interrupted."""
        with self._evidence_settlement_lock:
            candidates = self._engine.store.list_operations(stage=Stage.UNKNOWN.value, limit=200)
            for candidate in candidates:
                op = self._engine.store.get_operation(candidate["operation_id"])
                if (
                    op is None
                    or op["stage"] != Stage.UNKNOWN.value
                    or op["action_kind"] != ActionKind.OBSERVE.value
                    or op.get("signer_invoked")
                    or op.get("target_kind") != "ledger"
                    or not op.get("dispatched_envelope")
                    or not op.get("dispatched_evidence")
                ):
                    continue
                op_id = op["operation_id"]
                try:
                    answer = self._engine.ledger.get_ledger_operation(
                        op_id, account_id=self._engine.account_id
                    )
                except (LedgerClientError, LedgerProblemError) as exc:
                    if _ledger_error_status(exc) != 404:
                        continue
                    try:
                        answer = self._engine.ledger.submit_ledger_op(
                            LedgerOpRequest(
                                operation_id=op_id,
                                envelope=op["dispatched_envelope"],
                                evidence=[
                                    LedgerEvidenceItem.model_validate(item)
                                    for item in op["dispatched_evidence"]
                                ],
                                await_finality=True,
                                wait_ms=self._engine.config.ledger_wait_ms,
                            ),
                            idempotency_key=op_id,
                        )
                    except (LedgerClientError, LedgerProblemError) as submit_exc:
                        if _is_ledger_refusal(_ledger_error_status(submit_exc)):
                            self._reject_recovered_evidence_settlement(op, list(submit_exc.reason_codes))
                        continue
                    except Exception as exc:
                        logging.getLogger(__name__).warning(
                            "evidence settlement recovery has no readable answer for %s: %s", op_id, exc
                        )
                        continue
                except Exception:
                    continue

                if answer.status == "FINAL":
                    self._finish_recovered_evidence_settlement(op, answer)
                elif answer.status == "REJECTED":
                    self._reject_recovered_evidence_settlement(op, list(answer.reason_codes))

    def remember_waiting_observations(self) -> None:
        """Look at the start for observations that have both signatures and are not settled."""
        keys = self._engine.store.unsettled_cosigned_observation_keys()
        with self._waiting_lock:
            self._waiting_observations.update(keys)

    def settle_waiting_observations(self, ledger_epoch: int) -> None:
        """Try once more to settle each observation that is still without a settlement operation.

        All of them are taken out first. A settlement ends with a poll of its own, and that one,
        like a poll on another thread, finds nothing here and does not wait. If a new signature
        starts the same settlement meanwhile, the stored operation lets only one of them send it.
        """
        with self._waiting_lock:
            taken, self._waiting_observations = self._waiting_observations, set()
        try_again: set[str] = set()
        for obs_key in taken:
            try:
                if self._settle_waiting_observation(obs_key, ledger_epoch):
                    try_again.add(obs_key)
            except sqlite3.OperationalError as exc:
                # Another process holds the lock, or the disk is full. That can end.
                try_again.add(obs_key)
                logging.getLogger(__name__).warning("observation %s waits for the database: %r", obs_key, exc)
            except Exception as exc:
                # One broken row must not fail every poll, and with it every request of the owner.
                logging.getLogger(__name__).warning(
                    "observation %s cannot be settled; the next start tries it again: %r", obs_key, exc
                )
        with self._waiting_lock:
            self._waiting_observations |= try_again

    def _settle_waiting_observation(self, obs_key: str, ledger_epoch: int) -> bool:
        """Settle one waiting observation as it is stored now. True if it goes on waiting."""
        observation = self._engine.store.get_observation(obs_key)
        if observation is None or observation["settled"] or len(observation["signatures"]) < 2:
            return False
        if self._waits_for_its_hold(observation["term_cid"], observation["slot"]):
            return True  # Every poll looks for the hold anyway, so this costs no ledger call of its own.
        return self._maybe_settle_cosigned_observation(
            obs_key=obs_key,
            term_cid=observation["term_cid"],
            slot=observation["slot"],
            statement=observation["statement"],
            statement_digest=observation["statement_digest"],
            sigs=observation["signatures"],
            epoch=ledger_epoch,
        )

    def _reject_recovered_evidence_settlement(
        self, op: dict[str, Any], reasons: list[ReasonCode]
    ) -> None:
        current = self._engine.store.get_operation(op["operation_id"])
        if current is None or current["stage"] != Stage.UNKNOWN.value:
            return
        current["stage"] = Stage.DENIED.value
        current["decision"] = Decision.DENY.value
        current["sub_state"] = None
        current["reason_codes"] = [r.value for r in reasons] or [ReasonCode.COSIGN_MISSING.value]
        self._engine.store.save_operation(current)

    def _finish_recovered_evidence_settlement(self, op: dict[str, Any], answer: Any) -> None:
        try:
            evidence = next(
                LedgerEvidenceItem.model_validate(item)
                for item in op["dispatched_evidence"]
                if item["record_type"] == "obs.cosigned"
            )
            statement = evidence.body["statement"]
            sigs = list(evidence.body["att"])
            term_cid = str(op["term_cid"])
            slot = str(statement["observation_slot"])
            hold_id = str(op["dispatched_envelope"]["payload"]["hold_id"])
        except (KeyError, TypeError, ValueError, StopIteration):
            return
        try:
            hold_settled = self._evidence_settlement_applied(
                self._engine.ledger.get_ledger_hold(hold_id),
                _submitted_instruction_amount(op),
            )
        except Exception:
            hold_settled = answer.tx_id is not None
        if not hold_settled:
            return

        current = self._engine.store.get_operation(op["operation_id"])
        if current is None or current["stage"] != Stage.UNKNOWN.value:
            return
        statement_digest = str(current["action_intent_digest"])
        epoch = int(current["recorded_epoch"])
        receipts: list[dict[str, Any]] = []
        if answer.receipt is not None:
            rec = answer.receipt
            receipts.append(
                {
                    "receipt_digest": digest_text(record_digest("vouch.receipt", rec)),
                    "accepted_contract_digest": rec["accepted_contract_digest"],
                    "allocation_digest": rec["allocation_digest"],
                    "status": rec["status"],
                    "finality_basis": rec["finality_basis"],
                    "checkpoint_seq": answer.checkpoint_seq,
                }
            )
        current["stage"] = Stage.CONFIRMED.value
        current["decision"] = Decision.ALLOW.value
        current["sub_state"] = None
        current["reason_codes"] = []
        current["receipts"] = receipts
        with self._engine.store.write_tx():
            self._engine.store.save_operation(current)
            self._engine.store.mark_observation_consumed(
                statement_digest=statement_digest,
                hold_id=hold_id,
                term_cid=term_cid,
                slot=slot,
                epoch=epoch,
            )
            self._engine.store.upsert_observation(
                obs_key=f"{term_cid}:{slot}",
                term_cid=term_cid,
                slot=slot,
                statement=statement,
                statement_digest=statement_digest,
                signatures=sigs,
                settled=True,
                epoch=epoch,
            )

    def _reconcile_evidence_settlement_conflict(
        self,
        *,
        op_record: dict[str, Any],
        hold_id: str,
        obs_key: str,
        term_cid: str,
        slot: str,
        statement: dict[str, Any],
        statement_digest: str,
        sigs: list[dict[str, Any]],
        epoch: int,
    ) -> None:
        """A 409 is not a denial. Confirm only when the hold itself shows the effect."""
        applied = False
        try:
            applied = self._evidence_settlement_applied(
                self._engine.ledger.get_ledger_hold(hold_id),
                _submitted_instruction_amount(op_record),
            )
        except Exception:
            applied = False
        if not applied:
            self._park_evidence_settlement_unknown(op_record)
            return
        op_record["stage"] = Stage.CONFIRMED.value
        op_record["decision"] = Decision.ALLOW.value
        op_record["sub_state"] = None
        op_record["reason_codes"] = []
        op_record["receipts"] = []
        self._engine.store.save_operation(op_record)
        self._engine.store.mark_observation_consumed(
            statement_digest=statement_digest,
            hold_id=hold_id,
            term_cid=term_cid,
            slot=slot,
            epoch=epoch,
        )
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

    def _validate_embedded_terms_digest(
        self,
        raw_terms: dict[str, Any],
        *,
        declared_term_cid: str | None,
    ) -> str | None:
        """Validate embedded advert terms digest without pinning into ``pinned_terms``."""
        try:
            validated = validate("terms", raw_terms)
            app_terms = validated["app_terms"]
            proto = {k: v for k, v in validated.items() if k != "app_terms"}
            pinned = pin_terms(proto, app_terms)
        except (SchemaError, TypeError, ValueError):
            return None
        if declared_term_cid is not None and pinned.term_cid != declared_term_cid:
            return None
        return pinned.term_cid

    def find_provider_holds(self, term_cid: str | None) -> None:
        """Ask the ledger now for holds under this node's own terms that it does not know yet.

        A message about a payment, or the owner's next step after it, can come before the
        poll that would find the holds.
        """
        pinned = self._engine.store.get_pinned_terms(term_cid) if term_cid else None
        if pinned is None or pinned["source_account_id"] != self._engine.account_id:
            return
        if all(self._engine.store.get_known_hold(line["hold_id"]) for line in pinned["terms"].get("holds", [])):
            return
        epoch = self._engine.status.current_ledger_epoch(allow_cached=True)
        self._record_provider_holds_for_terms(pinned["term_cid"], None, epoch)

    def _record_provider_holds_for_terms(
        self,
        term_cid: str,
        payer_account_id: str | None,
        ledger_epoch: int,
    ) -> None:
        pinned = self._engine.store.get_pinned_terms(term_cid)
        if pinned is None:
            return
        terms = pinned["terms"]
        previews_by_id = {p["hold_id"]: p for p in pinned["hold_previews"]}
        for line in terms.get("holds", []):
            hid = line["hold_id"]
            # Never overwrite an existing known_holds row on a peer's message (Finding #8).
            if self._engine.store.get_known_hold(hid) is not None:
                continue
            try:
                lh = self._engine.ledger.get_ledger_hold(hid)
                ledger_payer = lh.payer_account.split(":", 1)[1] if ":" in lh.payer_account else lh.payer_account
                if payer_account_id is not None and ledger_payer != payer_account_id:
                    continue
                # Terms that this node keeps but never offered to the payer belong to somebody else's sale.
                if lh.term_cid != term_cid or not self._engine.store.offer_was_sent_to(term_cid, ledger_payer):
                    continue
            except Exception as exc:
                logging.getLogger(__name__).debug("ledger hold lookup skipped for %s: %s", hid, exc)
                continue
            prev = previews_by_id.get(hid)
            principal = line["amount"]
            carry = prev["carry_amount"] if prev else "0"
            locked = prev["locked_amount"] if prev else principal
            with self._engine.store.write_tx():
                if self._engine.store.get_known_hold(hid) is not None:
                    continue  # another message was faster, and the hold may have closed since
                self._engine.store.upsert_known_hold(
                    {
                        "hold_id": hid,
                        "term_cid": term_cid,
                        "payer_account_id": ledger_payer,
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
        inbound = self._engine.store.get_inbound_border_op(operation_id)
        if inbound is not None:
            return BorderOperationStatusResponse(
                operation_id=inbound["operation_id"],
                original_operation_id=inbound["operation_id"],
                stage=Stage(inbound["stage"]),
                decision=Decision(inbound["decision"]),
                sub_state=None,
                reason_codes=[ReasonCode(r) for r in inbound["reason_codes"]],
                receipts=[],
                retryable=inbound["stage"] == Stage.UNKNOWN.value,
            )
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


def hold_line_funding(line: Mapping[str, Any], *, opened_epoch: int) -> tuple[int, int]:
    """Return the carry and the seller's lien that the ledger will take for one hold line.

    Both last through the time limit and the line's claim window. Raises ``ValueError`` when the two
    together are longer than the ledger funds (``wwaa_core.vouch.holds.MAX_FUNDED_EPOCHS``).
    """
    principal = parse_amount(str(line["amount"]))
    time_limit = parse_index(str(line["max_hold_epochs"]))
    if principal <= 0 or time_limit <= 0:
        return 0, 0
    window = parse_index(str(line.get("claim_window_epochs") or "0"))
    opened = open_hold(principal, opened_epoch, time_limit, claim_window=window)
    return opened.hold.carry, opened.seller_lien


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
        carry, _lien = hold_line_funding(line, opened_epoch=opened_epoch)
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
        # A hold already includes every fee allocated at settlement. This
        # must agree with protocol_terms_amounts and the signed acceptance.
        all_in_total = locked_total
    else:
        all_in_total = parse_amount(validated_terms["price"]) + fee_total
    return previews, all_in_total, carry_total


def compute_terms_aggregates(
    validated_terms: Mapping[str, Any],
    *,
    hold_previews: Sequence[Mapping[str, Any]],
    opened_epoch: int,
) -> tuple[int, int, int]:
    """Compute ``(carry_buffer_total, seller_lien, refundable_hold_principal)`` from typed terms.

    Uses the ledger's own ``wwaa_core.vouch.holds`` arithmetic and never reads ``app_terms.body``
    (boundary rule 6, ruling 17). Hold lines not bound to a settlement observation slot
    are summed as ``refundable_hold_principal``.
    """
    carry_total = sum(parse_amount(str(p["carry_amount"])) for p in hold_previews)
    holds = list(validated_terms.get("holds") or ())
    seller_lien_total = sum(hold_line_funding(line, opened_epoch=opened_epoch)[1] for line in holds)

    declared_slots = tuple(validated_terms.get("observation_slots") or ())
    settling_ids: set[str] = set()
    for line in holds:
        if line.get("settle_slot") in declared_slots:
            settling_ids.add(str(line["hold_id"]))
    if not settling_ids and declared_slots and holds:
        settling_ids.add(str(holds[0]["hold_id"]))

    refundable_principal = sum(
        parse_amount(str(line["amount"]))
        for line in holds
        if str(line["hold_id"]) not in settling_ids
    )
    return carry_total, seller_lien_total, refundable_principal


__all__ = ["BorderIntake", "compute_terms_aggregates", "compute_terms_previews", "hold_line_funding"]

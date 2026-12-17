"""Validator replica service implementing ``ValidatorBackend`` (ledger network, port 7300).

Each validator:
1. Generates its own signing keys into ``keys_dir`` (mode ``0600``) and exports
   only its public record to ``pub_dir/validator_public_key.json`` on startup.
2. Serves ``GET /healthz`` immediately so ``bootstrap`` can collect public keys
   and write ``genesis.json``; loads ``genesis.json`` lazily on first proposal
   or final (failing closed with 503 if genesis is not yet present).
3. On ``POST /validator/v1/proposals``:
   - Refuses any second, different block at a height it has already voted for
     (``COORDINATE_ALREADY_SIGNED``).
   - Verifies the proposal extends its own latest finalised block.
   - Re-executes every transaction on an isolated staged copy of its own SQLite
     replica, comparing every sub-state digest (``substate_digests``), ``tx_root``,
     ``omniroot``, ``history_root``, ``compartment_manifest_digest``, and full
     canonical checkpoint body.
   - Records ``(sequence -> body_digest)`` durably BEFORE signing.
   - Signs with ``wwaa_ledger.quorum.create_validator_vote``.
4. On ``POST /validator/v1/finals``:
   - Verifies threshold quorum via ``wwaa_ledger.checkpoint.verify_checkpoint``.
   - Advances its durable replica only after quorum verification succeeds.

A validator never initiates outbound connections and only responds to the
sequencer on the internal ``ledger`` network.
"""

from __future__ import annotations

import json
import sys
import threading
from typing import Any

from fastapi import FastAPI
from wwaa_core.canonical import dumps, format_index, parse_index
from wwaa_core.errors import ReasonCode
from wwaa_ledger.checkpoint import build_checkpoint, verify_checkpoint
from wwaa_ledger.journal import JournalError
from wwaa_ledger.quorum import SigningProfile, create_validator_vote
from wwaa_ledger.state import substate_digests

from wwaa_services.bootstrap.genesis import Genesis, GenesisError
from wwaa_services.bootstrap.genesis import load as load_genesis
from wwaa_services.ledger_node.config import ValidatorConfig, install_json_request_logging
from wwaa_services.ledger_node.contract import (
    LedgerProblemError,
    ValidatorFinalRequest,
    ValidatorFinalResponse,
    ValidatorHealthResponse,
    ValidatorProposalRequest,
    ValidatorProposalResponse,
    create_validator_app,
)
from wwaa_services.ledger_node.sequencer.translation import (
    ReplicaMetadata,
    TranslationRejected,
    clone_journal_in_memory,
    open_threadsafe_journal,
    reexecute_proposal_transactions,
)
from wwaa_services.ledger_node.validator.keystore import ValidatorKeystore
from wwaa_services.ledger_node.validator.store import EquivocationRefusedError, ValidatorVoteStore


def _log_validator_event(validator_id: str, event: str, **fields: Any) -> None:
    record = {"service": validator_id, "event": event, **fields}
    sys.stdout.write(json.dumps(record, sort_keys=True, ensure_ascii=True) + "\n")
    sys.stdout.flush()


class ValidatorService:
    """Validator replica backend implementing ``ValidatorBackend``."""

    def __init__(
        self,
        config: ValidatorConfig,
        *,
        genesis: Genesis | None = None,
    ) -> None:
        self.config = config
        self._lock = threading.Lock()
        self.config.data_dir.mkdir(parents=True, exist_ok=True)
        self.keystore = ValidatorKeystore(
            validator_id=config.validator_id,
            keys_dir=config.keys_dir,
            pub_dir=config.pub_dir,
            signing_profile=config.signing_profile,
        )
        self._vote_store = ValidatorVoteStore(config.data_dir / "validator_votes.sqlite3")
        self._journal = open_threadsafe_journal(config.data_dir / "replica.sqlite3")
        self._genesis: Genesis | None = genesis
        self._meta: ReplicaMetadata | None = None
        if self._genesis is not None:
            self._init_metadata_locked(self._genesis)

    def close(self) -> None:
        with self._lock:
            self._journal.close()
            self._vote_store.close()

    @property
    def validator_id(self) -> str:
        return self.config.validator_id

    @property
    def signing_profile(self) -> SigningProfile:
        return self.config.signing_profile

    @property
    def key_id(self) -> str:
        return self.keystore.key_id

    @property
    def key_record(self) -> dict[str, Any]:
        return self.keystore.key_record

    def create_app(self) -> FastAPI:
        """Create the validator FastAPI app via the frozen contract factory."""
        app = create_validator_app(self)
        return install_json_request_logging(app, service_id=self.validator_id)

    def _ensure_genesis_locked(self) -> tuple[Genesis, ReplicaMetadata]:
        if self._genesis is not None and self._meta is not None:
            return self._genesis, self._meta
        if not self.config.genesis_path.is_file():
            raise LedgerProblemError(
                code="VERIFICATION_UNAVAILABLE",
                status=503,
                title="Genesis Unavailable",
                detail=f"genesis file not yet available at {self.config.genesis_path}",
                reason_codes=[ReasonCode.VERIFICATION_UNAVAILABLE],
                retryable=True,
            )
        try:
            loaded = load_genesis(self.config.genesis_path)
        except (GenesisError, OSError) as exc:
            raise LedgerProblemError(
                code="VERIFICATION_UNAVAILABLE",
                status=503,
                title="Genesis Invalid",
                detail=f"failed to load genesis: {exc}",
                reason_codes=[ReasonCode.VERIFICATION_UNAVAILABLE],
                retryable=False,
            ) from exc
        self._genesis = loaded
        self._init_metadata_locked(loaded)
        assert self._meta is not None
        return self._genesis, self._meta

    def _init_metadata_locked(self, genesis: Genesis) -> None:
        saved = self._vote_store.load_metadata()
        if saved is not None:
            self._meta = ReplicaMetadata.from_dict(saved)
        else:
            self._meta = ReplicaMetadata.from_genesis(genesis)

    def get_healthz(self) -> ValidatorHealthResponse:
        with self._lock:
            head = self._vote_store.head()
            head_seq = "0" if head is None else format_index(head.sequence)
            head_digest = None if head is None else head.body_digest
            return ValidatorHealthResponse(
                status="ok",
                validator_id=self.validator_id,
                validator_key_id=self.key_id,
                head_sequence=head_seq,
                head_digest=head_digest,
                signing_profile=self.signing_profile.value,  # type: ignore[arg-type]
            )

    def _reject_proposal(
        self,
        body: ValidatorProposalRequest,
        reason: ReasonCode,
        detail: str,
    ) -> ValidatorProposalResponse:
        return ValidatorProposalResponse(
            validator_id=self.validator_id,
            sequence=str(body.body["sequence"]),
            body_digest=body.body_digest,
            signing_profile=self.signing_profile.value,  # type: ignore[arg-type]
            accepted=False,
            vote=None,
            reason_codes=[reason],
            detail=detail,
        )

    def submit_validator_proposal(
        self,
        body: ValidatorProposalRequest,
        *,
        idempotency_key: str,
    ) -> ValidatorProposalResponse:
        del idempotency_key
        with self._lock:
            genesis, meta = self._ensure_genesis_locked()
            seq = parse_index(body.body["sequence"])

            # 1. Profile & execution domain checks.
            if body.signing_profile != self.signing_profile.value:
                return self._reject_proposal(
                    body,
                    ReasonCode.EVIDENCE_SIGNATURE_INVALID,
                    f"proposal signing_profile {body.signing_profile!r} != {self.signing_profile.value!r}",
                )
            if body.execution_domain_digest != genesis.ledger.execution_domain_digest:
                return self._reject_proposal(
                    body,
                    ReasonCode.EVIDENCE_SIGNATURE_INVALID,
                    "execution_domain_digest mismatch",
                )
            if self.key_id not in genesis.validators.validator_set["key_ids"]:
                return self._reject_proposal(
                    body,
                    ReasonCode.KEY_NOT_IN_KEYSET,
                    "validator key is not enrolled in genesis validator_set",
                )

            # 2. Anti-equivocation check against durable vote store BEFORE anything else.
            existing_vote = self._vote_store.get_vote(seq)
            if existing_vote is not None:
                if existing_vote.body_digest != body.body_digest:
                    _log_validator_event(
                        self.validator_id,
                        "equivocation_refused",
                        sequence=seq,
                        voted_digest=existing_vote.body_digest,
                        conflicting_digest=body.body_digest,
                    )
                    return self._reject_proposal(
                        body,
                        ReasonCode.COORDINATE_ALREADY_SIGNED,
                        f"already voted for {existing_vote.body_digest} at sequence {seq}; "
                        f"refusing conflicting proposal {body.body_digest}",
                    )
                if existing_vote.vote is not None:
                    return ValidatorProposalResponse(
                        validator_id=self.validator_id,
                        sequence=format_index(seq),
                        body_digest=body.body_digest,
                        signing_profile=self.signing_profile.value,  # type: ignore[arg-type]
                        accepted=True,
                        vote=existing_vote.vote,
                    )

            # 3. Verify chain linkage against this validator's own finalised head.
            head = self._vote_store.head()
            expected_seq = 0 if head is None else head.sequence + 1
            expected_prev = None if head is None else head.body_digest
            if seq != expected_seq:
                return self._reject_proposal(
                    body,
                    ReasonCode.PAYLOAD_DIGEST_MISMATCH,
                    f"expected next sequence {expected_seq}, got {seq}",
                )
            if body.body["previous_checkpoint_digest"] != expected_prev:
                return self._reject_proposal(
                    body,
                    ReasonCode.PAYLOAD_DIGEST_MISMATCH,
                    "previous_checkpoint_digest does not match validator head",
                )
            issued_at = parse_index(body.body["issued_at"])
            if head is not None and issued_at < head.issued_at:
                return self._reject_proposal(
                    body,
                    ReasonCode.PAYLOAD_DIGEST_MISMATCH,
                    "proposal issued_at moved backwards",
                )

            # 4. Re-execute every transaction on an isolated staged replica copy.
            staged_journal = clone_journal_in_memory(self._journal)
            staged_meta = meta.clone()
            prior_leaves = staged_meta.history_leaves()
            checkpoint_anchor = (
                genesis.ledger.genesis_checkpoint_digest if expected_prev is None else expected_prev
            )
            try:
                applied_wire = reexecute_proposal_transactions(
                    genesis=genesis,
                    journal=staged_journal,
                    meta=staged_meta,
                    proposal=body,
                    checkpoint_anchor=checkpoint_anchor,
                )
                staged_journal.verify_conservation()
                local_substates = substate_digests(staged_journal)
                local_proposed = build_checkpoint(
                    height=seq,
                    previous_checkpoint_digest=expected_prev,
                    block_transactions=applied_wire,
                    substate_roots=local_substates,
                    validator_set=genesis.validators.validator_set,
                    epoch=staged_journal.clock(),
                    issued_at=issued_at,
                    prior_events=prior_leaves,
                    issuer=genesis.ledger.issuer,
                    log_namespace=genesis.ledger.log_namespace,
                    branch_id=genesis.ledger.branch_id,
                    genesis_sequence=0,
                )
            except TranslationRejected as exc:
                return self._reject_proposal(body, exc.reason, exc.detail)
            except (JournalError, ValueError) as exc:
                return self._reject_proposal(body, ReasonCode.PAYLOAD_DIGEST_MISMATCH, str(exc))
            finally:
                staged_journal.close()

            # 5. Compare every sub-state digest, manifest, roots, and body bytes.
            proposed_manifest_dict = body.compartment_manifest.model_dump(mode="json", by_alias=True)
            proposed_compartments = {
                leaf["label"]: leaf["revision_root"]
                for leaf in proposed_manifest_dict["compartments"]
            }
            if proposed_compartments != local_substates:
                return self._reject_proposal(
                    body,
                    ReasonCode.PAYLOAD_DIGEST_MISMATCH,
                    "sub-state digests do not match validator re-execution",
                )
            if local_proposed.tx_root != body.tx_root:
                return self._reject_proposal(
                    body,
                    ReasonCode.PAYLOAD_DIGEST_MISMATCH,
                    "tx_root does not match validator re-execution",
                )
            if dumps(local_proposed.compartment_manifest) != dumps(proposed_manifest_dict):
                return self._reject_proposal(
                    body,
                    ReasonCode.PAYLOAD_DIGEST_MISMATCH,
                    "compartment_manifest does not match validator re-execution",
                )
            if local_proposed.body_digest != body.body_digest or dumps(local_proposed.body) != dumps(
                body.body
            ):
                return self._reject_proposal(
                    body,
                    ReasonCode.PAYLOAD_DIGEST_MISMATCH,
                    "checkpoint body or body_digest does not match validator re-execution",
                )

            # 6. Record (sequence -> body_digest) durably BEFORE signing!
            proposal_snapshot = body.model_dump(mode="json", by_alias=True)
            try:
                prior_record = self._vote_store.record_vote_intent(
                    sequence=seq,
                    body_digest=local_proposed.body_digest,
                    proposal=proposal_snapshot,
                )
            except EquivocationRefusedError as exc:
                _log_validator_event(
                    self.validator_id,
                    "equivocation_refused",
                    sequence=seq,
                    voted_digest=exc.existing_digest,
                    conflicting_digest=exc.proposed_digest,
                )
                return self._reject_proposal(
                    body, ReasonCode.COORDINATE_ALREADY_SIGNED, str(exc)
                )

            if prior_record is not None and prior_record.vote is not None:
                return ValidatorProposalResponse(
                    validator_id=self.validator_id,
                    sequence=format_index(seq),
                    body_digest=local_proposed.body_digest,
                    signing_profile=self.signing_profile.value,  # type: ignore[arg-type]
                    accepted=True,
                    vote=prior_record.vote,
                )

            # 7. Sign with real SLH-DSA key and store the completed vote.
            vote = create_validator_vote(
                local_proposed.body,
                key_record=self.keystore.key_record,
                sign_fn=self.keystore.sign_fn,
                validator_id=self.validator_id,
                execution_domain_digest=genesis.ledger.execution_domain_digest,
                signing_profile=self.signing_profile,
            )
            self._vote_store.store_signed_vote(
                sequence=seq,
                body_digest=local_proposed.body_digest,
                vote=vote,
            )
            return ValidatorProposalResponse(
                validator_id=self.validator_id,
                sequence=format_index(seq),
                body_digest=local_proposed.body_digest,
                signing_profile=self.signing_profile.value,  # type: ignore[arg-type]
                accepted=True,
                vote=vote,
            )

    def submit_validator_final(
        self,
        body: ValidatorFinalRequest,
        *,
        idempotency_key: str,
    ) -> ValidatorFinalResponse:
        del idempotency_key
        with self._lock:
            genesis, meta = self._ensure_genesis_locked()
            finalized = body.finalized_checkpoint.to_finalized_checkpoint()
            seq = parse_index(finalized.body["sequence"])
            head = self._vote_store.head()
            cur_head_seq_str = "0" if head is None else format_index(head.sequence)

            # 1. Verify quorum finality against genesis-pinned validator set & keys.
            check = verify_checkpoint(
                finalized,
                validator_set=genesis.validators.validator_set,
                key_records=genesis.validator_keys_by_id(),
                expected_profile=self.signing_profile,
                expected_execution_domain_digest=genesis.ledger.execution_domain_digest,
            )
            if not check.valid:
                return ValidatorFinalResponse(
                    validator_id=self.validator_id,
                    sequence=format_index(seq),
                    body_digest=finalized.body_digest,
                    applied=False,
                    head_sequence=cur_head_seq_str,
                    reason_codes=[ReasonCode.EVIDENCE_SIGNATURE_INVALID],
                )

            # 2. Idempotent if already applied with the exact same digest.
            existing_final = self._vote_store.get_finalized(seq)
            if existing_final is not None:
                if existing_final["body_digest"] == finalized.body_digest:
                    return ValidatorFinalResponse(
                        validator_id=self.validator_id,
                        sequence=format_index(seq),
                        body_digest=finalized.body_digest,
                        applied=True,
                        head_sequence=cur_head_seq_str,
                    )
                return ValidatorFinalResponse(
                    validator_id=self.validator_id,
                    sequence=format_index(seq),
                    body_digest=finalized.body_digest,
                    applied=False,
                    head_sequence=cur_head_seq_str,
                    reason_codes=[ReasonCode.COORDINATE_ALREADY_SIGNED],
                )

            # 3. Require contiguous extension of head and a matching verified proposal.
            expected_seq = 0 if head is None else head.sequence + 1
            expected_prev = None if head is None else head.body_digest
            if seq != expected_seq or finalized.body["previous_checkpoint_digest"] != expected_prev:
                return ValidatorFinalResponse(
                    validator_id=self.validator_id,
                    sequence=format_index(seq),
                    body_digest=finalized.body_digest,
                    applied=False,
                    head_sequence=cur_head_seq_str,
                    reason_codes=[ReasonCode.PAYLOAD_DIGEST_MISMATCH],
                )

            stored_vote = self._vote_store.get_vote(seq)
            if stored_vote is None or stored_vote.body_digest != finalized.body_digest:
                return ValidatorFinalResponse(
                    validator_id=self.validator_id,
                    sequence=format_index(seq),
                    body_digest=finalized.body_digest,
                    applied=False,
                    head_sequence=cur_head_seq_str,
                    reason_codes=[ReasonCode.VERIFICATION_UNAVAILABLE],
                )

            proposal = ValidatorProposalRequest.model_validate(stored_vote.proposal)
            checkpoint_anchor = (
                genesis.ledger.genesis_checkpoint_digest if expected_prev is None else expected_prev
            )

            # 4. Verify on a staged copy first, then commit atomically onto durable replica.
            staged_journal = clone_journal_in_memory(self._journal)
            staged_meta = meta.clone()
            try:
                reexecute_proposal_transactions(
                    genesis=genesis,
                    journal=staged_journal,
                    meta=staged_meta,
                    proposal=proposal,
                    checkpoint_anchor=checkpoint_anchor,
                )
                staged_journal.verify_conservation()
                staged_substates = substate_digests(staged_journal)
                final_compartments = {
                    leaf["label"]: leaf["revision_root"]
                    for leaf in finalized.compartment_manifest["compartments"]
                }
                if staged_substates != final_compartments:
                    return ValidatorFinalResponse(
                        validator_id=self.validator_id,
                        sequence=format_index(seq),
                        body_digest=finalized.body_digest,
                        applied=False,
                        head_sequence=cur_head_seq_str,
                        reason_codes=[ReasonCode.PAYLOAD_DIGEST_MISMATCH],
                    )
                # Atomic single-transaction commit of the verified replica state to disk.
                staged_journal.connection.backup(self._journal.connection)
            except (TranslationRejected, JournalError, ValueError):
                return ValidatorFinalResponse(
                    validator_id=self.validator_id,
                    sequence=format_index(seq),
                    body_digest=finalized.body_digest,
                    applied=False,
                    head_sequence=cur_head_seq_str,
                    reason_codes=[ReasonCode.PAYLOAD_DIGEST_MISMATCH],
                )
            finally:
                staged_journal.close()

            for ps in staged_meta.account_policy_states.values():
                if ps["checkpoint_digest"] == checkpoint_anchor:
                    ps["checkpoint_digest"] = finalized.body_digest
            self._meta = staged_meta

            self._vote_store.record_finalized(
                sequence=seq,
                body_digest=finalized.body_digest,
                issued_at=parse_index(finalized.body["issued_at"]),
                finalized_dict=finalized.to_dict(),
                meta_dict=staged_meta.to_dict(),
            )
            return ValidatorFinalResponse(
                validator_id=self.validator_id,
                sequence=format_index(seq),
                body_digest=finalized.body_digest,
                applied=True,
                head_sequence=format_index(seq),
            )


__all__ = ["ValidatorService"]

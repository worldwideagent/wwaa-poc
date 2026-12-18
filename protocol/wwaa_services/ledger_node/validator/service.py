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
import sqlite3
import sys
import threading
from typing import Any

from fastapi import FastAPI
from wwaa_core.canonical import dumps, format_index, parse_index
from wwaa_core.dst import digest, digest_text, tag_for
from wwaa_core.errors import ReasonCode
from wwaa_core.types.ledger import LEDGER_PRINCIPAL
from wwaa_ledger.checkpoint import build_checkpoint, verify_checkpoint
from wwaa_ledger.journal import Journal, JournalError
from wwaa_ledger.quorum import SigningProfile, create_validator_vote
from wwaa_ledger.state import substate_digests

from wwaa_services.bootstrap.genesis import Genesis, GenesisError
from wwaa_services.bootstrap.genesis import load as load_genesis
from wwaa_services.ledger_node.config import (
    ValidatorConfig,
    async_threadpool_backend,
    install_json_request_logging,
)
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
    replica_substates,
)
from wwaa_services.ledger_node.validator.keystore import ValidatorKeystore
from wwaa_services.ledger_node.validator.store import EquivocationRefusedError, ValidatorVoteStore


def _log_validator_event(validator_id: str, event: str, **fields: Any) -> None:
    record = {"service": validator_id, "event": event, **fields}
    sys.stdout.write(json.dumps(record, sort_keys=True, ensure_ascii=True) + "\n")
    sys.stdout.flush()


_JOURNAL_COMPARTMENTS = frozenset({"balances", "bonds", "budgets", "holds", "log", "policy"})


def _journal_compartments_from_manifest(manifest: dict[str, Any]) -> dict[str, str]:
    return {
        str(leaf["label"]): str(leaf["revision_root"])
        for leaf in manifest["compartments"]
        if str(leaf["label"]) in _JOURNAL_COMPARTMENTS
    }


def _genesis_content_digest(genesis: Genesis) -> str:
    return digest_text(digest(tag_for("genesis"), genesis.canonical_bytes))


class ValidatorService:
    """Validator replica backend implementing ``ValidatorBackend``."""

    def __init__(
        self,
        config: ValidatorConfig,
        *,
        genesis: Genesis | None = None,
    ) -> None:
        self.config = config
        # Lock ordering is strictly ``_lock`` before ``_state_lock``.
        # ``_lock`` serialises proposal/final writes; ``_state_lock`` guards SQLite and health
        # flags and is released across SLH-DSA signing so ``GET /healthz`` never stalls (TMO-07).
        self._lock = threading.Lock()
        self._state_lock = threading.RLock()
        self.config.data_dir.mkdir(parents=True, exist_ok=True)
        self.keystore = ValidatorKeystore(
            validator_id=config.validator_id,
            keys_dir=config.keys_dir,
            pub_dir=config.pub_dir,
            signing_profile=config.signing_profile,
            genesis_path=config.genesis_path,
        )
        self._vote_store = ValidatorVoteStore(config.data_dir / "validator_votes.sqlite3")
        self._journal = open_threadsafe_journal(
            config.data_dir / "replica.sqlite3",
            ledger_principal=LEDGER_PRINCIPAL,
        )
        self._genesis: Genesis | None = None
        self._meta: ReplicaMetadata | None = None
        self._replica_error: str | None = None
        # Ruling 21 (T3/T6/T7): per-kind non-latching storage fault markers.
        # Each reports degraded health until the next successful operation of the same kind.
        self._bind_storage_error: str | None = None
        self._proposal_storage_error: str | None = None
        self._final_read_error: str | None = None
        self._final_storage_error: str | None = None
        self._final_storage_error_seq: int | None = None
        self._staged_cache: (
            tuple[int, str, str | None, Journal, ReplicaMetadata, dict[str, str]] | None
        ) = None

        try:
            initial_genesis = genesis
            if initial_genesis is None and config.genesis_path.is_file():
                initial_genesis = load_genesis(config.genesis_path)
            if initial_genesis is not None:
                self._bind_genesis_locked(initial_genesis, raise_on_error=True)
        except Exception:
            self._journal.close()
            self._vote_store.close()
            raise

    def _clear_staged_cache_locked(self) -> None:
        if self._staged_cache is not None:
            cached_journal = self._staged_cache[3]
            self._staged_cache = None
            cached_journal.close()

    def close(self) -> None:
        with self._lock, self._state_lock:
            self._clear_staged_cache_locked()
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
        app = create_validator_app(async_threadpool_backend(self))
        return install_json_request_logging(app, service_id=self.validator_id)

    def _bind_genesis_locked(self, genesis: Genesis, *, raise_on_error: bool) -> None:
        """Verify validator key matches genesis, pin vote-store identity, and reconcile crash intents."""
        expected_key_id: str | None = None
        for member in genesis.validators.members:
            if member.validator_id == self.validator_id:
                expected_key_id = member.key_id
                break
        if expected_key_id is None or expected_key_id != self.key_id:
            msg = (
                f"validator {self.validator_id!r} active key {self.key_id} does not match "
                f"genesis-pinned key {expected_key_id!r}"
            )
            self._replica_error = msg
            if raise_on_error:
                raise ValueError(msg)
            return

        g_digest = _genesis_content_digest(genesis)
        try:
            self._vote_store.bind_identity(genesis_digest=g_digest, key_id=self.key_id)
        except ValueError as exc:
            self._replica_error = str(exc)
            if raise_on_error:
                raise
            return
        except (sqlite3.Error, OSError) as exc:
            self._bind_storage_error = f"validator identity bind storage error: {exc}"
            if raise_on_error:
                raise RuntimeError(self._bind_storage_error) from exc
            return

        # Ensure journal enforces Amendment 4 LEDGER_PRINCIPAL.
        self._journal._ledger_principal = LEDGER_PRINCIPAL  # noqa: SLF001
        try:
            self._reconcile_pending_final_locked(raise_on_corruption=raise_on_error)
            self._init_metadata_locked(genesis)
            # Verify replica SQLite matches finalised head when no pending final remains.
            if self._replica_error is None:
                head = self._vote_store.head()
                if head is not None:
                    fin = self._vote_store.get_finalized(head.sequence)
                    if fin is not None:
                        expected_j = _journal_compartments_from_manifest(
                            fin["compartment_manifest"]
                        )
                        actual_j = substate_digests(self._journal)
                        if actual_j != expected_j:
                            msg = (
                                f"validator {self.validator_id!r} replica journal does not match "
                                f"finalised head sequence {head.sequence}"
                            )
                            self._replica_error = msg
                            if raise_on_error:
                                raise RuntimeError(msg)
        except (sqlite3.Error, OSError) as exc:
            # Ruling 21 (T7): storage read errors on late genesis bind do NOT latch _replica_error
            # or leave _genesis set with _meta=None; next request retries cleanly.
            self._meta = None
            self._genesis = None
            self._bind_storage_error = f"validator genesis bind storage error: {exc}"
            if raise_on_error:
                raise RuntimeError(self._bind_storage_error) from exc
            return
        except LedgerProblemError:
            self._meta = None
            self._genesis = None
            raise

        self._genesis = genesis
        self._bind_storage_error = None

    def _reconcile_pending_final_locked(self, *, raise_on_corruption: bool) -> None:
        """Detect and repair a half-applied final block left by a crash between DB writes."""
        try:
            pending = self._vote_store.get_pending_final()
        except (sqlite3.Error, OSError) as exc:
            msg = f"failed to read pending final: {exc}"
            if raise_on_corruption:
                raise RuntimeError(msg) from exc
            # Ruling 20 (S10): transient read error fails this request without latching _storage_error.
            raise LedgerProblemError(
                code="VERIFICATION_UNAVAILABLE",
                status=503,
                title="Replica Read Unavailable",
                detail=msg,
                reason_codes=[ReasonCode.VERIFICATION_UNAVAILABLE],
                retryable=True,
            ) from exc
        if pending is None:
            return
        try:
            actual_j = substate_digests(self._journal)
        except (sqlite3.Error, OSError) as exc:
            msg = f"failed to read replica journal during reconcile: {exc}"
            if raise_on_corruption:
                raise RuntimeError(msg) from exc
            raise LedgerProblemError(
                code="VERIFICATION_UNAVAILABLE",
                status=503,
                title="Replica Read Unavailable",
                detail=msg,
                reason_codes=[ReasonCode.VERIFICATION_UNAVAILABLE],
                retryable=True,
            ) from exc
        pending_j = _journal_compartments_from_manifest(
            pending["finalized_dict"]["compartment_manifest"]
        )
        if actual_j == pending_j:
            try:
                self._vote_store.record_finalized(
                    sequence=pending["sequence"],
                    body_digest=pending["body_digest"],
                    issued_at=pending["issued_at"],
                    finalized_dict=pending["finalized_dict"],
                    meta_dict=pending["meta_dict"],
                )
            except (sqlite3.Error, OSError) as exc:
                self._final_storage_error = (
                    f"failed to promote pending final {pending['sequence']}: {exc}"
                )
                self._final_storage_error_seq = int(pending["sequence"])
                if raise_on_corruption:
                    raise RuntimeError(self._final_storage_error) from exc
                return
            self._meta = ReplicaMetadata.from_dict(pending["meta_dict"])
            self._replica_error = None
            self._final_read_error = None
            self._final_storage_error = None
            self._final_storage_error_seq = None
            return

        try:
            head = self._vote_store.head()
            head_matches = False
            if head is None:
                head_matches = self._journal.transaction_count() == 0
            else:
                fin = self._vote_store.get_finalized(head.sequence)
                if fin is not None:
                    head_matches = actual_j == _journal_compartments_from_manifest(
                        fin["compartment_manifest"]
                    )
        except (sqlite3.Error, OSError) as exc:
            msg = f"failed to read head during reconcile: {exc}"
            if raise_on_corruption:
                raise RuntimeError(msg) from exc
            raise LedgerProblemError(
                code="VERIFICATION_UNAVAILABLE",
                status=503,
                title="Replica Read Unavailable",
                detail=msg,
                reason_codes=[ReasonCode.VERIFICATION_UNAVAILABLE],
                retryable=True,
            ) from exc
        if head_matches:
            try:
                self._vote_store.clear_pending_final()
            except (sqlite3.Error, OSError) as exc:
                self._final_storage_error = f"failed to clear pending final: {exc}"
                self._final_storage_error_seq = int(pending["sequence"])
                if raise_on_corruption:
                    raise RuntimeError(self._final_storage_error) from exc
                return
            # R12 / S17: preserve _final_storage_error until a subsequent final commit succeeds.
            self._replica_error = None
            return

        msg = (
            f"validator {self.validator_id!r} replica journal matches neither head nor "
            f"pending final sequence {pending['sequence']}"
        )
        self._replica_error = msg
        if raise_on_corruption:
            raise RuntimeError(msg)

    def _ensure_genesis_locked(self) -> tuple[Genesis, ReplicaMetadata]:
        if self._genesis is not None and self._meta is not None:
            self._reconcile_pending_final_locked(raise_on_corruption=False)
            return self._genesis, self._meta
        try:
            genesis_exists = self.config.genesis_path.is_file()
        except OSError as exc:
            self._bind_storage_error = f"failed to stat genesis: {exc}"
            raise LedgerProblemError(
                code="VERIFICATION_UNAVAILABLE",
                status=503,
                title="Genesis Read Unavailable",
                detail=self._bind_storage_error,
                reason_codes=[ReasonCode.VERIFICATION_UNAVAILABLE],
                retryable=True,
            ) from exc
        if not genesis_exists:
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
            # Ruling 21 (T7): transient read errors on genesis.json degrade health until the next
            # successful load and NEVER latch _replica_error; only parsed invalid genesis latches.
            is_read_io = isinstance(exc, OSError) or isinstance(exc.__cause__, OSError)
            if is_read_io:
                self._bind_storage_error = f"failed to read genesis: {exc}"
                raise LedgerProblemError(
                    code="VERIFICATION_UNAVAILABLE",
                    status=503,
                    title="Genesis Read Unavailable",
                    detail=self._bind_storage_error,
                    reason_codes=[ReasonCode.VERIFICATION_UNAVAILABLE],
                    retryable=True,
                ) from exc
            self._replica_error = f"failed to load genesis: {exc}"
            raise LedgerProblemError(
                code="VERIFICATION_UNAVAILABLE",
                status=503,
                title="Genesis Invalid",
                detail=self._replica_error,
                reason_codes=[ReasonCode.VERIFICATION_UNAVAILABLE],
                retryable=False,
            ) from exc
        self._bind_genesis_locked(loaded, raise_on_error=False)
        if self._bind_storage_error is not None:
            raise LedgerProblemError(
                code="VERIFICATION_UNAVAILABLE",
                status=503,
                title="Validator Storage Unavailable",
                detail=self._bind_storage_error,
                reason_codes=[ReasonCode.VERIFICATION_UNAVAILABLE],
                retryable=True,
            )
        if self._replica_error is not None or self._meta is None:
            raise LedgerProblemError(
                code="VERIFICATION_UNAVAILABLE",
                status=503,
                title="Validator Identity or Replica Error",
                detail=self._replica_error or "validator not initialized",
                reason_codes=[ReasonCode.VERIFICATION_UNAVAILABLE],
                retryable=False,
            )
        assert self._genesis is not None
        return self._genesis, self._meta

    def _init_metadata_locked(self, genesis: Genesis) -> None:
        saved = self._vote_store.load_metadata()
        if saved is not None:
            self._meta = ReplicaMetadata.from_dict(saved)
        else:
            self._meta = ReplicaMetadata.from_genesis(genesis)

    def get_healthz(self) -> ValidatorHealthResponse:
        with self._state_lock:
            try:
                head = self._vote_store.head()
                head_seq = "0" if head is None else format_index(head.sequence)
                head_digest = None if head is None else head.body_digest
                pending_exists = self._vote_store.get_pending_final() is not None
            except (sqlite3.Error, OSError) as exc:
                # Ruling 21 (T4/S10): never fabricate default head values on read error; answer 503 without latching.
                raise LedgerProblemError(
                    code="VERIFICATION_UNAVAILABLE",
                    status=503,
                    title="Validator Health Read Unavailable",
                    detail=f"validator health read failed: {exc}",
                    reason_codes=[ReasonCode.VERIFICATION_UNAVAILABLE],
                    retryable=True,
                ) from exc
            key_mismatch = (
                self._genesis is not None
                and self.key_id not in self._genesis.validators.validator_set["key_ids"]
            )
            status = (
                "degraded"
                if (
                    self._replica_error is not None
                    or self._bind_storage_error is not None
                    or self._proposal_storage_error is not None
                    or self._final_read_error is not None
                    or self._final_storage_error is not None
                    or pending_exists
                    or key_mismatch
                )
                else "ok"
            )
            return ValidatorHealthResponse(
                status=status,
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
        with self._lock, self._state_lock:
            genesis, meta = self._ensure_genesis_locked()
            # Ruling 21 (T3/U3): read errors (_proposal_storage_error, _final_read_error) report
            # degraded health until the next successful operation of the same kind and NEVER lock a
            # validator out of later votes. A final write error (_final_storage_error) refuses voting
            # on THAT potentially inconsistent block only, allowing catch-up on later heights.
            if self._replica_error is not None:
                return self._reject_proposal(
                    body,
                    ReasonCode.VERIFICATION_UNAVAILABLE,
                    self._replica_error,
                )
            seq = parse_index(body.body["sequence"])
            if self._final_storage_error is not None and (
                self._final_storage_error_seq is None or seq == self._final_storage_error_seq
            ):
                return self._reject_proposal(
                    body,
                    ReasonCode.VERIFICATION_UNAVAILABLE,
                    self._final_storage_error,
                )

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

            # 2. Anti-equivocation check & head read (T6: catch storage errors on vote-store reads).
            try:
                existing_vote = self._vote_store.get_vote(seq)
            except (sqlite3.Error, OSError) as exc:
                self._proposal_storage_error = f"validator vote store read failed: {exc}"
                return self._reject_proposal(
                    body, ReasonCode.VERIFICATION_UNAVAILABLE, self._proposal_storage_error
                )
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
                    self._proposal_storage_error = None
                    return ValidatorProposalResponse(
                        validator_id=self.validator_id,
                        sequence=format_index(seq),
                        body_digest=body.body_digest,
                        signing_profile=self.signing_profile.value,  # type: ignore[arg-type]
                        accepted=True,
                        vote=existing_vote.vote,
                    )

            # 3. Verify chain linkage against this validator's own finalised head.
            try:
                head = self._vote_store.head()
            except (sqlite3.Error, OSError) as exc:
                self._proposal_storage_error = f"validator head read failed: {exc}"
                return self._reject_proposal(
                    body, ReasonCode.VERIFICATION_UNAVAILABLE, self._proposal_storage_error
                )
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
            try:
                staged_journal = clone_journal_in_memory(self._journal)
            except (sqlite3.Error, OSError) as exc:
                self._proposal_storage_error = f"validator replica clone failed: {exc}"
                return self._reject_proposal(
                    body, ReasonCode.VERIFICATION_UNAVAILABLE, self._proposal_storage_error
                )
            staged_meta = meta.clone()
            keep_staged = False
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
                local_substates = replica_substates(staged_journal, staged_meta)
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
            except (sqlite3.Error, OSError) as exc:
                staged_journal.close()
                self._proposal_storage_error = f"validator replica execution storage error: {exc}"
                return self._reject_proposal(
                    body, ReasonCode.VERIFICATION_UNAVAILABLE, self._proposal_storage_error
                )
            except TranslationRejected as exc:
                staged_journal.close()
                return self._reject_proposal(body, exc.reason, exc.detail)
            except (JournalError, ValueError) as exc:
                staged_journal.close()
                return self._reject_proposal(body, ReasonCode.PAYLOAD_DIGEST_MISMATCH, str(exc))

            try:
                # 5. Compare every sub-state digest, manifest, roots, and body bytes.
                proposed_manifest_dict = body.compartment_manifest.model_dump(
                    mode="json", by_alias=True
                )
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
                if local_proposed.body_digest != body.body_digest or dumps(
                    local_proposed.body
                ) != dumps(body.body):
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
                except (sqlite3.Error, OSError) as exc:
                    self._proposal_storage_error = f"validator vote intent write failed: {exc}"
                    return self._reject_proposal(
                        body, ReasonCode.VERIFICATION_UNAVAILABLE, self._proposal_storage_error
                    )

                if prior_record is not None and prior_record.vote is not None:
                    self._proposal_storage_error = None
                    return ValidatorProposalResponse(
                        validator_id=self.validator_id,
                        sequence=format_index(seq),
                        body_digest=local_proposed.body_digest,
                        signing_profile=self.signing_profile.value,  # type: ignore[arg-type]
                        accepted=True,
                        vote=prior_record.vote,
                    )

                # 7. Sign with real SLH-DSA key OUTSIDE _state_lock so /healthz remains responsive (TMO-07).
                sign_key_record = self.keystore.key_record
                sign_fn = self.keystore.sign_fn
                exec_domain = genesis.ledger.execution_domain_digest
                profile = self.signing_profile
                self._state_lock.release()
                try:
                    vote = create_validator_vote(
                        local_proposed.body,
                        key_record=sign_key_record,
                        sign_fn=sign_fn,
                        validator_id=self.validator_id,
                        execution_domain_digest=exec_domain,
                        signing_profile=profile,
                    )
                finally:
                    self._state_lock.acquire()
                try:
                    self._vote_store.store_signed_vote(
                        sequence=seq,
                        body_digest=local_proposed.body_digest,
                        vote=vote,
                    )
                except (sqlite3.Error, OSError) as exc:
                    self._proposal_storage_error = f"validator vote persist failed: {exc}"
                    return self._reject_proposal(
                        body, ReasonCode.VERIFICATION_UNAVAILABLE, self._proposal_storage_error
                    )
                # Cache verified staged state so submit_validator_final avoids redundant re-execution.
                self._clear_staged_cache_locked()
                self._staged_cache = (
                    seq,
                    local_proposed.body_digest,
                    expected_prev,
                    staged_journal,
                    staged_meta,
                    local_substates,
                )
                keep_staged = True
                self._proposal_storage_error = None
                return ValidatorProposalResponse(
                    validator_id=self.validator_id,
                    sequence=format_index(seq),
                    body_digest=local_proposed.body_digest,
                    signing_profile=self.signing_profile.value,  # type: ignore[arg-type]
                    accepted=True,
                    vote=vote,
                )
            finally:
                if not keep_staged:
                    staged_journal.close()

    def submit_validator_final(
        self,
        body: ValidatorFinalRequest,
        *,
        idempotency_key: str,
    ) -> ValidatorFinalResponse:
        del idempotency_key
        with self._lock, self._state_lock:
            genesis, meta = self._ensure_genesis_locked()
            if self._replica_error is not None:
                try:
                    head_err = self._vote_store.head()
                except (sqlite3.Error, OSError) as exc:
                    raise LedgerProblemError(
                        code="VERIFICATION_UNAVAILABLE",
                        status=503,
                        title="Validator Storage Unavailable",
                        detail=f"validator head read failed: {exc}",
                        reason_codes=[ReasonCode.VERIFICATION_UNAVAILABLE],
                        retryable=True,
                    ) from exc
                return ValidatorFinalResponse(
                    validator_id=self.validator_id,
                    sequence=str(body.finalized_checkpoint.body["sequence"]),
                    body_digest=body.finalized_checkpoint.body_digest,
                    applied=False,
                    head_sequence="0" if head_err is None else format_index(head_err.sequence),
                    reason_codes=[ReasonCode.VERIFICATION_UNAVAILABLE],
                )
            finalized = body.finalized_checkpoint.to_finalized_checkpoint()
            seq = parse_index(finalized.body["sequence"])
            try:
                head = self._vote_store.head()
            except (sqlite3.Error, OSError) as exc:
                self._final_read_error = f"validator head read failed at {seq}: {exc}"
                raise LedgerProblemError(
                    code="VERIFICATION_UNAVAILABLE",
                    status=503,
                    title="Validator Storage Unavailable",
                    detail=self._final_read_error,
                    reason_codes=[ReasonCode.VERIFICATION_UNAVAILABLE],
                    retryable=True,
                ) from exc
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

            # 2. Idempotent if already applied with the exact same digest (T6: catch storage read errors).
            try:
                existing_final = self._vote_store.get_finalized(seq)
            except (sqlite3.Error, OSError) as exc:
                self._final_read_error = f"validator finalized read failed at {seq}: {exc}"
                return ValidatorFinalResponse(
                    validator_id=self.validator_id,
                    sequence=format_index(seq),
                    body_digest=finalized.body_digest,
                    applied=False,
                    head_sequence=cur_head_seq_str,
                    reason_codes=[ReasonCode.VERIFICATION_UNAVAILABLE],
                )
            if existing_final is not None:
                if existing_final["body_digest"] == finalized.body_digest:
                    self._final_read_error = None
                    self._final_storage_error = None
                    self._final_storage_error_seq = None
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

            try:
                stored_vote = self._vote_store.get_vote(seq)
            except (sqlite3.Error, OSError) as exc:
                self._final_read_error = f"validator vote read failed at {seq}: {exc}"
                return ValidatorFinalResponse(
                    validator_id=self.validator_id,
                    sequence=format_index(seq),
                    body_digest=finalized.body_digest,
                    applied=False,
                    head_sequence=cur_head_seq_str,
                    reason_codes=[ReasonCode.VERIFICATION_UNAVAILABLE],
                )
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

            # 4. Reuse verified staged copy from proposal voting when exact (seq, body_digest, prev)
            # matches; otherwise re-execute deterministically on a fresh staged copy.
            cached = self._staged_cache
            if (
                cached is not None
                and cached[0] == seq
                and cached[1] == finalized.body_digest
                and cached[2] == expected_prev
            ):
                self._staged_cache = None
                staged_journal = cached[3]
                staged_meta = cached[4]
                precomputed_substates: dict[str, str] | None = cached[5]
            else:
                self._clear_staged_cache_locked()
                try:
                    staged_journal = clone_journal_in_memory(self._journal)
                except (sqlite3.Error, OSError) as exc:
                    self._final_read_error = f"validator final replica clone failed at {seq}: {exc}"
                    return ValidatorFinalResponse(
                        validator_id=self.validator_id,
                        sequence=format_index(seq),
                        body_digest=finalized.body_digest,
                        applied=False,
                        head_sequence=cur_head_seq_str,
                        reason_codes=[ReasonCode.VERIFICATION_UNAVAILABLE],
                    )
                staged_meta = meta.clone()
                precomputed_substates = None
            try:
                if precomputed_substates is None:
                    reexecute_proposal_transactions(
                        genesis=genesis,
                        journal=staged_journal,
                        meta=staged_meta,
                        proposal=proposal,
                        checkpoint_anchor=checkpoint_anchor,
                    )
                    staged_journal.verify_conservation()
                    staged_substates = replica_substates(staged_journal, staged_meta)
                else:
                    staged_substates = precomputed_substates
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
                # Ruling 20 (S2): every account's checkpoint anchor moves with every final block,
                # identically on sequencer and validators; any POLICY_UPDATE in this block applies on top.
                for acct_id in sorted(staged_meta.account_policy_states):
                    staged_meta.account_policy_states[acct_id]["checkpoint_digest"] = (
                        finalized.body_digest
                    )
                finalized_dict = finalized.to_dict()
                meta_dict = staged_meta.to_dict()
                issued_at_int = parse_index(finalized.body["issued_at"])
                # Write-ahead intent BEFORE touching replica.sqlite3 so any crash between
                # backup() and record_finalized() is detected and repaired automatically.
                self._vote_store.stage_pending_final(
                    sequence=seq,
                    body_digest=finalized.body_digest,
                    issued_at=issued_at_int,
                    finalized_dict=finalized_dict,
                    meta_dict=meta_dict,
                )
                staged_journal.connection.backup(self._journal.connection)
            except (sqlite3.Error, OSError) as exc:
                # R12 / Ruling 21 (U3): storage write failures never become HTTP 500; mark degraded
                # and refuse voting on this block only until healed.
                self._final_storage_error = f"validator final storage write failed at {seq}: {exc}"
                self._final_storage_error_seq = seq
                return ValidatorFinalResponse(
                    validator_id=self.validator_id,
                    sequence=format_index(seq),
                    body_digest=finalized.body_digest,
                    applied=False,
                    head_sequence=cur_head_seq_str,
                    reason_codes=[ReasonCode.VERIFICATION_UNAVAILABLE],
                )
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

            try:
                self._vote_store.record_finalized(
                    sequence=seq,
                    body_digest=finalized.body_digest,
                    issued_at=issued_at_int,
                    finalized_dict=finalized_dict,
                    meta_dict=meta_dict,
                )
            except (sqlite3.Error, OSError) as exc:
                self._final_storage_error = f"failed to commit finalized head {seq}: {exc}"
                self._final_storage_error_seq = seq
                return ValidatorFinalResponse(
                    validator_id=self.validator_id,
                    sequence=format_index(seq),
                    body_digest=finalized.body_digest,
                    applied=False,
                    head_sequence=cur_head_seq_str,
                    reason_codes=[ReasonCode.VERIFICATION_UNAVAILABLE],
                )

            self._meta = staged_meta
            self._replica_error = None
            self._final_read_error = None
            self._final_storage_error = None
            self._final_storage_error_seq = None
            self._proposal_storage_error = None
            return ValidatorFinalResponse(
                validator_id=self.validator_id,
                sequence=format_index(seq),
                body_digest=finalized.body_digest,
                applied=True,
                head_sequence=format_index(seq),
            )


__all__ = ["ValidatorService"]

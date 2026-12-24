"""Keyless ledger sequencer implementing ``SequencerBackend`` and ``SequencerHooksBackend``.

Honesty note:
- Local, permissioned hash-chained checkpoint log operated by one administrator
  on one machine (not a public blockchain, not Byzantine-fault-tolerant;
  WWAA v5.3 p. 71 requires no native chain, p. 464 labels checkpoints issuer
  finality).
- Holds NO signing key and never imports ``wwaa_core.crypto_pq.secret``.
- Finalises blocks strictly on threshold distinct valid validator signatures
  (2-of-3 in the demo) verified via ``wwaa_ledger.quorum`` and
  ``wwaa_ledger.checkpoint.finalize_checkpoint``.
- All read routes (status, checkpoint, proof, account, hold, journal, stream)
  read finalised state only. Nothing pays out or unlocks before finality.
- On quorum timeout/failure, the block is NOT final, no receipt is released,
  and the exact same block (same height, transactions, and body digest) is
  frozen and retried when validators return.
"""

from __future__ import annotations

import concurrent.futures
import copy
import hmac
import json
import sqlite3
import sys
import threading
import time
from collections.abc import Iterable, Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Any

import httpx
from fastapi import FastAPI
from wwaa_core.canonical import dumps, format_amount, format_index, parse_index
from wwaa_core.demurrage_q64 import Account, value_at
from wwaa_core.dst import digest, digest_text, tag_for
from wwaa_core.errors import ReasonCode, Stage
from wwaa_core.merkle import hash_leaf, inclusion_proof
from wwaa_core.types import record_digest, validate
from wwaa_core.types.ledger import LEDGER_PRINCIPAL
from wwaa_ledger.checkpoint import (
    CheckpointError,
    FinalizedCheckpoint,
    ProposedCheckpoint,
    build_checkpoint,
    canonical_leaf_bytes,
    finalize_checkpoint,
)
from wwaa_ledger.handlers.policy import unresolved_effects_digest
from wwaa_ledger.journal import ClockRejected, JournalError
from wwaa_ledger.quorum import QuorumError, checkpoint_slot_id, verify_validator_vote
from wwaa_ledger.sql.effects import open_claims_wire
from wwaa_ledger.state import substate_digests
from wwaa_ledger.txtypes import EXEMPT_ACCOUNTS, LedgerOp, is_exempt

from wwaa_services.agent_node.border_contract import ServiceProblemError
from wwaa_services.agent_node.hooks_contract import (
    ClockAdvanceRequest,
    ClockAdvanceResponse,
    HooksLogResponse,
    RecordedHookEntry,
    create_sequencer_hooks_app,
)
from wwaa_services.bootstrap.genesis import Genesis
from wwaa_services.bootstrap.genesis import load as load_genesis
from wwaa_services.ledger_node.config import (
    SequencerConfig,
    async_threadpool_backend,
    install_json_request_logging,
)
from wwaa_services.ledger_node.contract import (
    CLOSED_LEDGER_HOLD_STATES,
    AccountStatusResponse,
    CompartmentManifestView,
    FinalizedCheckpointView,
    InclusionProofResponse,
    JournalEntryView,
    LedgerAccountResponse,
    LedgerAccountRow,
    LedgerClientError,
    LedgerFrozenSlice,
    LedgerHoldResponse,
    LedgerJournalPageResponse,
    LedgerOperationStatusResponse,
    LedgerOpRequest,
    LedgerOpResponse,
    LedgerProblemError,
    LedgerStreamEvent,
    LedgerStreamResponse,
    MerkleProofView,
    PolicyUpdateRequest,
    PolicyUpdateResponse,
    RightsRecordResponse,
    RoyaltyAllocationResponse,
    SequencerHealthResponse,
    ValidatorClient,
    ValidatorFinalRequest,
    ValidatorProposalRequest,
    create_sequencer_app,
)
from wwaa_services.ledger_node.rights import build_allocation
from wwaa_services.ledger_node.sequencer.store import SequencerStore, StoredPendingProposal
from wwaa_services.ledger_node.sequencer.translation import (
    PlannedTx,
    PolicyUpdatePlan,
    ReplicaMetadata,
    TranslationIndeterminate,
    TranslationRejected,
    apply_policy_plan_metadata,
    build_wire_tx,
    clone_journal_in_memory,
    derive_idem_store_key,
    derive_op_store_key,
    execute_verified_envelopes,
    extract_envelope_scope,
    genesis_operations,
    open_threadsafe_journal,
    plan_and_apply_clock_advance,
    reexecute_proposal_transactions,
    replica_substates,
    validate_caller_operation_id,
    verify_and_plan_envelope,
    verify_and_plan_policy_update,
)

_MAX_BATCH_ITEMS = 64
# Bounded grace period after threshold votes arrive to collect the 3rd validator's
# signature so healthy clusters produce 3-of-3 blocks without stalling when one
# validator is down (Ruling 12, finding 26).
THIRD_VOTE_GRACE_MS = 250
_JOURNAL_COMPARTMENTS = frozenset({"balances", "bonds", "budgets", "holds", "log", "policy"})


def _journal_compartments_from_manifest(manifest: Mapping[str, Any]) -> dict[str, str]:
    return {
        str(leaf["label"]): str(leaf["revision_root"])
        for leaf in manifest["compartments"]
        if str(leaf["label"]) in _JOURNAL_COMPARTMENTS
    }


def _req_digest(tag_suffix: str, obj: Mapping[str, Any]) -> str:
    return digest_text(digest(tag_for(tag_suffix), dumps(dict(obj))))


def _canonical_envelope_digest(
    envelope: Mapping[str, Any],
    account_scope: str,
    evidence: Any = (),
) -> str:
    """Order-independent digest for two-sig ``obs.statement`` and evidence ``HOLD_SETTLE`` (Ruling 19)."""
    if (
        account_scope.startswith("multi:obs.statement:")
        and isinstance(envelope.get("att"), list)
        and len(envelope["att"]) == 2
    ):
        sorted_att = sorted(
            (dict(blk) if isinstance(blk, Mapping) else blk for blk in envelope["att"]),
            key=lambda b: dumps(b) if isinstance(b, Mapping) else b"",
        )
        canonical_env = dict(envelope)
        canonical_env["att"] = sorted_att
        return _req_digest("wwap.envelope", canonical_env)
    if account_scope.startswith("evidence:hold_settle:"):
        ev_blocks = _evidence_sig_blocks(evidence)
        sorted_att = sorted(
            (dict(blk) for blk in ev_blocks),
            key=lambda b: dumps(b),
        )
        payload = envelope.get("payload")
        if isinstance(payload, Mapping):
            canonical_ev_req = {
                "hold_id": payload.get("hold_id"),
                "op": payload.get("op"),
                "asset_id": payload.get("asset_id"),
                "exponent": payload.get("exponent"),
                "amount": payload.get("amount"),
                "att": sorted_att,
            }
            return _req_digest("wwap.envelope", canonical_ev_req)
    return _req_digest("wwap.envelope", envelope)


def _evidence_sig_blocks(evidence: Any) -> list[Mapping[str, Any]]:
    """Extract all signature blocks embedded inside ``LedgerOpRequest.evidence`` items."""
    out: list[Mapping[str, Any]] = []
    if not isinstance(evidence, list):
        return out
    for item in evidence:
        rec_type = getattr(item, "record_type", None)
        body = getattr(item, "body", None)
        if not isinstance(body, Mapping):
            continue
        att: Any = None
        if rec_type == "obs.cosigned":
            att = body.get("att")
        elif rec_type == "wwap.envelope":
            if body.get("type") == "obs.cosigned" and isinstance(body.get("payload"), Mapping):
                att = body["payload"].get("att")
            elif body.get("type") == "obs.statement":
                att = body.get("att")
        if isinstance(att, list):
            for blk in att:
                if isinstance(blk, Mapping):
                    out.append(blk)
    return out


def _scope_contains_account(account_scope: str, account_id: str) -> bool:
    """Return True if a multi-party scope (evidence settle, bilateral, multi-sig obs) includes ``account_id``."""
    for prefix in ("evidence:hold_settle:", "bilateral:", "multi:obs.statement:"):
        if account_scope.startswith(prefix):
            parties = account_scope[len(prefix) :].split(",")
            return account_id in parties
    return False


@dataclass(frozen=True, slots=True)
class _VoteOutcome:
    kind: str  # "vote" | "rejected" | "unavailable"
    vote: dict[str, Any] | None = None
    reason_codes: tuple[ReasonCode, ...] = ()
    detail: str | None = None


@dataclass(frozen=True, slots=True)
class _QuorumOutcome:
    status: str  # "FINAL" | "REJECTED" | "UNAVAILABLE"
    finalized: FinalizedCheckpoint | None = None
    reason_codes: tuple[ReasonCode, ...] = ()
    detail: str | None = None


@dataclass
class _BatchTicket:
    """One queued write operation waiting for block assembly and finality."""

    kind: str  # "op" | "policy" | "clock"
    idempotency_key: str
    body_digest: str
    payload: Any
    wait_ms: int | None
    account_scope: str = ""
    store_key: str = ""
    idem_store_key: str = ""
    record_digest_key: str | None = None
    envelope_digest: str = ""
    done: threading.Event = field(default_factory=threading.Event)
    result: Any = None
    error: Exception | None = None


class SequencerService:
    """Keyless sequencer implementing ``SequencerBackend`` and ``SequencerHooksBackend``."""

    def __init__(
        self,
        config: SequencerConfig,
        *,
        genesis: Genesis | None = None,
        validator_clients: Mapping[str, ValidatorClient] | None = None,
    ) -> None:
        self.config = config
        self.genesis: Genesis = (
            genesis if genesis is not None else load_genesis(config.genesis_path)
        )
        self.config.data_dir.mkdir(parents=True, exist_ok=True)
        self._store = SequencerStore(config.data_dir / "sequencer_meta.sqlite3")
        self._journal = open_threadsafe_journal(
            config.data_dir / "sequencer.sqlite3",
            ledger_principal=LEDGER_PRINCIPAL,
        )

        saved_meta = self._store.load_metadata()
        self._meta: ReplicaMetadata = (
            ReplicaMetadata.from_dict(saved_meta)
            if saved_meta is not None
            else ReplicaMetadata.from_genesis(self.genesis)
        )

        self._owns_clients = validator_clients is None
        if validator_clients is not None:
            self._validators: dict[str, ValidatorClient] = dict(validator_clients)
        else:
            self._validators = self._build_validator_clients()

        # Lock ordering is strictly ``_cut_lock`` before ``_state_lock``.
        # ``_cut_lock`` serialises block assembly and quorum collection (single writer);
        # ``_state_lock`` guards short SQLite / metadata reads and commits and is NEVER
        # held across network I/O so reads and fast-path checks never block on slow votes.
        self._cut_lock = threading.Lock()
        self._state_lock = threading.RLock()
        # (account, policy epoch) -> the finalised record that set it. It never changes.
        self._policy_records: dict[tuple[str, str], dict[str, Any]] = {}
        self._batch_cond = threading.Condition()
        self._batch_queue: list[_BatchTicket] = []
        self._inflight_tickets: list[_BatchTicket] = []
        self._batch_gate: threading.Event | None = None
        self._stream_cond = threading.Condition()
        self._close_future: concurrent.futures.Future[None] = concurrent.futures.Future()
        # TMO-06: long-lived background executor for post-commit final delivery and single-flight
        # per-validator catch-up (at most one sync/catch-up per validator at a time, outside _cut_lock).
        self._sync_executor = concurrent.futures.ThreadPoolExecutor(
            max_workers=max(1, len(self._validators)),
            thread_name_prefix=f"wwaa-seq-sync-{id(self)}",
        )
        self._sync_cond = threading.Condition()
        self._validator_target_seq: dict[str, int] = {}
        self._validator_sync_active: set[str] = set()
        self._storage_error: str | None = None
        self._read_storage_error: str | None = None
        self._replica_error: str | None = None
        self._closed = False
        self._batch_worker = threading.Thread(
            target=self._batch_worker_loop,
            name=f"wwaa-seq-batch-{id(self)}",
            daemon=True,
        )
        self._batch_worker.start()

    def _reconcile_pending_final_locked(self) -> int | None:
        """Finish or discard a half-applied final block left between the two databases."""
        if self._replica_error is not None:
            raise sqlite3.DatabaseError(self._replica_error)
        pending_final = self._store.get_pending_final()
        if pending_final is None:
            return None
        payload = pending_final["payload"]
        actual_j = substate_digests(self._journal)
        pending_j = _journal_compartments_from_manifest(
            payload["checkpoint_dict"]["compartment_manifest"]
        )
        if actual_j == pending_j:
            self._store.commit_finalized_block(
                sequence=int(payload["sequence"]),
                body_digest=str(payload["body_digest"]),
                checkpoint_dict=payload["checkpoint_dict"],
                proposal_dict=payload["proposal_dict"],
                meta_dict=payload["meta_dict"],
                journal_rows=payload["journal_rows"],
                op_records=payload["op_records"],
                policy_records=payload["policy_records"],
                clock_records=payload["clock_records"],
                hook_entries=payload["hook_entries"],
                stream_events=payload["stream_events"],
            )
            self._storage_error = None
            self._meta = ReplicaMetadata.from_dict(payload["meta_dict"])
            with self._stream_cond:
                self._stream_cond.notify_all()
            return int(payload["sequence"])

        latest = self._store.latest_checkpoint()
        if latest is None:
            head_matches = self._journal.transaction_count() == 0
        else:
            head_matches = actual_j == _journal_compartments_from_manifest(
                latest[2]["compartment_manifest"]
            )
        if head_matches:
            self._store.clear_pending_final()
            return None

        self._replica_error = (
            f"sequencer journal matches neither checkpoint head nor pending final "
            f"sequence {pending_final['sequence']}"
        )
        raise sqlite3.DatabaseError(self._replica_error)

    @contextmanager
    def _guard_storage_read(
        self, label: str, *, hooks: bool = False, reconcile: bool = True
    ) -> Iterator[None]:
        """Catch storage read errors, degrade health until next successful read, and answer 503 (U6)."""
        try:
            if reconcile:
                reconciled_seq = self._reconcile_pending_final_locked()
                if reconciled_seq is not None:
                    self._schedule_validator_sync(self._validators.keys(), reconciled_seq)
            yield
        except (sqlite3.Error, OSError) as exc:
            self._read_storage_error = f"sequencer {label} failed: {exc}"
            if hooks:
                raise ServiceProblemError(
                    code="VERIFICATION_UNAVAILABLE",
                    status=503,
                    title="Storage Unavailable",
                    detail=self._read_storage_error,
                    reason_codes=[ReasonCode.VERIFICATION_UNAVAILABLE],
                    retryable=True,
                ) from exc
            raise LedgerProblemError(
                code="VERIFICATION_UNAVAILABLE",
                status=503,
                title="Storage Unavailable",
                detail=self._read_storage_error,
                reason_codes=[ReasonCode.VERIFICATION_UNAVAILABLE],
                retryable=True,
            ) from exc
        except (LedgerProblemError, ServiceProblemError):
            self._read_storage_error = None
            raise
        else:
            self._read_storage_error = None

    @property
    def halted_state(self) -> dict[str, Any] | None:
        """Persisted halt details if a block was refused by validators (Ruling 18 R6)."""
        with self._state_lock:
            return self._store.get_halted_state()

    def hold_batcher(self) -> None:
        """Pause batch release until ``release_batcher()`` is called (test-only hook)."""
        with self._batch_cond:
            self._batch_gate = threading.Event()

    def release_batcher(self) -> None:
        """Release a held batcher so queued operations cut together deterministically."""
        with self._batch_cond:
            gate = self._batch_gate
            self._batch_gate = None
            if gate is not None:
                gate.set()
            self._batch_cond.notify_all()

    def batch_queue_size(self) -> int:
        """Return the number of tickets currently waiting in the batch queue."""
        with self._batch_cond:
            return len(self._batch_queue)

    def wait_for_batch_queue(self, count: int) -> None:
        """Wait on the batch condition until at least ``count`` tickets are queued (no wall-clock limit)."""
        with self._batch_cond:
            self._batch_cond.wait_for(lambda: self._closed or len(self._batch_queue) >= count)

    def _build_validator_clients(self) -> dict[str, ValidatorClient]:
        clients: dict[str, ValidatorClient] = {}
        timeout_s = max(1.0, self.config.quorum_timeout_ms / 1000.0)
        for member in self.genesis.validators.members:
            vid = member.validator_id
            if self.config.validator_urls and vid in self.config.validator_urls:
                url = self.config.validator_urls[vid]
            else:
                peer = self.genesis.peer_for_validator(vid)
                url = f"http://{peer.address}:{peer.port}"
            clients[vid] = ValidatorClient(url, timeout=timeout_s)
        return clients

    def start(self) -> FinalizedCheckpoint | None:
        """Ensure genesis Block 0 is finalised and re-offer any pending proposal on restart (R6)."""
        committed_seq: int | None = None
        result: FinalizedCheckpoint | None = None
        with self._cut_lock:
            with self._state_lock:
                reconciled_seq = self._reconcile_pending_final_locked()
                latest = self._store.latest_checkpoint()
                if latest is not None and reconciled_seq is None:
                    actual_j = substate_digests(self._journal)
                    expected_j = _journal_compartments_from_manifest(
                        latest[2]["compartment_manifest"]
                    )
                    if actual_j != expected_j:
                        self._replica_error = (
                            f"sequencer journal does not match finalised checkpoint "
                            f"sequence {latest[0]}"
                        )
                        raise RuntimeError(self._replica_error)
                pending = self._store.get_pending_proposal() if latest is not None else None
            if reconciled_seq is not None:
                committed_seq = reconciled_seq
                if latest is not None:
                    result = FinalizedCheckpoint.from_dict(latest[2])
            if latest is not None:
                if pending is not None:
                    outcome = self._try_finalize_pending_locked(pending)
                    if outcome.finalized is not None:
                        committed_seq = parse_index(outcome.finalized.body["sequence"])
                        result = outcome.finalized
                if result is None:
                    result = FinalizedCheckpoint.from_dict(latest[2])
            else:
                fin0 = self._cut_and_finalize_genesis_locked()
                if fin0 is not None:
                    committed_seq = parse_index(fin0.body["sequence"])
                    result = fin0
        if committed_seq is not None:
            self._schedule_validator_sync(self._validators.keys(), committed_seq)
        return result

    def wait_for_final_delivery(self, timeout: float | None = None) -> bool:
        """Wait until all currently scheduled background final deliveries and catch-ups complete."""
        with self._sync_cond:
            return self._sync_cond.wait_for(
                lambda: self._closed or not self._validator_sync_active,
                timeout=timeout,
            )

    def close(self) -> None:
        with self._batch_cond:
            self._closed = True
            gate = self._batch_gate
            self._batch_gate = None
            if gate is not None:
                gate.set()
            self._batch_cond.notify_all()
        if not self._close_future.done():
            self._close_future.set_result(None)
        with self._stream_cond:
            self._stream_cond.notify_all()
        with self._sync_cond:
            self._sync_cond.notify_all()
        if self._batch_worker.is_alive() and threading.current_thread() is not self._batch_worker:
            self._batch_worker.join(timeout=5.0)
        # Allow any quick in-flight syncs to finish cleanly without hanging on a gated test transport.
        with self._sync_cond:
            self._sync_cond.wait_for(lambda: not self._validator_sync_active, timeout=1.0)
        self._sync_executor.shutdown(wait=False, cancel_futures=True)
        if self._owns_clients:
            for client in self._validators.values():
                client.close()
        with self._cut_lock, self._state_lock:
            self._journal.close()
            self._store.close()

    def create_app(self) -> FastAPI:
        """Create the sequencer FastAPI app via the frozen contract factory."""
        app = create_sequencer_app(async_threadpool_backend(self))
        return install_json_request_logging(app, service_id=self.genesis.ledger.issuer)

    def create_hooks_app(self, *, enabled: bool | None = None) -> FastAPI:
        """Create the env-gated demo clock-hook FastAPI app (zero routes when off)."""
        flag = self.config.demo_hooks if enabled is None else enabled
        app = create_sequencer_hooks_app(
            async_threadpool_backend(self) if flag else None, enabled=flag
        )
        return install_json_request_logging(app, service_id=f"{self.genesis.ledger.issuer}-hooks")

    # -- Genesis block (height 0) --------------------------------------------

    def _cut_and_finalize_genesis_locked(self) -> FinalizedCheckpoint | None:
        with self._state_lock:
            try:
                pending = self._store.get_pending_proposal()
            except (sqlite3.Error, OSError) as exc:
                self._storage_error = f"sequencer genesis pending read failed: {exc}"
                return None
        if pending is not None and pending.sequence == 0:
            outcome = self._try_finalize_pending_locked(pending)
            return outcome.finalized

        with self._state_lock:
            try:
                staged_journal = clone_journal_in_memory(self._journal)
            except (sqlite3.Error, OSError) as exc:
                self._storage_error = f"sequencer genesis journal clone failed: {exc}"
                return None
            staged_meta = self._meta.clone()
        try:
            planned = genesis_operations(self.genesis, staged_meta)
            applied_wire: list[dict[str, Any]] = []
            journal_rows: list[dict[str, Any]] = []
            for item in planned:
                result = staged_journal.apply(item.tx_header, item.payload, item.supplement)
                wire = build_wire_tx(item.tx_header, result)
                leaf_idx = staged_meta.append_history_leaf(wire)
                tx_dig = digest_text(record_digest("ledger.transaction", wire))
                l_hash = digest_text(hash_leaf(canonical_leaf_bytes(wire)))
                applied_wire.append(wire)
                journal_rows.append(
                    {
                        "tx_id": wire["tx_id"],
                        "tx_digest": tx_dig,
                        "leaf_hash": l_hash,
                        "leaf_index": leaf_idx,
                        "recorded_epoch": result.ledger_epoch,
                        "op": wire["op"],
                        "tx": wire,
                    }
                )
            staged_journal.verify_conservation()
            substates = replica_substates(staged_journal, staged_meta)
            proposed = build_checkpoint(
                height=0,
                previous_checkpoint_digest=None,
                block_transactions=applied_wire,
                substate_roots=substates,
                validator_set=self.genesis.validators.validator_set,
                epoch=staged_journal.clock(),
                issued_at=staged_journal.clock(),
                prior_events=[],
                issuer=self.genesis.ledger.issuer,
                log_namespace=self.genesis.ledger.log_namespace,
                branch_id=self.genesis.ledger.branch_id,
                genesis_sequence=0,
            )
        finally:
            staged_journal.close()

        proposal_req = ValidatorProposalRequest(
            signing_profile=self.genesis.validators.signing_profile.value,  # type: ignore[arg-type]
            execution_domain_digest=self.genesis.ledger.execution_domain_digest,
            body=proposed.body,
            body_digest=proposed.body_digest,
            tx_root=proposed.tx_root,
            compartment_manifest=CompartmentManifestView.model_validate(
                proposed.compartment_manifest
            ),
            envelopes=[],
            transactions=applied_wire,
        )
        bundle = {
            "proposal": proposal_req.model_dump(mode="json", by_alias=True),
            "proposed": {
                "body": proposed.body,
                "body_digest": proposed.body_digest,
                "tx_root": proposed.tx_root,
                "compartment_manifest": proposed.compartment_manifest,
            },
            "planned_txs": [
                {
                    "tx_header": p.tx_header,
                    "payload": p.payload,
                    "supplement": p.supplement,
                }
                for p in planned
            ],
            "journal_rows": journal_rows,
            "meta": staged_meta.to_dict(),
            "op_items": [],
            "reg_items": [],
            "policy_items": [],
            "clock_items": [],
            "hook_entries": [],
        }
        with self._state_lock:
            try:
                self._store.save_pending_proposal(0, proposed.body_digest, bundle)
                stored = self._store.get_pending_proposal()
            except (sqlite3.Error, OSError) as exc:
                self._storage_error = f"sequencer genesis pending write failed: {exc}"
                return None
        assert stored is not None
        outcome = self._try_finalize_pending_locked(stored)
        return outcome.finalized

    # -- Validator quorum & background final delivery / catch-up -------------

    def _schedule_validator_sync(self, vids: Iterable[str], target_seq: int) -> None:
        """Schedule background final delivery/catch-up up to ``target_seq`` (inclusive).

        At most one sync/catch-up worker runs per validator at a time (TMO-06).
        Always called outside ``_cut_lock``.
        """
        if self._closed or target_seq < 0:
            return
        to_launch: list[str] = []
        with self._sync_cond:
            if self._closed:
                return
            for vid in vids:
                if vid not in self._validators:
                    continue
                prev = self._validator_target_seq.get(vid, -1)
                if target_seq > prev:
                    self._validator_target_seq[vid] = target_seq
                if vid not in self._validator_sync_active:
                    self._validator_sync_active.add(vid)
                    to_launch.append(vid)
        for vid in to_launch:
            try:
                self._sync_executor.submit(self._run_validator_sync, vid)
            except RuntimeError:
                with self._sync_cond:
                    self._validator_sync_active.discard(vid)
                    self._sync_cond.notify_all()

    def _run_validator_sync(self, vid: str) -> None:
        client = self._validators[vid]
        target_seq = -1
        progressed = True
        try:
            while True:
                with self._sync_cond:
                    latest_target = self._validator_target_seq.get(vid, -1)
                    if self._closed or not progressed or latest_target <= target_seq:
                        # Stop being active under the same lock as this last look at the target, so
                        # that a block scheduled right after it starts a new worker.
                        self._validator_sync_active.discard(vid)
                        self._sync_cond.notify_all()
                        return
                target_seq = latest_target
                progressed = self._catch_up_validator_to(vid, client, target_seq)
        except BaseException:
            # Unexpected error: this worker is still active, so free the validator for the next one.
            with self._sync_cond:
                self._validator_sync_active.discard(vid)
                self._sync_cond.notify_all()
            raise

    def _catch_up_validator_to(
        self, vid: str, client: ValidatorClient, target_seq: int
    ) -> bool:
        """Deliver finals and catch up ``vid`` sequentially through ``target_seq`` (inclusive)."""
        if self._closed:
            return False

        # Fast path: deliver the target block's final directly (1 round-trip when vid voted on it).
        try:
            with self._state_lock:
                if self._closed:
                    return False
                target_final = self._store.get_checkpoint(target_seq)
        except sqlite3.Error:
            return False
        if target_final is not None:
            try:
                fin_req = ValidatorFinalRequest(
                    finalized_checkpoint=FinalizedCheckpointView.model_validate(target_final)
                )
                fin_idem = f"final-{target_seq}-{str(target_final['body_digest'])[:24]}"
                fin_resp = client.submit_validator_final(fin_req, idempotency_key=fin_idem)
                if fin_resp.applied:
                    return True
            except (httpx.HTTPError, LedgerClientError, OSError, ValueError):
                return False

        if self._closed:
            return False
        try:
            health = client.get_healthz()
        except (httpx.HTTPError, LedgerClientError, OSError, ValueError):
            return False
        if health.head_digest is None:
            v_next = 0
        else:
            v_next = parse_index(health.head_sequence) + 1
        while v_next <= target_seq:
            if self._closed:
                return False
            try:
                with self._state_lock:
                    if self._closed:
                        return False
                    archived_prop = self._store.get_proposal_archive(v_next)
                    archived_final = self._store.get_checkpoint(v_next)
            except sqlite3.Error:
                return False
            if archived_prop is None or archived_final is None:
                return False
            try:
                fin_req = ValidatorFinalRequest(
                    finalized_checkpoint=FinalizedCheckpointView.model_validate(archived_final)
                )
                fin_idem = f"final-{v_next}-{str(archived_final['body_digest'])[:24]}"
                fin_resp = client.submit_validator_final(fin_req, idempotency_key=fin_idem)
                if not fin_resp.applied:
                    prop_req = ValidatorProposalRequest.model_validate(archived_prop)
                    prop_idem = f"prop-{v_next}-{prop_req.body_digest[:24]}"
                    client.submit_validator_proposal(prop_req, idempotency_key=prop_idem)
                    fin_resp2 = client.submit_validator_final(fin_req, idempotency_key=fin_idem)
                    if not fin_resp2.applied:
                        return False
            except (httpx.HTTPError, LedgerClientError, OSError, ValueError):
                return False
            v_next += 1
        return True

    def _wait_validator_sync_for_quorum(
        self,
        vid: str,
        *,
        stop_event: threading.Event,
        deadline: float,
    ) -> bool:
        """Wait for ``vid``'s single-flight catch-up while quorum is still needed; returns True if idle."""
        with self._sync_cond:
            while not self._closed and not stop_event.is_set() and vid in self._validator_sync_active:
                rem = deadline - time.monotonic()
                if rem <= 0:
                    return False
                self._sync_cond.wait(timeout=min(rem, 0.25))
            return not self._closed and not stop_event.is_set() and vid not in self._validator_sync_active

    def _propose_to_one(
        self,
        vid: str,
        client: ValidatorClient,
        proposal_req: ValidatorProposalRequest,
        seq: int,
        *,
        stop_event: threading.Event,
        deadline: float,
    ) -> _VoteOutcome:
        idem = f"prop-{seq}-{proposal_req.body_digest[:24]}"
        try:
            resp = client.submit_validator_proposal(proposal_req, idempotency_key=idem)
        except (httpx.HTTPError, LedgerClientError, OSError, ValueError) as exc:
            return _VoteOutcome(kind="unavailable", detail=str(exc))
        if resp.accepted and resp.vote is not None:
            return _VoteOutcome(kind="vote", vote=resp.vote)
        # If the validator lagged behind, schedule single-flight background catch-up to seq - 1.
        # If other validators already satisfy quorum, stop_event lets this worker exit promptly
        # while the background catch-up continues uninterrupted (TMO-06).
        if seq > 0 and resp.detail and "expected next sequence" in resp.detail:
            self._schedule_validator_sync((vid,), seq - 1)
            if not self._wait_validator_sync_for_quorum(
                vid, stop_event=stop_event, deadline=deadline
            ):
                return _VoteOutcome(
                    kind="unavailable",
                    detail="validator catching up in background",
                )
            try:
                resp2 = client.submit_validator_proposal(proposal_req, idempotency_key=idem)
                if resp2.accepted and resp2.vote is not None:
                    return _VoteOutcome(kind="vote", vote=resp2.vote)
                resp = resp2
            except (httpx.HTTPError, LedgerClientError, OSError, ValueError) as exc:
                return _VoteOutcome(kind="unavailable", detail=str(exc))
        # Distinguish transient unavailability (e.g., degraded replica) from deterministic refusal.
        reasons = tuple(resp.reason_codes)
        if ReasonCode.VERIFICATION_UNAVAILABLE in reasons:
            return _VoteOutcome(kind="unavailable", reason_codes=reasons, detail=resp.detail)
        return _VoteOutcome(kind="rejected", reason_codes=reasons, detail=resp.detail)

    def _collect_quorum(
        self,
        proposed: ProposedCheckpoint,
        proposal_req: ValidatorProposalRequest,
        *,
        wait_ms: int | None = None,
    ) -> _QuorumOutcome:
        if self._closed:
            return _QuorumOutcome(
                status="UNAVAILABLE",
                reason_codes=(ReasonCode.VERIFICATION_UNAVAILABLE,),
                detail="sequencer is closing",
            )
        threshold = self.genesis.validators.threshold
        total_validators = len(self._validators)
        reject_limit = max(1, total_validators - threshold + 1)
        vset = self.genesis.validators.validator_set
        key_records = self.genesis.validator_keys_by_id()
        profile = self.genesis.validators.signing_profile
        domain = self.genesis.ledger.execution_domain_digest
        expected_slot = checkpoint_slot_id(proposed.body)
        seq = parse_index(proposed.body["sequence"])
        effective_timeout_ms = (
            self.config.quorum_timeout_ms if wait_ms is None else max(wait_ms, self.config.quorum_timeout_ms)
        )
        timeout_s = max(0.05, effective_timeout_ms / 1000.0)
        grace_s = THIRD_VOTE_GRACE_MS / 1000.0

        valid_votes: list[dict[str, Any]] = []
        seen_key_ids: set[str] = set()
        reject_reasons: list[ReasonCode] = []
        reject_details: list[str] = []
        rejected_count = 0

        quorum_done = threading.Event()
        overall_deadline = time.monotonic() + timeout_s
        pool = concurrent.futures.ThreadPoolExecutor(max_workers=max(1, total_validators))
        try:
            pending_futs: set[concurrent.futures.Future[_VoteOutcome]] = {
                pool.submit(
                    self._propose_to_one,
                    vid,
                    client,
                    proposal_req,
                    seq,
                    stop_event=quorum_done,
                    deadline=overall_deadline,
                )
                for vid, client in self._validators.items()
            }
            quorum_deadline: float | None = None

            while pending_futs:
                if self._closed:
                    break
                now = time.monotonic()
                active_deadline = (
                    min(overall_deadline, quorum_deadline)
                    if quorum_deadline is not None
                    else overall_deadline
                )
                rem = active_deadline - now
                if rem <= 0:
                    break
                done, _ = concurrent.futures.wait(
                    pending_futs | {self._close_future},
                    timeout=rem,
                    return_when=concurrent.futures.FIRST_COMPLETED,
                )
                if self._close_future in done or self._closed:
                    break
                done_votes = done - {self._close_future}
                if not done_votes:
                    break
                pending_futs -= done_votes
                for fut in done_votes:
                    try:
                        outcome = fut.result()
                    except Exception:
                        continue
                    if outcome.kind == "rejected":
                        rejected_count += 1
                        reject_reasons.extend(outcome.reason_codes)
                        if outcome.detail:
                            reject_details.append(outcome.detail)
                        if rejected_count >= reject_limit:
                            return _QuorumOutcome(
                                status="REJECTED",
                                reason_codes=tuple(
                                    dict.fromkeys(reject_reasons)
                                    or [ReasonCode.PAYLOAD_DIGEST_MISMATCH]
                                ),
                                detail="; ".join(reject_details) or "proposal rejected by validators",
                            )
                        continue
                    if outcome.kind != "vote" or outcome.vote is None:
                        continue
                    check = verify_validator_vote(
                        outcome.vote,
                        body_digest=proposed.body_digest,
                        validator_set=vset,
                        key_records=key_records,
                        signing_profile=profile,
                        expected_execution_domain_digest=domain,
                        expected_policy_epoch=proposed.body["epoch"],
                        expected_slot_id=expected_slot,
                    )
                    if check.valid and check.key_id is not None and check.key_id not in seen_key_ids:
                        seen_key_ids.add(check.key_id)
                        valid_votes.append(outcome.vote)
                        if len(valid_votes) >= total_validators:
                            pending_futs = set()
                            break
                        if len(valid_votes) >= threshold and quorum_deadline is None:
                            quorum_deadline = time.monotonic() + grace_s
        finally:
            quorum_done.set()
            with self._sync_cond:
                self._sync_cond.notify_all()
            pool.shutdown(wait=False, cancel_futures=True)

        if len(valid_votes) < threshold:
            return _QuorumOutcome(
                status="UNAVAILABLE",
                reason_codes=(ReasonCode.VERIFICATION_UNAVAILABLE,),
                detail="validator quorum not reached within wait limit",
            )

        try:
            finalized = finalize_checkpoint(
                proposed,
                valid_votes,
                validator_set=vset,
                key_records=key_records,
                signing_profile=profile,
                expected_execution_domain_digest=domain,
            )
        except (CheckpointError, QuorumError) as exc:
            return _QuorumOutcome(
                status="UNAVAILABLE",
                reason_codes=(ReasonCode.VERIFICATION_UNAVAILABLE,),
                detail=f"checkpoint finalisation failed: {exc}",
            )
        return _QuorumOutcome(status="FINAL", finalized=finalized)

    def _try_finalize_pending_locked(
        self,
        pending: StoredPendingProposal,
    ) -> _QuorumOutcome:
        """Attempt to finalise the exact frozen pending proposal; commit ONLY on quorum.

        Quorum collection always runs up to ``self.config.quorum_timeout_ms`` and
        never holds ``self._state_lock`` across validator I/O so reads and
        fast-path checks remain responsive while votes are collected.

        Ruling 18 (R6):
        - If two validators deterministically refuse the proposal, STOP the
          sequencer without abandoning ``pending_proposal``: keep the exact
          pending bytes on disk, persist ``halted_state`` with height and
          reason codes, log one structured JSON event, and answer callers
          ``UNKNOWN`` / ``INDETERMINATE`` until the exact same block finalises
          or an operator resolves the fault.
        - If too few validators answered, keep ``pending_proposal`` frozen for
          exact byte-for-byte retry once validators return.
        """
        bundle = pending.bundle
        prop_meta = bundle["proposed"]
        proposed = ProposedCheckpoint(
            body=prop_meta["body"],
            body_digest=prop_meta["body_digest"],
            tx_root=prop_meta["tx_root"],
            compartment_manifest=prop_meta["compartment_manifest"],
        )
        proposal_req = ValidatorProposalRequest.model_validate(bundle["proposal"])
        outcome = self._collect_quorum(proposed, proposal_req)
        if outcome.status == "REJECTED":
            # Ruling 18 (R6): NEVER abandon a refused block! Stop the sequencer, keep exact
            # pending bytes, persist halted_state, and log height + validator reason codes.
            reasons = list(outcome.reason_codes) or [ReasonCode.PAYLOAD_DIGEST_MISMATCH]
            detail = outcome.detail or "proposal refused by validators"
            with self._state_lock:
                try:
                    self._store.save_halted_state(
                        sequence=pending.sequence,
                        body_digest=pending.body_digest,
                        reason_codes=[r.value for r in reasons],
                        detail=detail,
                    )
                except (sqlite3.Error, OSError) as exc:
                    self._storage_error = f"failed to persist halted_state: {exc}"
            sys.stdout.write(
                json.dumps(
                    {
                        "service": self.genesis.ledger.issuer,
                        "event": "sequencer_halted",
                        "height": pending.sequence,
                        "body_digest": pending.body_digest,
                        "reason_codes": [r.value for r in reasons],
                        "detail": detail,
                    },
                    sort_keys=True,
                )
                + "\n"
            )
            sys.stdout.flush()
            return outcome

        if outcome.status != "FINAL" or outcome.finalized is None:
            return outcome

        if self._closed:
            return _QuorumOutcome(
                status="UNAVAILABLE",
                reason_codes=(ReasonCode.VERIFICATION_UNAVAILABLE,),
                detail="sequencer is closing",
            )

        finalized = outcome.finalized

        # Commit to sequencer's durable finalised journal atomically ONLY AFTER quorum finality.
        # Final delivery to validators runs AFTER commit and OUTSIDE _cut_lock (TMO-06).
        # Ruling 21 (T5): keep the commit-time clone INSIDE the storage handler so transient I/O
        # faults never escape as HTTP 500 or leave co-batched callers hanging for 30 s.
        with self._state_lock:
            if self._closed:
                return _QuorumOutcome(
                    status="UNAVAILABLE",
                    reason_codes=(ReasonCode.VERIFICATION_UNAVAILABLE,),
                    detail="sequencer is closing",
                )
            prev_digest = proposal_req.body["previous_checkpoint_digest"]
            checkpoint_anchor = (
                self.genesis.ledger.genesis_checkpoint_digest
                if prev_digest is None
                else prev_digest
            )
            new_meta = self._meta.clone()
            commit_journal = None
            commit_payload: dict[str, Any]
            try:
                commit_journal = clone_journal_in_memory(self._journal)
                # Replay the proposal with the validators' shared path so budgets and txs match.
                reexecute_proposal_transactions(
                    genesis=self.genesis,
                    journal=commit_journal,
                    meta=new_meta,
                    proposal=proposal_req,
                    checkpoint_anchor=checkpoint_anchor,
                )
                commit_journal.verify_conservation()
                commit_substates = replica_substates(commit_journal, new_meta)
                final_compartments = {
                    leaf["label"]: leaf["revision_root"]
                    for leaf in finalized.compartment_manifest["compartments"]
                }
                if commit_substates != final_compartments:
                    self._storage_error = (
                        f"sequencer commit substate mismatch at sequence {pending.sequence}"
                    )
                    return _QuorumOutcome(
                        status="UNAVAILABLE",
                        reason_codes=(ReasonCode.PAYLOAD_DIGEST_MISMATCH,),
                        detail=self._storage_error,
                    )

                # Ruling 20 (S2): every account's checkpoint anchor moves with every final block,
                # identically on sequencer and validators; any POLICY_UPDATE in this block applies on top.
                for acct_id in sorted(new_meta.account_policy_states):
                    new_meta.account_policy_states[acct_id]["checkpoint_digest"] = finalized.body_digest

                all_leaves = new_meta.history_leaves()
                seq_str = format_index(pending.sequence)

                # Build finalised responses (with inclusion proofs and receipts!) for every op in the block.
                op_records: list[dict[str, Any]] = []
                for item in bundle.get("op_items", []):
                    leaf_idx = int(item["primary_leaf_index"])
                    proof = inclusion_proof(all_leaves, leaf_idx)
                    proof_view = MerkleProofView.model_validate(proof.to_dict())
                    allocation = item.get("allocation")
                    allocation_digest = (
                        digest_text(record_digest("royalty.allocation", allocation))
                        if allocation is not None else item["primary_tx_digest"]
                    )
                    receipt = validate(
                        "vouch.receipt",
                        {
                            "schema": "wwaa-poc/vouch.receipt/1",
                            "accepted_contract_digest": item["contract_digest"],
                            "allocation_digest": allocation_digest,
                            "status": "ACCEPTED",
                            "finality_basis": finalized.body_digest,
                        },
                    )
                    resp = LedgerOpResponse(
                        operation_id=item["operation_id"],
                        status="FINAL",
                        reason_codes=[],
                        tx_id=item["primary_tx_id"],
                        tx_digest=item["primary_tx_digest"],
                        receipt=receipt,
                        checkpoint_seq=seq_str,
                        checkpoint_digest=finalized.body_digest,
                        inclusion_proof=proof_view,
                        fault_cost=item.get("fault_cost"),
                        replayed=False,
                    )
                    op_records.append(
                        {
                            "store_key": item["store_key"],
                            "account_scope": item["account_scope"],
                            "operation_id": item["operation_id"],
                            "idempotency_key": item["idempotency_key"],
                            "idem_store_key": item["idem_store_key"],
                            "record_digest_key": item.get("record_digest_key"),
                            "body_digest": item["body_digest"],
                            "envelope_digest": item["envelope_digest"],
                            "status": "FINAL",
                            "response": resp.model_dump(mode="json"),
                            "allocation": allocation,
                        }
                    )

                # Ruling 21 (T1): every operation in a finalised block, registrations included,
                # answers FINAL with its checkpoint; ACCEPTED is only ever used before finality.
                for item in bundle.get("reg_items", []):
                    reg_resp = LedgerOpResponse(
                        operation_id=item["operation_id"],
                        status="FINAL",
                        reason_codes=[],
                        checkpoint_seq=seq_str,
                        checkpoint_digest=finalized.body_digest,
                        replayed=False,
                    )
                    op_records.append(
                        {
                            "store_key": item["store_key"],
                            "account_scope": item["account_scope"],
                            "operation_id": item["operation_id"],
                            "idempotency_key": item["idempotency_key"],
                            "idem_store_key": item["idem_store_key"],
                            "record_digest_key": item.get("record_digest_key"),
                            "body_digest": item["body_digest"],
                            "envelope_digest": item["envelope_digest"],
                            "status": "FINAL",
                            "response": reg_resp.model_dump(mode="json"),
                        }
                    )

                policy_records: list[tuple[str, str, dict[str, Any]]] = []
                for item in bundle["policy_items"]:
                    acct_id = item["account_id"]
                    ps_final = copy.deepcopy(new_meta.account_policy_states[acct_id])
                    ps_final["checkpoint_digest"] = finalized.body_digest
                    new_meta.account_policy_states[acct_id] = ps_final
                    pol_resp = PolicyUpdateResponse(
                        account_id=acct_id,
                        policy_epoch=ps_final["policy_epoch"],
                        status="FINAL",
                        reason_codes=[],
                        policy_state=ps_final,
                        unresolved_effects_digest=item["unresolved_effects_digest"],
                        checkpoint_seq=seq_str,
                        checkpoint_digest=finalized.body_digest,
                    )
                    policy_records.append(
                        (
                            item["idem_store_key"],
                            item["body_digest"],
                            pol_resp.model_dump(mode="json"),
                        )
                    )

                clock_records: list[tuple[str, str, dict[str, Any]]] = []
                for item in bundle["clock_items"]:
                    clk_resp = ClockAdvanceResponse(
                        recorded_seq="0",
                        previous_epoch=item["previous_epoch"],
                        new_epoch=item["new_epoch"],
                        hours_advanced=int(item["hours_advanced"]),
                        tx_id=item["tx_id"],
                        checkpoint_seq=seq_str,
                    )
                    clock_records.append(
                        (
                            item["idempotency_key"],
                            item["body_digest"],
                            clk_resp.model_dump(mode="json"),
                        )
                    )

                stream_events: list[dict[str, Any]] = []
                for jrow in bundle["journal_rows"]:
                    stream_events.append(
                        {
                            "event_id": f"tx-{jrow['tx_id']}",
                            "event_type": f"ledger.tx.{jrow['op'].lower()}",
                            "tx_id": jrow["tx_id"],
                            "checkpoint_seq": pending.sequence,
                            "recorded_epoch": format_index(int(jrow["recorded_epoch"])),
                            "payload": {
                                "op": jrow["op"],
                                "tx_id": jrow["tx_id"],
                                "tx_digest": jrow["tx_digest"],
                                "checkpoint_seq": seq_str,
                            },
                        }
                    )
                stream_events.append(
                    {
                        "event_id": f"checkpoint-{pending.sequence}",
                        "event_type": "ledger.checkpoint.final",
                        "tx_id": None,
                        "checkpoint_seq": pending.sequence,
                        "recorded_epoch": str(finalized.body["epoch"]),
                        "payload": {
                            "sequence": seq_str,
                            "body_digest": finalized.body_digest,
                            "signature_count": len(finalized.signatures),
                            "signing_profile": finalized.signing_profile.value,
                        },
                    }
                )

                commit_payload = {
                    "sequence": pending.sequence,
                    "body_digest": finalized.body_digest,
                    "checkpoint_dict": finalized.to_dict(),
                    "proposal_dict": bundle["proposal"],
                    "meta_dict": new_meta.to_dict(),
                    "journal_rows": bundle["journal_rows"],
                    "op_records": op_records,
                    "policy_records": policy_records,
                    "clock_records": clock_records,
                    "hook_entries": bundle["hook_entries"],
                    "stream_events": stream_events,
                }
                # Stage pending_final before journal backup so stops between DBs recover cleanly.
                self._store.stage_pending_final(
                    sequence=pending.sequence,
                    body_digest=finalized.body_digest,
                    payload=commit_payload,
                )
                commit_journal.connection.backup(self._journal.connection)
            except (sqlite3.Error, OSError) as exc:
                self._storage_error = f"sequencer journal commit failed: {exc}"
                return _QuorumOutcome(
                    status="UNAVAILABLE",
                    reason_codes=(ReasonCode.VERIFICATION_UNAVAILABLE,),
                    detail=self._storage_error,
                )
            except (TranslationRejected, JournalError, ValueError) as exc:
                self._storage_error = f"sequencer commit replay failed: {exc}"
                return _QuorumOutcome(
                    status="UNAVAILABLE",
                    reason_codes=(ReasonCode.PAYLOAD_DIGEST_MISMATCH,),
                    detail=self._storage_error,
                )
            finally:
                if commit_journal is not None:
                    commit_journal.close()

            try:
                self._store.commit_finalized_block(**commit_payload)
            except (sqlite3.Error, OSError) as exc:
                self._storage_error = f"sequencer store commit failed: {exc}"
                return _QuorumOutcome(
                    status="UNAVAILABLE",
                    reason_codes=(ReasonCode.VERIFICATION_UNAVAILABLE,),
                    detail=self._storage_error,
                )
            self._storage_error = None
            self._meta = new_meta
        with self._stream_cond:
            self._stream_cond.notify_all()
        return _QuorumOutcome(status="FINAL", finalized=finalized)

    def retry_pending(self, *, wait_ms: int | None = None) -> FinalizedCheckpoint | None:
        """Retry finalising any frozen pending proposal (same height, identical bytes).

        Quorum collection always runs with the full ``config.quorum_timeout_ms``
        limit; ``wait_ms`` is retained for signature compatibility and never
        shortens quorum collection.
        """
        del wait_ms
        committed_seq: int | None = None
        result: FinalizedCheckpoint | None = None
        with self._cut_lock:
            with self._state_lock, self._guard_storage_read("operation status read", reconcile=False):
                reconciled_seq = self._reconcile_pending_final_locked()
                if reconciled_seq is not None:
                    cp = self._store.get_checkpoint(reconciled_seq)
                    committed_seq = reconciled_seq
                    result = None if cp is None else FinalizedCheckpoint.from_dict(cp)
                    pending = None
                else:
                    pending = self._store.get_pending_proposal()
            if pending is not None:
                outcome = self._try_finalize_pending_locked(pending)
                if outcome.finalized is not None:
                    committed_seq = parse_index(outcome.finalized.body["sequence"])
                    result = outcome.finalized
        if committed_seq is not None:
            self._schedule_validator_sync(self._validators.keys(), committed_seq)
        return result

    # -- Batching with configurable linger -----------------------------------

    @staticmethod
    def _fail_tickets_with_error(
        tickets: list[_BatchTicket],
        *,
        detail: str,
        title: str = "Indeterminate",
    ) -> None:
        for t in tickets:
            if t.done.is_set():
                continue
            if t.kind == "clock":
                t.error = ServiceProblemError(
                    code="VERIFICATION_UNAVAILABLE",
                    status=503,
                    title="Quorum Unavailable",
                    detail=detail,
                    reason_codes=[ReasonCode.VERIFICATION_UNAVAILABLE],
                    retryable=True,
                )
            else:
                op_id = t.payload.operation_id if t.kind == "op" else None
                t.error = LedgerProblemError(
                    code="INDETERMINATE",
                    status=503,
                    title=title,
                    detail=detail,
                    reason_codes=[ReasonCode.VERIFICATION_UNAVAILABLE],
                    operation_id=op_id,
                    retryable=True,
                )
            t.done.set()

    def _batch_worker_loop(self) -> None:
        """Single-writer background loop that cuts batches and collects quorum independently of HTTP waits."""
        while True:
            with self._batch_cond:
                self._batch_cond.wait_for(lambda: self._closed or bool(self._batch_queue))
                if self._closed:
                    remaining = list(self._batch_queue)
                    self._batch_queue.clear()
                    self._fail_tickets_with_error(remaining, detail="sequencer is closing")
                    return
                gate = self._batch_gate
            if gate is not None:
                gate.wait()
            elif self.config.linger_ms > 0:
                deadline = time.monotonic() + (self.config.linger_ms / 1000.0)
                with self._batch_cond:
                    while (
                        not self._closed
                        and len(self._batch_queue) < _MAX_BATCH_ITEMS
                    ):
                        rem = deadline - time.monotonic()
                        if rem <= 0:
                            break
                        self._batch_cond.wait(timeout=rem)
            with self._batch_cond:
                if self._closed:
                    remaining = list(self._batch_queue)
                    self._batch_queue.clear()
                    self._fail_tickets_with_error(remaining, detail="sequencer is closing")
                    return
                batch = list(self._batch_queue)
                self._batch_queue.clear()
                self._inflight_tickets = list(batch)
                self._batch_cond.notify_all()
            if not batch:
                continue
            try:
                self._process_batch(batch)
            except BaseException as exc:
                err = exc if isinstance(exc, Exception) else RuntimeError(str(exc))
                for t in batch:
                    if not t.done.is_set():
                        t.error = err
                        t.done.set()
            finally:
                with self._batch_cond:
                    self._inflight_tickets.clear()

    def _enqueue_and_wait(self, ticket: _BatchTicket) -> Any:
        with self._batch_cond:
            if self._closed:
                if ticket.kind == "clock":
                    raise ServiceProblemError(
                        code="VERIFICATION_UNAVAILABLE",
                        status=503,
                        title="Quorum Unavailable",
                        detail="sequencer is closed",
                        reason_codes=[ReasonCode.VERIFICATION_UNAVAILABLE],
                        retryable=True,
                    )
                op_id = ticket.payload.operation_id if ticket.kind == "op" else None
                raise LedgerProblemError(
                    code="INDETERMINATE",
                    status=503,
                    title="Indeterminate",
                    detail="sequencer is closed",
                    reason_codes=[ReasonCode.VERIFICATION_UNAVAILABLE],
                    operation_id=op_id,
                    retryable=True,
                )
            self._batch_queue.append(ticket)
            self._batch_cond.notify_all()

        if ticket.wait_ms is None:
            ticket.done.wait()
        elif not ticket.done.wait(timeout=ticket.wait_ms / 1000.0):
            # Caller's HTTP wait expired; the background worker keeps collecting quorum
            # up to config.quorum_timeout_ms so the block can still finalise.
            if ticket.kind == "clock":
                raise ServiceProblemError(
                    code="VERIFICATION_UNAVAILABLE",
                    status=503,
                    title="Quorum Unavailable",
                    detail="caller wait limit expired while awaiting block finality",
                    reason_codes=[ReasonCode.VERIFICATION_UNAVAILABLE],
                    retryable=True,
                )
            op_id = ticket.payload.operation_id if ticket.kind == "op" else None
            raise LedgerProblemError(
                code="INDETERMINATE",
                status=503,
                title="Indeterminate",
                detail="caller wait limit expired while awaiting block finality",
                reason_codes=[ReasonCode.VERIFICATION_UNAVAILABLE],
                operation_id=op_id,
                retryable=True,
            )

        if ticket.error is not None:
            raise ticket.error
        if ticket.result is None:
            raise LedgerProblemError(
                code="INDETERMINATE",
                status=503,
                title="Indeterminate",
                detail="batch completed without a result",
                reason_codes=[ReasonCode.VERIFICATION_UNAVAILABLE],
                retryable=True,
            )
        return ticket.result

    @staticmethod
    def _fail_tickets_unavailable(
        target_tickets: list[_BatchTicket],
        detail: str,
        *,
        extra_dups: list[tuple[_BatchTicket, _BatchTicket]] = (),  # type: ignore[assignment]
    ) -> None:
        for ticket in target_tickets:
            if ticket.done.is_set():
                continue
            if ticket.kind == "clock":
                ticket.error = ServiceProblemError(
                    code="VERIFICATION_UNAVAILABLE",
                    status=503,
                    title="Storage Unavailable",
                    detail=detail,
                    reason_codes=[ReasonCode.VERIFICATION_UNAVAILABLE],
                    retryable=True,
                )
            else:
                op_id = ticket.payload.operation_id if ticket.kind == "op" else None
                ticket.error = LedgerProblemError(
                    code="INDETERMINATE",
                    status=503,
                    title="Indeterminate",
                    detail=detail,
                    reason_codes=[ReasonCode.VERIFICATION_UNAVAILABLE],
                    operation_id=op_id,
                    retryable=True,
                )
            ticket.done.set()
        for dup_t, primary_t in extra_dups:
            if not dup_t.done.is_set():
                dup_t.error = primary_t.error
                dup_t.result = primary_t.result
                dup_t.done.set()

    def _process_batch(self, tickets: list[_BatchTicket]) -> None:
        pending_committed_seq: int | None = None
        latest: tuple[int, str, dict[str, Any]] | None = None
        with self._cut_lock:
            # Ensure genesis block 0 exists before processing any non-genesis block (T5: catch store I/O).
            try:
                with self._state_lock:
                    reconciled_seq = self._reconcile_pending_final_locked()
                    latest = self._store.latest_checkpoint()
                if reconciled_seq is not None:
                    pending_committed_seq = reconciled_seq
                if latest is None:
                    fin0 = self._cut_and_finalize_genesis_locked()
                    if fin0 is None:
                        self._fail_tickets_unavailable(
                            tickets,
                            self._storage_error
                            or "genesis block not yet finalised; validator quorum unavailable",
                        )
                        return
                    pending_committed_seq = 0
                    with self._state_lock:
                        latest = self._store.latest_checkpoint()
                    assert latest is not None

                # If an earlier block failed quorum or was refused (R6), re-offer that EXACT block first!
                with self._state_lock:
                    pending = self._store.get_pending_proposal()
            except (sqlite3.Error, OSError) as exc:
                self._storage_error = f"sequencer store read failed: {exc}"
                self._fail_tickets_unavailable(tickets, self._storage_error)
                return

            if pending is not None:
                # Pending blocks always re-offer with the full config.quorum_timeout_ms limit,
                # never a caller's shorter wait_ms.
                outcome = self._try_finalize_pending_locked(pending)
                if outcome.status != "FINAL":
                    reasons = (
                        list(outcome.reason_codes)
                        if outcome.reason_codes
                        else [ReasonCode.VERIFICATION_UNAVAILABLE]
                    )
                    detail = (
                        outcome.detail
                        or "pending block at current height has not reached validator quorum"
                    )
                    for t in tickets:
                        op_id = t.payload.operation_id if t.kind == "op" else None
                        if t.kind == "clock":
                            t.error = ServiceProblemError(
                                code="VERIFICATION_UNAVAILABLE",
                                status=503,
                                title="Quorum Unavailable",
                                detail=detail,
                                reason_codes=reasons,
                                retryable=True,
                            )
                        else:
                            t.error = LedgerProblemError(
                                code="INDETERMINATE",
                                status=503,
                                title="Indeterminate",
                                detail=detail,
                                reason_codes=reasons,
                                operation_id=op_id,
                                retryable=True,
                            )
                        t.done.set()
                    return
                pending_committed_seq = pending.sequence
                try:
                    with self._state_lock:
                        latest = self._store.latest_checkpoint()
                except (sqlite3.Error, OSError) as exc:
                    self._storage_error = f"sequencer store read failed: {exc}"
                    self._fail_tickets_unavailable(tickets, self._storage_error)
                    return
                assert latest is not None

        if pending_committed_seq is not None:
            self._schedule_validator_sync(self._validators.keys(), pending_committed_seq)

        assert latest is not None
        committed_seq: int | None = None
        notify_tickets: list[_BatchTicket] = []
        with self._cut_lock:
            committed_seq, notify_tickets = self._process_batch_new_block_locked(tickets, latest)
        # TMO-06: deliver finals strictly AFTER commit and OUTSIDE _cut_lock.
        if committed_seq is not None:
            self._schedule_validator_sync(self._validators.keys(), committed_seq)
        for t in notify_tickets:
            t.done.set()

    def _process_batch_new_block_locked(
        self,
        tickets: list[_BatchTicket],
        latest: tuple[int, str, dict[str, Any]],
    ) -> tuple[int | None, list[_BatchTicket]]:
        # Re-check idempotency after any pending block just finalised.
        remaining_tickets: list[_BatchTicket] = []
        try:
            with self._state_lock:
                for t in tickets:
                    if self._try_resolve_idempotent_locked(t):
                        continue
                    remaining_tickets.append(t)
        except (sqlite3.Error, OSError) as exc:
            self._storage_error = f"sequencer idempotency read failed: {exc}"
            self._fail_tickets_unavailable(tickets, self._storage_error)
            return None, []

        if not remaining_tickets:
            return None, []

        prev_seq, prev_digest, _ = latest
        next_seq = prev_seq + 1

        def _fail_storage_batch(
            exc: Exception,
            extra_dups: list[tuple[_BatchTicket, _BatchTicket]],
        ) -> None:
            self._storage_error = f"sequencer replica storage/clone error: {exc}"
            self._fail_tickets_unavailable(
                remaining_tickets, self._storage_error, extra_dups=extra_dups
            )

        with self._state_lock:
            try:
                staged_journal = clone_journal_in_memory(self._journal)
            except (sqlite3.Error, OSError) as exc:
                _fail_storage_batch(exc, [])
                return None, []
            staged_meta = self._meta.clone()
        prior_leaves = staged_meta.history_leaves()

        block_envelopes: list[dict[str, Any]] = []
        block_planned_txs: list[PlannedTx] = []
        block_wire_txs: list[dict[str, Any]] = []
        block_journal_rows: list[dict[str, Any]] = []
        block_op_items: list[dict[str, Any]] = []
        block_reg_items: list[dict[str, Any]] = []
        block_policy_items: list[dict[str, Any]] = []
        block_clock_items: list[dict[str, Any]] = []
        block_hook_entries: list[dict[str, Any]] = []
        block_tickets: list[_BatchTicket] = []
        # Within-batch deduplication scoped by account (Ruling 12 finding 6 / Ruling 20 S14):
        # an (account_scope, operation_id) or (account_scope, idempotency_key) appears at most
        # once in a block; identical co-batched duplicates resolve from the primary ticket.
        staged_ops_by_store: dict[str, tuple[str, str, _BatchTicket]] = {}
        staged_ops_by_scope_op: dict[tuple[str, str], tuple[str, _BatchTicket]] = {}
        staged_ops_by_idem: dict[str, tuple[str, str, _BatchTicket]] = {}
        staged_ops_by_rec: dict[str, tuple[str, _BatchTicket]] = {}
        staged_policy_by_idem: dict[str, tuple[str, _BatchTicket]] = {}
        staged_clock_by_idem: dict[str, tuple[str, _BatchTicket]] = {}
        cobatched_duplicates: list[tuple[_BatchTicket, _BatchTicket]] = []

        def _validator_precheck(
            cand_envelopes: list[dict[str, Any]],
            cand_wire: list[dict[str, Any]],
            expected_substates: dict[str, str],
        ) -> None:
            """Run the validators' own verification function before admitting to a block (Ruling 20 S1)."""
            val_j = clone_journal_in_memory(staged_journal)
            val_m = staged_meta.clone()
            try:
                execute_verified_envelopes(
                    genesis=self.genesis,
                    journal=val_j,
                    meta=val_m,
                    envelopes=cand_envelopes,
                    proposed_txs=cand_wire,
                    checkpoint_anchor=prev_digest,
                )
                val_j.verify_conservation()
                if replica_substates(val_j, val_m) != expected_substates:
                    raise TranslationRejected(
                        ReasonCode.PAYLOAD_DIGEST_MISMATCH,
                        "validator pre-check substates diverged from staged execution",
                        authenticated=False,
                    )
            finally:
                val_j.close()

        try:
            for t in remaining_tickets:
                if t.kind == "op":
                    req: LedgerOpRequest = t.payload
                    if t.account_scope != "unauthenticated":
                        is_multisig_obs = (
                            t.account_scope.startswith("multi:obs.statement:")
                            and t.record_digest_key is not None
                        )
                        is_evidence_settle = (
                            t.account_scope.startswith("evidence:hold_settle:")
                            and t.record_digest_key is not None
                        )
                        if is_evidence_settle:
                            prev_rec = staged_ops_by_rec.get(t.record_digest_key)
                            if prev_rec is not None and prev_rec[0] == t.envelope_digest:
                                cobatched_duplicates.append((t, prev_rec[1]))
                                continue
                        prev_op = staged_ops_by_store.get(t.store_key)
                        if prev_op is not None:
                            if is_multisig_obs and prev_op[1] == t.envelope_digest:
                                cobatched_duplicates.append((t, prev_op[2]))
                            elif prev_op[0] != t.body_digest:
                                t.error = LedgerProblemError(
                                    code="IDEMPOTENCY_KEY_REUSED",
                                    status=409,
                                    title="Idempotency Conflict",
                                    detail=f"operation_id {req.operation_id!r} reused with a different body",
                                    operation_id=req.operation_id,
                                )
                                t.done.set()
                            else:
                                cobatched_duplicates.append((t, prev_op[2]))
                            continue
                        prev_scope_op = staged_ops_by_scope_op.get(
                            (t.account_scope, req.operation_id)
                        )
                        if prev_scope_op is not None:
                            if prev_scope_op[0] != t.body_digest:
                                t.error = LedgerProblemError(
                                    code="IDEMPOTENCY_KEY_REUSED",
                                    status=409,
                                    title="Idempotency Conflict",
                                    detail=f"operation_id {req.operation_id!r} reused with a different body",
                                    operation_id=req.operation_id,
                                )
                                t.done.set()
                            else:
                                cobatched_duplicates.append((t, prev_scope_op[1]))
                            continue
                        prev_idem = staged_ops_by_idem.get(t.idem_store_key)
                        if prev_idem is not None:
                            if prev_idem[0] != req.operation_id or prev_idem[1] != t.body_digest:
                                t.error = LedgerProblemError(
                                    code="IDEMPOTENCY_KEY_REUSED",
                                    status=409,
                                    title="Idempotency Conflict",
                                    detail=f"Idempotency-Key {t.idempotency_key!r} reused with a different body",
                                    operation_id=req.operation_id,
                                )
                                t.done.set()
                            else:
                                cobatched_duplicates.append((t, prev_idem[2]))
                            continue
                        if t.record_digest_key is not None:
                            prev_rec = staged_ops_by_rec.get(t.record_digest_key)
                            if prev_rec is not None and prev_rec[0] == t.envelope_digest:
                                cobatched_duplicates.append((t, prev_rec[1]))
                                continue

                    # Execute atomically per operation (all hold lines or none).
                    try:
                        snap_j = clone_journal_in_memory(staged_journal)
                    except (sqlite3.Error, OSError) as exc:
                        _fail_storage_batch(exc, cobatched_duplicates)
                        return None, []
                    snap_m = staged_meta.clone()
                    try:
                        plan = verify_and_plan_envelope(
                            req.envelope,
                            operation_id=req.operation_id,
                            idempotency_key=t.idempotency_key,
                            evidence=req.evidence,
                            genesis=self.genesis,
                            journal=snap_j,
                            meta=snap_m,
                        )
                        if not plan.transactions:
                            # Registration event (obs, royalty_policy, use_receipt, mandate):
                            # verify through validators' own function before admitting (Ruling 20 S1).
                            cand_envs = [copy.deepcopy(req.envelope)]
                            _validator_precheck(
                                cand_envs,
                                [],
                                replica_substates(snap_j, snap_m),
                            )
                            staged_journal.close()
                            staged_journal = snap_j
                            staged_meta = snap_m
                            block_envelopes.extend(cand_envs)
                            block_reg_items.append(
                                {
                                    "store_key": t.store_key,
                                    "account_scope": t.account_scope,
                                    "operation_id": req.operation_id,
                                    "idempotency_key": t.idempotency_key,
                                    "idem_store_key": t.idem_store_key,
                                    "record_digest_key": t.record_digest_key,
                                    "body_digest": t.body_digest,
                                    "envelope_digest": t.envelope_digest,
                                }
                            )
                            staged_ops_by_store[t.store_key] = (
                                t.body_digest,
                                t.envelope_digest,
                                t,
                            )
                            staged_ops_by_scope_op[(t.account_scope, req.operation_id)] = (
                                t.body_digest,
                                t,
                            )
                            staged_ops_by_idem[t.idem_store_key] = (req.operation_id, t.body_digest, t)
                            if t.record_digest_key is not None:
                                staged_ops_by_rec[t.record_digest_key] = (t.envelope_digest, t)
                            block_tickets.append(t)
                            continue

                        op_wire: list[dict[str, Any]] = []
                        op_jrows: list[dict[str, Any]] = []
                        allocation = None
                        fault_cost: str | None = None
                        for ptx in plan.transactions:
                            res = snap_j.apply(ptx.tx_header, ptx.payload, ptx.supplement)
                            if res.replayed:
                                raise TranslationRejected(
                                    ReasonCode.NONCE_REPLAY,
                                    f"duplicate transaction {ptx.tx_header['tx_id']!r} in batch",
                                )
                            wire = build_wire_tx(ptx.tx_header, res)
                            if "fault_cost" in res.effects:
                                fault_cost = format_amount(res.effects["fault_cost"])
                            if plan.use_receipt_digest is not None:
                                # Only the single HOLD_SETTLE consuming a signed
                                # use has an allocation. It remains in the pending
                                # bundle until the checkpoint reaches quorum.
                                use = snap_m.use_receipts[plan.use_receipt_digest]
                                policy = snap_m.royalty_policies[use["royalty_policy_digest"]]
                                assert ptx.supplement is not None and plan.term_cid is not None
                                allocation = build_allocation(
                                    policy=policy,
                                    use_receipt=use,
                                    fee=ptx.supplement["fee"],
                                    term_cid=plan.term_cid,
                                    checkpoint_seq=next_seq,
                                    commons_net=res.effects["commons_fee"],
                                )
                            leaf_idx = snap_m.append_history_leaf(wire)
                            tx_dig = digest_text(record_digest("ledger.transaction", wire))
                            l_hash = digest_text(hash_leaf(canonical_leaf_bytes(wire)))
                            op_wire.append(wire)
                            op_jrows.append(
                                {
                                    "tx_id": wire["tx_id"],
                                    "tx_digest": tx_dig,
                                    "leaf_hash": l_hash,
                                    "leaf_index": leaf_idx,
                                    "recorded_epoch": res.ledger_epoch,
                                    "op": wire["op"],
                                    "tx": wire,
                                }
                            )
                        snap_j.verify_conservation()
                        cand_envs = [*plan.extra_envelopes, copy.deepcopy(req.envelope)]
                        _validator_precheck(
                            cand_envs,
                            op_wire,
                            replica_substates(snap_j, snap_m),
                        )
                    except (sqlite3.Error, OSError) as exc:
                        snap_j.close()
                        _fail_storage_batch(exc, cobatched_duplicates)
                        return None, []
                    except TranslationIndeterminate as exc:
                        snap_j.close()
                        # Part A.5: INDETERMINATE is never persisted as a final rejection.
                        t.error = LedgerProblemError(
                            code="INDETERMINATE",
                            status=503,
                            title="Indeterminate",
                            detail=exc.detail,
                            reason_codes=[exc.reason],
                            operation_id=req.operation_id,
                            retryable=True,
                        )
                        t.done.set()
                        continue
                    except TranslationRejected as exc:
                        snap_j.close()
                        rej = LedgerOpResponse(
                            operation_id=req.operation_id,
                            status="REJECTED",
                            reason_codes=[exc.reason],
                            replayed=False,
                        )
                        # Trust-path finding 8 / NLSEC-02: never persist a refusal for an
                        # unauthenticated request or unsigned evidence:hold_settle: wrapper.
                        is_evidence_scope = t.account_scope.startswith("evidence:hold_settle:")
                        if (
                            exc.authenticated
                            and t.account_scope != "unauthenticated"
                            and not is_evidence_scope
                        ):
                            try:
                                with self._state_lock:
                                    self._store.record_operation(
                                        store_key=t.store_key,
                                        account_scope=t.account_scope,
                                        operation_id=req.operation_id,
                                        idempotency_key=t.idempotency_key,
                                        idem_store_key=t.idem_store_key,
                                        record_digest_key=None,
                                        body_digest=t.body_digest,
                                        envelope_digest=t.envelope_digest,
                                        status="REJECTED",
                                        response=rej.model_dump(mode="json"),
                                    )
                            except (sqlite3.Error, OSError) as store_exc:
                                self._storage_error = f"sequencer store write failed: {store_exc}"
                                t.error = LedgerProblemError(
                                    code="INDETERMINATE",
                                    status=503,
                                    title="Indeterminate",
                                    detail=self._storage_error,
                                    reason_codes=[ReasonCode.VERIFICATION_UNAVAILABLE],
                                    operation_id=req.operation_id,
                                    retryable=True,
                                )
                                t.done.set()
                                continue
                        t.result = rej
                        t.done.set()
                        continue
                    except (JournalError, ValueError) as exc:
                        snap_j.close()
                        reason = (
                            exc.reason
                            if isinstance(exc, JournalError) and exc.reason is not None
                            else ReasonCode.EFFECT_UNKNOWN
                        )
                        rej = LedgerOpResponse(
                            operation_id=req.operation_id,
                            status="REJECTED",
                            reason_codes=[reason],
                            replayed=False,
                        )
                        # NLSEC-02: never persist a JournalError/ValueError refusal for an
                        # unsigned evidence:hold_settle: wrapper, which would poison the
                        # counterparties' predictable operation_id / Idempotency-Key.
                        if (
                            t.account_scope != "unauthenticated"
                            and not t.account_scope.startswith("evidence:hold_settle:")
                        ):
                            try:
                                with self._state_lock:
                                    self._store.record_operation(
                                        store_key=t.store_key,
                                        account_scope=t.account_scope,
                                        operation_id=req.operation_id,
                                        idempotency_key=t.idempotency_key,
                                        idem_store_key=t.idem_store_key,
                                        record_digest_key=None,
                                        body_digest=t.body_digest,
                                        envelope_digest=t.envelope_digest,
                                        status="REJECTED",
                                        response=rej.model_dump(mode="json"),
                                    )
                            except (sqlite3.Error, OSError) as store_exc:
                                self._storage_error = f"sequencer store write failed: {store_exc}"
                                t.error = LedgerProblemError(
                                    code="INDETERMINATE",
                                    status=503,
                                    title="Indeterminate",
                                    detail=self._storage_error,
                                    reason_codes=[ReasonCode.VERIFICATION_UNAVAILABLE],
                                    operation_id=req.operation_id,
                                    retryable=True,
                                )
                                t.done.set()
                                continue
                        t.result = rej
                        t.done.set()
                        continue

                    # Promote staged snapshot for this op into the block.
                    staged_journal.close()
                    staged_journal = snap_j
                    staged_meta = snap_m
                    for extra_env in plan.extra_envelopes:
                        block_envelopes.append(extra_env)
                    block_envelopes.append(copy.deepcopy(req.envelope))
                    block_planned_txs.extend(plan.transactions)
                    block_wire_txs.extend(op_wire)
                    block_journal_rows.extend(op_jrows)
                    contract_digest = (
                        plan.term_cid
                        if plan.term_cid is not None
                        else op_wire[0]["payload_digest"]
                    )
                    block_op_items.append(
                        {
                            "store_key": t.store_key,
                            "account_scope": t.account_scope,
                            "operation_id": req.operation_id,
                            "idempotency_key": t.idempotency_key,
                            "idem_store_key": t.idem_store_key,
                            "record_digest_key": t.record_digest_key,
                            "body_digest": t.body_digest,
                            "envelope_digest": t.envelope_digest,
                            "primary_tx_id": op_wire[0]["tx_id"],
                            "primary_tx_digest": op_jrows[0]["tx_digest"],
                            "primary_leaf_index": op_jrows[0]["leaf_index"],
                            "contract_digest": contract_digest,
                            "allocation": allocation,
                            "fault_cost": fault_cost,
                        }
                    )
                    staged_ops_by_store[t.store_key] = (
                        t.body_digest,
                        t.envelope_digest,
                        t,
                    )
                    staged_ops_by_scope_op[(t.account_scope, req.operation_id)] = (
                        t.body_digest,
                        t,
                    )
                    staged_ops_by_idem[t.idem_store_key] = (req.operation_id, t.body_digest, t)
                    if t.record_digest_key is not None:
                        staged_ops_by_rec[t.record_digest_key] = (t.envelope_digest, t)
                    block_tickets.append(t)

                elif t.kind == "policy":
                    prev_pol = staged_policy_by_idem.get(t.idem_store_key)
                    if prev_pol is not None:
                        if prev_pol[0] != t.body_digest:
                            t.error = LedgerProblemError(
                                code="IDEMPOTENCY_KEY_REUSED",
                                status=409,
                                title="Idempotency Conflict",
                                detail=f"Idempotency-Key {t.idempotency_key!r} reused with a different body",
                            )
                            t.done.set()
                        else:
                            cobatched_duplicates.append((t, prev_pol[1]))
                        continue
                    pol_req: PolicyUpdateRequest = t.payload
                    try:
                        snap_j = clone_journal_in_memory(staged_journal)
                    except (sqlite3.Error, OSError) as exc:
                        _fail_storage_batch(exc, cobatched_duplicates)
                        return None, []
                    snap_m = staged_meta.clone()
                    try:
                        pol_plan: PolicyUpdatePlan = verify_and_plan_policy_update(
                            record_type=pol_req.record_type,
                            body=pol_req.body,
                            signature=pol_req.signature,
                            new_keyset=pol_req.new_keyset,
                            new_keys=pol_req.new_keys,
                            idempotency_key=t.idempotency_key,
                            genesis=self.genesis,
                            journal=snap_j,
                            meta=snap_m,
                            checkpoint_anchor=prev_digest,
                        )
                        res = snap_j.apply(
                            pol_plan.tx.tx_header,
                            pol_plan.tx.payload,
                            pol_plan.tx.supplement,
                        )
                        if res.replayed:
                            raise TranslationRejected(
                                ReasonCode.POLICY_EPOCH_CAS_CONFLICT,
                                "duplicate policy transaction in batch",
                            )
                        wire = build_wire_tx(pol_plan.tx.tx_header, res)
                        leaf_idx = snap_m.append_history_leaf(wire)
                        apply_policy_plan_metadata(snap_m, pol_plan)
                        tx_dig = digest_text(record_digest("ledger.transaction", wire))
                        l_hash = digest_text(hash_leaf(canonical_leaf_bytes(wire)))
                        _validator_precheck(
                            list(pol_plan.wrapped_envelopes),
                            [wire],
                            replica_substates(snap_j, snap_m),
                        )
                    except (sqlite3.Error, OSError) as exc:
                        snap_j.close()
                        _fail_storage_batch(exc, cobatched_duplicates)
                        return None, []
                    except TranslationRejected as exc:
                        snap_j.close()
                        t.error = LedgerProblemError.from_reason(exc.reason, exc.detail)
                        t.done.set()
                        continue
                    except (JournalError, ValueError) as exc:
                        snap_j.close()
                        reason = (
                            exc.reason
                            if isinstance(exc, JournalError) and exc.reason is not None
                            else ReasonCode.POLICY_EPOCH_CAS_CONFLICT
                        )
                        t.error = LedgerProblemError.from_reason(reason, str(exc))
                        t.done.set()
                        continue

                    staged_journal.close()
                    staged_journal = snap_j
                    staged_meta = snap_m
                    block_envelopes.extend(pol_plan.wrapped_envelopes)
                    block_planned_txs.append(pol_plan.tx)
                    block_wire_txs.append(wire)
                    block_journal_rows.append(
                        {
                            "tx_id": wire["tx_id"],
                            "tx_digest": tx_dig,
                            "leaf_hash": l_hash,
                            "leaf_index": leaf_idx,
                            "recorded_epoch": res.ledger_epoch,
                            "op": wire["op"],
                            "tx": wire,
                        }
                    )
                    unresolved = unresolved_effects_digest(staged_journal)
                    block_policy_items.append(
                        {
                            "account_id": pol_plan.account_id,
                            "idempotency_key": t.idempotency_key,
                            "idem_store_key": t.idem_store_key,
                            "body_digest": t.body_digest,
                            "unresolved_effects_digest": unresolved,
                        }
                    )
                    staged_policy_by_idem[t.idem_store_key] = (t.body_digest, t)
                    block_tickets.append(t)

                elif t.kind == "clock":
                    prev_clk = staged_clock_by_idem.get(t.idempotency_key)
                    if prev_clk is not None:
                        if prev_clk[0] != t.body_digest:
                            t.error = ServiceProblemError(
                                code="IDEMPOTENCY_KEY_REUSED",
                                status=409,
                                title="Idempotency Conflict",
                                detail=f"Idempotency-Key {t.idempotency_key!r} reused with a different body",
                            )
                            t.done.set()
                        else:
                            cobatched_duplicates.append((t, prev_clk[1]))
                        continue
                    clk_req: ClockAdvanceRequest = t.payload
                    try:
                        snap_j = clone_journal_in_memory(staged_journal)
                    except (sqlite3.Error, OSError) as exc:
                        _fail_storage_batch(exc, cobatched_duplicates)
                        return None, []
                    snap_m = staged_meta.clone()
                    prev_epoch = snap_j.clock()
                    try:
                        clk_planned, clk_wire, clk_jrows, clk_envs = (
                            plan_and_apply_clock_advance(
                                snap_j,
                                snap_m,
                                hours=clk_req.hours,
                                idempotency_key=t.idempotency_key,
                                genesis=self.genesis,
                            )
                        )
                        new_epoch = snap_j.clock()
                    except (sqlite3.Error, OSError) as exc:
                        snap_j.close()
                        _fail_storage_batch(exc, cobatched_duplicates)
                        return None, []
                    except (ClockRejected, JournalError, TranslationRejected) as exc:
                        snap_j.close()
                        t.error = ServiceProblemError(
                            code="REVISION_CONFLICT",
                            status=409,
                            title="Clock Advance Refused",
                            detail=str(exc),
                        )
                        t.done.set()
                        continue

                    staged_journal.close()
                    staged_journal = snap_j
                    staged_meta = snap_m
                    # R9: clock marker envelopes sit at exact arrival position in block_envelopes.
                    block_envelopes.extend(clk_envs)
                    block_planned_txs.extend(clk_planned)
                    block_wire_txs.extend(clk_wire)
                    block_journal_rows.extend(clk_jrows)
                    block_clock_items.append(
                        {
                            "idempotency_key": t.idempotency_key,
                            "body_digest": t.body_digest,
                            "previous_epoch": format_index(prev_epoch),
                            "new_epoch": format_index(new_epoch),
                            "hours_advanced": clk_req.hours,
                            "tx_id": clk_wire[-1]["tx_id"],
                        }
                    )
                    block_hook_entries.append(
                        {
                            "hook_kind": "clock_advance",
                            "active": True,
                            "hours": clk_req.hours,
                            "reason": clk_req.reason,
                            "recorded_epoch": format_index(new_epoch),
                        }
                    )
                    staged_clock_by_idem[t.idempotency_key] = (t.body_digest, t)
                    block_tickets.append(t)

            if not block_planned_txs and not block_envelopes:
                return None, []

            # Cut ONE block over all staged transactions and registrations.
            staged_journal.verify_conservation()
            substates = replica_substates(staged_journal, staged_meta)
            proposed = build_checkpoint(
                height=next_seq,
                previous_checkpoint_digest=prev_digest,
                block_transactions=block_wire_txs,
                substate_roots=substates,
                validator_set=self.genesis.validators.validator_set,
                epoch=staged_journal.clock(),
                issued_at=staged_journal.clock(),
                prior_events=prior_leaves,
                issuer=self.genesis.ledger.issuer,
                log_namespace=self.genesis.ledger.log_namespace,
                branch_id=self.genesis.ledger.branch_id,
                genesis_sequence=0,
            )
        finally:
            staged_journal.close()

        proposal_req = ValidatorProposalRequest(
            signing_profile=self.genesis.validators.signing_profile.value,  # type: ignore[arg-type]
            execution_domain_digest=self.genesis.ledger.execution_domain_digest,
            body=proposed.body,
            body_digest=proposed.body_digest,
            tx_root=proposed.tx_root,
            compartment_manifest=CompartmentManifestView.model_validate(
                proposed.compartment_manifest
            ),
            envelopes=block_envelopes,
            transactions=block_wire_txs,
        )
        bundle = {
            "proposal": proposal_req.model_dump(mode="json", by_alias=True),
            "proposed": {
                "body": proposed.body,
                "body_digest": proposed.body_digest,
                "tx_root": proposed.tx_root,
                "compartment_manifest": proposed.compartment_manifest,
            },
            "planned_txs": [
                {
                    "tx_header": p.tx_header,
                    "payload": p.payload,
                    "supplement": p.supplement,
                }
                for p in block_planned_txs
            ],
            "journal_rows": block_journal_rows,
            "meta": staged_meta.to_dict(),
            "op_items": block_op_items,
            "reg_items": block_reg_items,
            "policy_items": block_policy_items,
            "clock_items": block_clock_items,
            "hook_entries": block_hook_entries,
        }
        # Persist pending proposal BEFORE contacting validators so retries use identical bytes.
        try:
            with self._state_lock:
                self._store.save_pending_proposal(next_seq, proposed.body_digest, bundle)
                stored_pending = self._store.get_pending_proposal()
        except (sqlite3.Error, OSError) as exc:
            self._storage_error = f"failed to persist pending proposal: {exc}"
            err_msg = self._storage_error
            for t in block_tickets:
                if t.kind == "clock":
                    t.error = ServiceProblemError(
                        code="VERIFICATION_UNAVAILABLE",
                        status=503,
                        title="Storage Unavailable",
                        detail=err_msg,
                        reason_codes=[ReasonCode.VERIFICATION_UNAVAILABLE],
                        retryable=True,
                    )
                else:
                    op_id = t.payload.operation_id if t.kind == "op" else None
                    t.error = LedgerProblemError(
                        code="INDETERMINATE",
                        status=503,
                        title="Indeterminate",
                        detail=err_msg,
                        reason_codes=[ReasonCode.VERIFICATION_UNAVAILABLE],
                        operation_id=op_id,
                        retryable=True,
                    )
                t.done.set()
            for dup, primary in cobatched_duplicates:
                dup.error = primary.error
                dup.result = primary.result
                dup.done.set()
            return None, []
        assert stored_pending is not None

        # Quorum collection always runs up to config.quorum_timeout_ms, independent of
        # any caller's shorter HTTP wait_ms.
        outcome = self._try_finalize_pending_locked(stored_pending)
        if outcome.status != "FINAL" or outcome.finalized is None:
            # Ruling 18 (R6): on BOTH validator refusal and quorum unavailability,
            # the block is NOT final, pending bytes remain frozen, and callers receive
            # UNKNOWN / INDETERMINATE (503).
            reasons = (
                list(outcome.reason_codes)
                if outcome.reason_codes
                else [ReasonCode.VERIFICATION_UNAVAILABLE]
            )
            detail = (
                outcome.detail
                or "validator quorum not reached; block not finalised"
            )
            for t in block_tickets:
                if t.kind == "clock":
                    t.error = ServiceProblemError(
                        code="VERIFICATION_UNAVAILABLE",
                        status=503,
                        title="Quorum Unavailable",
                        detail=detail,
                        reason_codes=reasons,
                        retryable=True,
                    )
                else:
                    op_id = t.payload.operation_id if t.kind == "op" else None
                    t.error = LedgerProblemError(
                        code="INDETERMINATE",
                        status=503,
                        title="Indeterminate",
                        detail=detail,
                        reason_codes=reasons,
                        operation_id=op_id,
                        retryable=True,
                    )
                t.done.set()
            for dup, primary in cobatched_duplicates:
                dup.error = primary.error
                dup.result = primary.result
                dup.done.set()
            return None, []

        # Block is final! Read stored responses (T5: catch store read errors); callers are
        # woken after _cut_lock is released and background final delivery is scheduled (TMO-06).
        try:
            with self._state_lock:
                for t in block_tickets:
                    if t.kind == "op":
                        stored = self._store.get_operation_by_store_key(t.store_key)
                        assert stored is not None
                        t.result = LedgerOpResponse.model_validate(stored.response)
                    elif t.kind == "policy":
                        stored_p = self._store.get_policy_update(t.idem_store_key)
                        assert stored_p is not None
                        t.result = PolicyUpdateResponse.model_validate(stored_p[1])
                    elif t.kind == "clock":
                        stored_c = self._store.get_clock_hook(t.idempotency_key)
                        assert stored_c is not None
                        t.result = ClockAdvanceResponse.model_validate(stored_c[1])
        except (sqlite3.Error, OSError) as exc:
            self._storage_error = f"sequencer post-final read failed: {exc}"
            self._fail_tickets_unavailable(
                block_tickets, self._storage_error, extra_dups=cobatched_duplicates
            )
            return next_seq, []

        notify_tickets: list[_BatchTicket] = list(block_tickets)
        for dup, primary in cobatched_duplicates:
            if dup.kind == "op" and isinstance(primary.result, LedgerOpResponse):
                dup.result = primary.result.model_copy(
                    update={"operation_id": dup.payload.operation_id, "replayed": True}
                )
            else:
                dup.result = primary.result
            dup.error = primary.error
            notify_tickets.append(dup)
        return next_seq, notify_tickets

    def _try_resolve_idempotent_locked(self, t: _BatchTicket) -> bool:
        if t.kind == "op":
            if t.account_scope == "unauthenticated":
                return False
            req: LedgerOpRequest = t.payload
            is_multisig_obs = (
                t.account_scope.startswith("multi:obs.statement:")
                and t.record_digest_key is not None
            )
            is_evidence_settle = (
                t.account_scope.startswith("evidence:hold_settle:")
                and t.record_digest_key is not None
            )
            if is_evidence_settle:
                assert t.record_digest_key is not None
                by_rec = self._store.get_operation_by_record_digest_key(t.record_digest_key)
                if by_rec is not None and by_rec.envelope_digest == t.envelope_digest:
                    resp = LedgerOpResponse.model_validate(by_rec.response)
                    t.result = resp.model_copy(
                        update={"operation_id": req.operation_id, "replayed": True}
                    )
                    t.done.set()
                    return True
            stored = self._store.get_operation_by_store_key(t.store_key)
            if stored is not None:
                if is_multisig_obs and stored.envelope_digest == t.envelope_digest:
                    resp = LedgerOpResponse.model_validate(stored.response)
                    t.result = resp.model_copy(
                        update={"operation_id": req.operation_id, "replayed": True}
                    )
                    t.done.set()
                    return True
                if stored.body_digest != t.body_digest:
                    t.error = LedgerProblemError(
                        code="IDEMPOTENCY_KEY_REUSED",
                        status=409,
                        title="Idempotency Conflict",
                        detail=f"operation_id {req.operation_id!r} reused with a different body",
                        operation_id=req.operation_id,
                    )
                else:
                    resp = LedgerOpResponse.model_validate(stored.response)
                    t.result = resp.model_copy(update={"replayed": True})
                t.done.set()
                return True
            if is_multisig_obs:
                by_scope_op = self._store.get_operation_by_scope_and_op_id(
                    t.account_scope, req.operation_id
                )
                if by_scope_op is not None:
                    if by_scope_op.body_digest != t.body_digest:
                        t.error = LedgerProblemError(
                            code="IDEMPOTENCY_KEY_REUSED",
                            status=409,
                            title="Idempotency Conflict",
                            detail=f"operation_id {req.operation_id!r} reused with a different body",
                            operation_id=req.operation_id,
                        )
                    else:
                        resp = LedgerOpResponse.model_validate(by_scope_op.response)
                        t.result = resp.model_copy(update={"replayed": True})
                    t.done.set()
                    return True
            by_idem = self._store.get_operation_by_idem_key(t.idem_store_key)
            if by_idem is not None:
                if by_idem.body_digest != t.body_digest or by_idem.operation_id != req.operation_id:
                    t.error = LedgerProblemError(
                        code="IDEMPOTENCY_KEY_REUSED",
                        status=409,
                        title="Idempotency Conflict",
                        detail=f"Idempotency-Key {t.idempotency_key!r} reused with a different body",
                        operation_id=req.operation_id,
                    )
                else:
                    resp = LedgerOpResponse.model_validate(by_idem.response)
                    t.result = resp.model_copy(update={"replayed": True})
                t.done.set()
                return True
            if t.record_digest_key is not None:
                by_rec = self._store.get_operation_by_record_digest_key(t.record_digest_key)
                if by_rec is not None and by_rec.envelope_digest == t.envelope_digest:
                    resp = LedgerOpResponse.model_validate(by_rec.response)
                    t.result = resp.model_copy(
                        update={"operation_id": req.operation_id, "replayed": True}
                    )
                    t.done.set()
                    return True
            return False

        if t.kind == "policy":
            stored_p = self._store.get_policy_update(t.idem_store_key)
            if stored_p is not None:
                if stored_p[0] != t.body_digest:
                    t.error = LedgerProblemError(
                        code="IDEMPOTENCY_KEY_REUSED",
                        status=409,
                        title="Idempotency Conflict",
                        detail=f"Idempotency-Key {t.idempotency_key!r} reused with a different body",
                    )
                else:
                    t.result = PolicyUpdateResponse.model_validate(stored_p[1])
                t.done.set()
                return True
            return False

        if t.kind == "clock":
            stored_c = self._store.get_clock_hook(t.idempotency_key)
            if stored_c is not None:
                if stored_c[0] != t.body_digest:
                    t.error = ServiceProblemError(
                        code="IDEMPOTENCY_KEY_REUSED",
                        status=409,
                        title="Idempotency Conflict",
                        detail=f"Idempotency-Key {t.idempotency_key!r} reused with a different body",
                    )
                else:
                    t.result = ClockAdvanceResponse.model_validate(stored_c[1])
                t.done.set()
                return True
            return False

        return False

    # -- SequencerBackend write routes ---------------------------------------

    def submit_ledger_op(
        self,
        body: LedgerOpRequest,
        *,
        idempotency_key: str,
    ) -> LedgerOpResponse:
        # R2 / Ruling 20 (second line of defense): refuse caller operation_ids inside reserved sys: prefix,
        # both on the wrapper AND inside every signature block's signed context (S1).
        try:
            validate_caller_operation_id(body.operation_id)
        except TranslationRejected as exc:
            return LedgerOpResponse(
                operation_id=body.operation_id,
                status="REJECTED",
                reason_codes=[exc.reason],
                replayed=False,
            )

        raw_att = body.envelope.get("att") if isinstance(body.envelope, Mapping) else None
        raw_type = body.envelope.get("type") if isinstance(body.envelope, Mapping) else None
        if isinstance(raw_att, list) and raw_att:
            for sig_blk in raw_att:
                if isinstance(sig_blk, Mapping):
                    blk_ctx = sig_blk.get("ctx")
                    if isinstance(blk_ctx, Mapping) and "operation_id" in blk_ctx:
                        try:
                            validate_caller_operation_id(str(blk_ctx["operation_id"]))
                        except TranslationRejected as exc:
                            return LedgerOpResponse(
                                operation_id=body.operation_id,
                                status="REJECTED",
                                reason_codes=[exc.reason],
                                replayed=False,
                            )
            # Trust-path finding 8: verify wrapper operation_id matches signed context BEFORE
            # touching the operation store so a mismatched request can never poison or collide.
            # Ruling 20 (S7): cold-root-signed auth.mandate is submitted by the owner's node
            # under its own registration op id and keyed by record digest, so it is exempt.
            # Each party proposes a disposition independently. The final signer submits it.
            if (len(raw_att) == 1 and raw_type != "auth.mandate") or raw_type == "dispute.disposition":
                final = raw_att[-1]
                ctx = final.get("ctx") if isinstance(final, Mapping) else None
                if isinstance(ctx, Mapping) and str(ctx.get("operation_id")) != body.operation_id:
                    return LedgerOpResponse(
                        operation_id=body.operation_id,
                        status="REJECTED",
                        reason_codes=[ReasonCode.OPERATION_ID_MISMATCH],
                        replayed=False,
                    )

        for sig_blk in _evidence_sig_blocks(body.evidence):
            blk_ctx = sig_blk.get("ctx")
            if isinstance(blk_ctx, Mapping) and "operation_id" in blk_ctx:
                try:
                    validate_caller_operation_id(str(blk_ctx["operation_id"]))
                except TranslationRejected as exc:
                    return LedgerOpResponse(
                        operation_id=body.operation_id,
                        status="REJECTED",
                        reason_codes=[exc.reason],
                        replayed=False,
                    )

        account_scope, rec_seed = extract_envelope_scope(body.envelope, evidence=body.evidence)
        rec_key = derive_op_store_key(account_scope, rec_seed) if rec_seed is not None else None
        # Ruling 21 (T8): two-signature obs.statement registrations are named by their statement
        # digest inside the sorted signer-pair scope; wrapper id & Idempotency-Key are replay keys
        # inside that scope only.
        is_multisig_obs = account_scope.startswith("multi:obs.statement:") and rec_key is not None
        is_evidence_settle = (
            account_scope.startswith("evidence:hold_settle:") and rec_key is not None
        )
        store_key = rec_key if is_multisig_obs else derive_op_store_key(account_scope, body.operation_id)
        assert store_key is not None
        idem_store_key = derive_idem_store_key(account_scope, idempotency_key)
        env_digest = _canonical_envelope_digest(body.envelope, account_scope, body.evidence)
        req_obj: dict[str, Any] = {"operation_id": body.operation_id, "envelope": body.envelope}
        if body.evidence:
            req_obj["evidence"] = [ev.model_dump(mode="json") for ev in body.evidence]
        req_dig = _req_digest("wwap.envelope", req_obj)
        # Fast-path account-scoped idempotency check before batching (replays post nothing! S14/S7/T8).
        # Uses ``_state_lock`` (not ``_cut_lock``) so reads and conflicts never block on slow quorum.
        with self._state_lock:
            try:
                reconciled_seq = self._reconcile_pending_final_locked()
                if reconciled_seq is not None:
                    self._schedule_validator_sync(self._validators.keys(), reconciled_seq)
                if account_scope != "unauthenticated":
                    if is_evidence_settle:
                        assert rec_key is not None
                        by_rec = self._store.get_operation_by_record_digest_key(rec_key)
                        if by_rec is not None and by_rec.envelope_digest == env_digest:
                            resp = LedgerOpResponse.model_validate(by_rec.response)
                            return resp.model_copy(
                                update={"operation_id": body.operation_id, "replayed": True}
                            )
                    existing = self._store.get_operation_by_store_key(store_key)
                    if existing is not None:
                        if is_multisig_obs and existing.envelope_digest == env_digest:
                            resp = LedgerOpResponse.model_validate(existing.response)
                            return resp.model_copy(
                                update={"operation_id": body.operation_id, "replayed": True}
                            )
                        if existing.body_digest != req_dig:
                            raise LedgerProblemError(
                                code="IDEMPOTENCY_KEY_REUSED",
                                status=409,
                                title="Idempotency Conflict",
                                detail=f"operation_id {body.operation_id!r} reused with a different body",
                                operation_id=body.operation_id,
                            )
                        resp = LedgerOpResponse.model_validate(existing.response)
                        return resp.model_copy(update={"replayed": True})
                    if is_multisig_obs:
                        by_scope_op = self._store.get_operation_by_scope_and_op_id(
                            account_scope, body.operation_id
                        )
                        if by_scope_op is not None:
                            if by_scope_op.body_digest != req_dig:
                                raise LedgerProblemError(
                                    code="IDEMPOTENCY_KEY_REUSED",
                                    status=409,
                                    title="Idempotency Conflict",
                                    detail=f"operation_id {body.operation_id!r} reused with a different body",
                                    operation_id=body.operation_id,
                                )
                            resp = LedgerOpResponse.model_validate(by_scope_op.response)
                            return resp.model_copy(update={"replayed": True})
                    by_idem = self._store.get_operation_by_idem_key(idem_store_key)
                    if by_idem is not None:
                        if by_idem.body_digest != req_dig or by_idem.operation_id != body.operation_id:
                            raise LedgerProblemError(
                                code="IDEMPOTENCY_KEY_REUSED",
                                status=409,
                                title="Idempotency Conflict",
                                detail=f"Idempotency-Key {idempotency_key!r} reused with a different body",
                                operation_id=body.operation_id,
                            )
                        resp = LedgerOpResponse.model_validate(by_idem.response)
                        return resp.model_copy(update={"replayed": True})
                    if rec_key is not None:
                        by_rec = self._store.get_operation_by_record_digest_key(rec_key)
                        if by_rec is not None and by_rec.envelope_digest == env_digest:
                            resp = LedgerOpResponse.model_validate(by_rec.response)
                            return resp.model_copy(
                                update={"operation_id": body.operation_id, "replayed": True}
                            )

                # Check idempotency conflicts against any frozen/in-flight pending proposal.
                # Re-offering a pending block always happens via the single-writer batch worker
                # with the full config.quorum_timeout_ms limit, never shortened by body.wait_ms.
                pending = self._store.get_pending_proposal()
                self._read_storage_error = None
            except (sqlite3.Error, OSError) as exc:
                self._read_storage_error = f"sequencer fast-path read failed: {exc}"
                raise LedgerProblemError(
                    code="INDETERMINATE",
                    status=503,
                    title="Indeterminate",
                    detail=self._read_storage_error,
                    reason_codes=[ReasonCode.VERIFICATION_UNAVAILABLE],
                    operation_id=body.operation_id,
                    retryable=True,
                ) from exc
            if pending is not None and account_scope != "unauthenticated":
                pending_items = list(pending.bundle.get("op_items", [])) + list(
                    pending.bundle.get("reg_items", [])
                )
                for pitem in pending_items:
                    if (
                        is_evidence_settle
                        and pitem.get("record_digest_key") == rec_key
                        and pitem.get("envelope_digest") == env_digest
                    ):
                        continue
                    if pitem.get("store_key") == store_key:
                        is_same_multisig_obs = (
                            is_multisig_obs and pitem.get("envelope_digest") == env_digest
                        )
                        if not is_same_multisig_obs and pitem["body_digest"] != req_dig:
                            raise LedgerProblemError(
                                code="IDEMPOTENCY_KEY_REUSED",
                                status=409,
                                title="Idempotency Conflict",
                                detail=f"operation_id {body.operation_id!r} reused with a different body",
                                operation_id=body.operation_id,
                            )
                    if pitem.get("idem_store_key") == idem_store_key:
                        if pitem["body_digest"] != req_dig or pitem.get("operation_id") != body.operation_id:
                            raise LedgerProblemError(
                                code="IDEMPOTENCY_KEY_REUSED",
                                status=409,
                                title="Idempotency Conflict",
                                detail=f"Idempotency-Key {idempotency_key!r} reused with a different body",
                                operation_id=body.operation_id,
                            )

        caller_wait = None if body.wait_ms == 0 else body.wait_ms
        # Ruling 12 (finding 18): nothing is acknowledged as accepted unless durably
        # recorded; until a durable queue exists, every operation awaits finality.
        ticket = _BatchTicket(
            kind="op",
            idempotency_key=idempotency_key,
            body_digest=req_dig,
            payload=body,
            wait_ms=caller_wait,
            account_scope=account_scope,
            store_key=store_key,
            idem_store_key=idem_store_key,
            record_digest_key=rec_key,
            envelope_digest=env_digest,
        )
        return self._enqueue_and_wait(ticket)

    def submit_policy_update(
        self,
        body: PolicyUpdateRequest,
        *,
        idempotency_key: str,
    ) -> PolicyUpdateResponse:
        raw_acct = body.body.get("account_id", "") if isinstance(body.body, Mapping) else ""
        account_scope = f"acct:{raw_acct}"
        idem_store_key = derive_idem_store_key(account_scope, idempotency_key)
        req_dig = _req_digest(
            "auth.policy_update",
            {
                "record_type": body.record_type,
                "body": body.body,
                "new_keyset": body.new_keyset,
                "new_keys": body.new_keys,
            },
        )
        with self._state_lock, self._guard_storage_read("policy fast-path read"):
            existing = self._store.get_policy_update(idem_store_key)
            if existing is not None:
                if existing[0] != req_dig:
                    raise LedgerProblemError(
                        code="IDEMPOTENCY_KEY_REUSED",
                        status=409,
                        title="Idempotency Conflict",
                        detail=f"Idempotency-Key {idempotency_key!r} reused with a different body",
                    )
                return PolicyUpdateResponse.model_validate(existing[1])
            pending = self._store.get_pending_proposal()
            if pending is not None:
                for pitem in pending.bundle.get("policy_items", []):
                    if pitem.get("idem_store_key") == idem_store_key and pitem["body_digest"] != req_dig:
                        raise LedgerProblemError(
                            code="IDEMPOTENCY_KEY_REUSED",
                            status=409,
                            title="Idempotency Conflict",
                            detail=f"Idempotency-Key {idempotency_key!r} reused with a different body",
                        )

        caller_wait = None if body.wait_ms == 0 else body.wait_ms
        ticket = _BatchTicket(
            kind="policy",
            idempotency_key=idempotency_key,
            body_digest=req_dig,
            payload=body,
            wait_ms=caller_wait,
            account_scope=account_scope,
            idem_store_key=idem_store_key,
        )
        return self._enqueue_and_wait(ticket)

    # -- SequencerHooksBackend (demo clock hook) -----------------------------

    def authenticate(self, token: str) -> bool:
        expected = self.config.hooks_token
        if not self.config.demo_hooks or not expected:
            return False
        return hmac.compare_digest(token, expected)

    def advance_clock(
        self,
        body: ClockAdvanceRequest,
        *,
        idempotency_key: str,
    ) -> ClockAdvanceResponse:
        if not self.config.demo_hooks:
            raise ServiceProblemError(
                code="NOT_FOUND",
                status=404,
                title="Not Found",
                detail="demo hooks are disabled",
            )
        req_dig = _req_digest(
            "ledger.payload.clock_advance",
            {"hours": body.hours, "reason": body.reason},
        )
        with self._state_lock, self._guard_storage_read("clock hook fast-path read", hooks=True):
            existing = self._store.get_clock_hook(idempotency_key)
            if existing is not None:
                if existing[0] != req_dig:
                    raise ServiceProblemError(
                        code="IDEMPOTENCY_KEY_REUSED",
                        status=409,
                        title="Idempotency Conflict",
                        detail=f"Idempotency-Key {idempotency_key!r} reused with a different body",
                    )
                return ClockAdvanceResponse.model_validate(existing[1])
            pending = self._store.get_pending_proposal()
            if pending is not None:
                for citem in pending.bundle.get("clock_items", []):
                    if citem.get("idempotency_key") == idempotency_key and citem["body_digest"] != req_dig:
                        raise ServiceProblemError(
                            code="IDEMPOTENCY_KEY_REUSED",
                            status=409,
                            title="Idempotency Conflict",
                            detail=f"Idempotency-Key {idempotency_key!r} reused with a different body",
                        )

        ticket = _BatchTicket(
            kind="clock",
            idempotency_key=idempotency_key,
            body_digest=req_dig,
            payload=body,
            wait_ms=None,
        )
        return self._enqueue_and_wait(ticket)

    def get_hooks_log(self) -> HooksLogResponse:
        with self._state_lock, self._guard_storage_read("hooks log read", hooks=True):
            entries = [
                RecordedHookEntry.model_validate(row) for row in self._store.list_hooks_log()
            ]
        return HooksLogResponse(service_id=self.genesis.ledger.issuer, entries=entries)

    # -- SequencerBackend read routes (FINALISED STATE ONLY) -----------------

    def get_healthz(self) -> SequencerHealthResponse:
        with self._state_lock:
            try:
                reconciled_seq = self._reconcile_pending_final_locked()
                if reconciled_seq is not None:
                    self._schedule_validator_sync(self._validators.keys(), reconciled_seq)
                latest = self._store.latest_checkpoint()
                pending = self._store.get_pending_proposal()
                halted = self._store.get_halted_state()
                epoch = self._journal.clock()
            except (sqlite3.Error, OSError) as exc:
                # Ruling 21 (T4): never fabricate current_epoch="0" or default head on read error;
                # answer 503 VERIFICATION_UNAVAILABLE without latching so callers fail closed.
                raise LedgerProblemError(
                    code="VERIFICATION_UNAVAILABLE",
                    status=503,
                    title="Health Read Unavailable",
                    detail=f"sequencer health read failed: {exc}",
                    reason_codes=[ReasonCode.VERIFICATION_UNAVAILABLE],
                    retryable=True,
                ) from exc
            healthy = (
                latest is not None
                and pending is None
                and halted is None
                and self._storage_error is None
                and self._read_storage_error is None
                and self._replica_error is None
            )
            status = "ok" if healthy else "degraded"
            halted_seq = None if halted is None else format_index(int(halted["sequence"]))
            halted_digest = None if halted is None else str(halted["body_digest"])
            halted_reasons = (
                None if halted is None else [ReasonCode(c) for c in halted["reason_codes"]]
            )
            return SequencerHealthResponse(
                status=status,
                issuer=self.genesis.ledger.issuer,
                current_epoch=format_index(epoch),
                latest_checkpoint_seq="0" if latest is None else format_index(latest[0]),
                latest_checkpoint_digest=None if latest is None else latest[1],
                validator_set_digest=self.genesis.validators.validator_set_digest,
                threshold=self.genesis.validators.threshold,
                halted_sequence=halted_seq,
                halted_body_digest=halted_digest,
                halted_reason_codes=halted_reasons,
            )

    @staticmethod
    def _stored_op_to_status(
        operation_id: str, stored_resp: dict[str, Any]
    ) -> LedgerOperationStatusResponse:
        resp = LedgerOpResponse.model_validate(stored_resp)
        if resp.status == "FINAL":
            stage = Stage.CONFIRMED
        elif resp.status == "REJECTED":
            stage = Stage.DENIED
        else:
            stage = Stage.DISPATCHED
        return LedgerOperationStatusResponse(
            operation_id=operation_id,
            original_operation_id=operation_id,
            status=resp.status,
            stage=stage,
            reason_codes=resp.reason_codes,
            tx_id=resp.tx_id,
            receipt=resp.receipt,
            checkpoint_seq=resp.checkpoint_seq,
            checkpoint_digest=resp.checkpoint_digest,
            inclusion_proof=resp.inclusion_proof,
            fault_cost=resp.fault_cost,
        )

    def get_ledger_operation(
        self,
        operation_id: str,
        *,
        account_id: str | None = None,
    ) -> LedgerOperationStatusResponse:
        """Return status of ``operation_id``, scoped to ``account_id`` when provided (Ruling 21 T2/T9).

        - With ``account_id``: matches strictly by ``derive_op_store_key("acct:" + account_id, operation_id)``
          on both finalised operations and pending proposals (404 for another account's row).
        - Without ``account_id``: returns HTTP 409 if more than one account scope has used
          ``operation_id`` across finalised or pending records.
        """
        # Snapshot queued / in-flight op tickets before acquiring _state_lock (no nested locks)
        # so an operation whose short HTTP wait expired before save_pending_proposal still
        # reports UNKNOWN rather than a transient 404.
        with self._batch_cond:
            active_ticket_items = [
                {
                    "store_key": t.store_key,
                    "account_scope": t.account_scope,
                    "operation_id": t.payload.operation_id,
                }
                for t in (*self._inflight_tickets, *self._batch_queue)
                if t.kind == "op" and not t.done.is_set() and t.account_scope != "unauthenticated"
            ]
        with self._state_lock, self._guard_storage_read("operation status read"):
            pending = self._store.get_pending_proposal()
            pending_items: list[dict[str, Any]] = []
            pending_reasons: list[ReasonCode] = [ReasonCode.VERIFICATION_UNAVAILABLE]
            if pending is not None:
                halted = self._store.get_halted_state()
                if halted is not None and halted.get("reason_codes"):
                    pending_reasons = [ReasonCode(c) for c in halted["reason_codes"]]
                pending_items = list(pending.bundle.get("op_items", [])) + list(
                    pending.bundle.get("reg_items", [])
                )
            seen_pending_keys = {str(item.get("store_key", "")) for item in pending_items}
            for item in active_ticket_items:
                if item["store_key"] not in seen_pending_keys:
                    pending_items.append(item)
                    seen_pending_keys.add(item["store_key"])

            if account_id is not None:
                scoped_key = derive_op_store_key(f"acct:{account_id}", operation_id)
                stored = self._store.get_operation_by_store_key(scoped_key)
                if stored is not None:
                    return self._stored_op_to_status(operation_id, stored.response)
                for item in pending_items:
                    if item.get("store_key") == scoped_key:
                        return LedgerOperationStatusResponse(
                            operation_id=operation_id,
                            original_operation_id=operation_id,
                            status="UNKNOWN",
                            stage=Stage.UNKNOWN,
                            reason_codes=pending_reasons,
                        )
                # Also match multi-party / evidence-settlement rows whose party set includes account_id.
                party_rows = [
                    r
                    for r in self._store.get_operations_by_id(operation_id)
                    if _scope_contains_account(r.account_scope, account_id)
                ]
                if len(party_rows) == 1:
                    return self._stored_op_to_status(operation_id, party_rows[0].response)
                party_pending = [
                    item
                    for item in pending_items
                    if item.get("operation_id") == operation_id
                    and _scope_contains_account(str(item.get("account_scope", "")), account_id)
                ]
                if len(party_pending) == 1:
                    return LedgerOperationStatusResponse(
                        operation_id=operation_id,
                        original_operation_id=operation_id,
                        status="UNKNOWN",
                        stage=Stage.UNKNOWN,
                        reason_codes=pending_reasons,
                    )
                raise LedgerProblemError.not_found(
                    f"operation {operation_id!r} not found for account {account_id!r}"
                )

            rows = self._store.get_operations_by_id(operation_id)
            seen_store_keys = {r.store_key for r in rows}
            pending_matches = [
                item
                for item in pending_items
                if item.get("operation_id") == operation_id
                and item.get("store_key") not in seen_store_keys
            ]
            distinct_scopes = {r.account_scope for r in rows} | {
                str(item.get("account_scope", "")) for item in pending_matches
            }
            if len(distinct_scopes) > 1:
                raise LedgerProblemError(
                    code="IDEMPOTENCY_KEY_REUSED",
                    status=409,
                    title="Ambiguous Operation ID",
                    detail=(
                        f"operation_id {operation_id!r} was used by multiple accounts; "
                        "supply account_id to disambiguate"
                    ),
                    operation_id=operation_id,
                )
            if len(rows) == 1:
                return self._stored_op_to_status(operation_id, rows[0].response)
            if len(pending_matches) == 1:
                return LedgerOperationStatusResponse(
                    operation_id=operation_id,
                    original_operation_id=operation_id,
                    status="UNKNOWN",
                    stage=Stage.UNKNOWN,
                    reason_codes=pending_reasons,
                )
        raise LedgerProblemError.not_found(f"operation {operation_id!r} not found")

    def _update_that_set(self, account_id: str, policy_epoch: str, head: int) -> dict[str, Any] | None:
        """Return the owner's signed record that set this policy epoch, or None if genesis did.

        The owner console may time out after signing but before the node receives the record.
        Only finalised proposals are searched. Pending state is never shown.
        """
        acct = self.genesis.accounts.get(account_id)
        if acct is not None and policy_epoch == str(acct.policy_epoch):
            return None
        key = (account_id, policy_epoch)
        for sequence in range(0 if key in self._policy_records else head, 0, -1):
            archive = self._store.get_proposal_archive(sequence) or {}
            found = next((
                env for env in archive.get("envelopes", ())
                if env["type"] in {"auth.policy_update", "client.rebind"}
                and env["payload"]["account_id"] == account_id
                and env["payload"]["policy_epoch"] == policy_epoch
            ), None)
            if found is not None:
                self._policy_records[key] = found
                break
        return copy.deepcopy(self._policy_records.get(key))

    def get_account_status(self, account_id: str) -> AccountStatusResponse:
        with self._state_lock, self._guard_storage_read("account status read"):
            latest = self._store.latest_checkpoint()
            if latest is None:
                raise LedgerProblemError(
                    code="VERIFICATION_UNAVAILABLE",
                    status=503,
                    title="Checkpoint Unavailable",
                    detail="no finalised checkpoint available yet",
                    reason_codes=[ReasonCode.VERIFICATION_UNAVAILABLE],
                    retryable=True,
                )
            ps = self._meta.account_policy_states.get(account_id)
            ks = self._meta.account_keysets.get(account_id)
            keys = self._meta.account_keys.get(account_id)
            if ps is None or ks is None or keys is None:
                raise LedgerProblemError.not_found(f"account {account_id!r} not found")
            seq, cp_digest, _ = latest
            active_update = self._update_that_set(account_id, str(ps["policy_epoch"]), seq)
            is_rebind = active_update is not None and active_update["type"] == "client.rebind"
            return AccountStatusResponse(
                account_id=account_id,
                active_rebind=active_update if is_rebind else None,
                active_update=active_update,
                policy_state=copy.deepcopy(ps),
                keyset=copy.deepcopy(ks),
                keys=copy.deepcopy(keys),
                delegate_bindings=copy.deepcopy(self._meta.delegate_bindings.get(account_id, {})),
                active_writer_fence=self._meta.writer_fences.get(account_id),
                observed_epoch=format_index(self._journal.clock()),
                max_status_age=format_index(self.config.max_status_age),
                checkpoint_seq=format_index(seq),
                checkpoint_digest=cp_digest,
                execution_domain_digest=self.genesis.ledger.execution_domain_digest,
                validator_set_digest=self.genesis.validators.validator_set_digest,
            )

    def get_latest_checkpoint(self) -> FinalizedCheckpointView:
        with self._state_lock, self._guard_storage_read("latest checkpoint read"):
            latest = self._store.latest_checkpoint()
            if latest is None:
                raise LedgerProblemError(
                    code="VERIFICATION_UNAVAILABLE",
                    status=503,
                    title="Checkpoint Unavailable",
                    detail="no finalised checkpoint available yet",
                    reason_codes=[ReasonCode.VERIFICATION_UNAVAILABLE],
                    retryable=True,
                )
            return FinalizedCheckpointView.model_validate(latest[2])

    def get_checkpoint(self, seq: str) -> FinalizedCheckpointView:
        seq_int = parse_index(seq)
        with self._state_lock, self._guard_storage_read("checkpoint read"):
            cp = self._store.get_checkpoint(seq_int)
            if cp is None:
                raise LedgerProblemError.not_found(f"checkpoint {seq} not found")
            return FinalizedCheckpointView.model_validate(cp)

    def get_inclusion_proof(self, leaf_digest: str) -> InclusionProofResponse:
        with self._state_lock, self._guard_storage_read("inclusion proof read"):
            target = self._store.find_proof_target(leaf_digest)
            if target is None:
                raise LedgerProblemError.not_found(f"no finalised leaf matches {leaf_digest}")
            cp = self._store.get_checkpoint(target.checkpoint_seq)
            if cp is None:
                raise LedgerProblemError.not_found(f"checkpoint {target.checkpoint_seq} missing")
            history_size = parse_index(cp["body"]["history_size"])
            leaves_at_cp = self._meta.history_leaves()[:history_size]
            proof = inclusion_proof(leaves_at_cp, target.leaf_index)
            return InclusionProofResponse(
                leaf_digest=leaf_digest,
                checkpoint_seq=format_index(target.checkpoint_seq),
                checkpoint_digest=str(cp["body_digest"]),
                history_root=str(cp["body"]["history_root"]),
                proof=MerkleProofView.model_validate(proof.to_dict()),
            )

    def get_ledger_account(self, account_id: str) -> LedgerAccountResponse:
        with self._state_lock, self._guard_storage_read("ledger account read"):
            latest = self._store.latest_checkpoint()
            if latest is None:
                raise LedgerProblemError(
                    code="VERIFICATION_UNAVAILABLE",
                    status=503,
                    title="Checkpoint Unavailable",
                    detail="no finalised checkpoint available yet",
                    reason_codes=[ReasonCode.VERIFICATION_UNAVAILABLE],
                    retryable=True,
                )
            epoch = self._journal.clock()
            seq = latest[0]
            rows: list[LedgerAccountRow] = []

            if account_id in EXEMPT_ACCOUNTS:
                acct = self._journal.account(account_id)
                if acct is not None:
                    kind_name = (
                        "commons"
                        if account_id.startswith("commons:")
                        else ("issuer" if account_id == "issuer" else "suspense")
                    )
                    rows.append(
                        LedgerAccountRow(
                            account_ref=acct.account_ref,
                            kind=kind_name,  # type: ignore[arg-type]
                            asset_id=acct.asset_id,
                            exponent=acct.exponent,
                            booked=format_amount(acct.booked),
                            ref_epoch=format_index(acct.ref_epoch),
                            live=format_amount(acct.booked),
                        )
                    )
            else:
                suffix = f":{account_id}"
                bond_ref = f"bond_free:{account_id}"
                # CR-LEDGER-R11-02: include lien:<hold_id> rows encumbering bond_free:{account_id}
                # (excluding frozen dispute slices on holds, which are funded from hold:<id>).
                bond_lien_refs = {
                    h.lien_account
                    for h in self._journal.holds()
                    if h.bond_account == bond_ref
                }
                for acct in self._journal.accounts():
                    if (
                        acct.account_ref.endswith(suffix)
                        or acct.account_ref == account_id
                        or acct.account_ref in bond_lien_refs
                    ):
                        if is_exempt(acct.account_ref):
                            live_val = acct.booked
                            kind_name = (
                                "commons"
                                if acct.account_ref.startswith("commons:")
                                else acct.account_ref
                            )
                        else:
                            live_val = value_at(Account(acct.booked, acct.ref_epoch), epoch)
                            kind_name = acct.kind
                        rows.append(
                            LedgerAccountRow(
                                account_ref=acct.account_ref,
                                kind=kind_name,  # type: ignore[arg-type]
                                asset_id=acct.asset_id,
                                exponent=acct.exponent,
                                booked=format_amount(acct.booked),
                                ref_epoch=format_index(acct.ref_epoch),
                                live=format_amount(live_val),
                            )
                        )
            if not rows and account_id not in self.genesis.accounts:
                raise LedgerProblemError.not_found(f"ledger account {account_id!r} not found")
            return LedgerAccountResponse(
                account_id=account_id,
                current_epoch=format_index(epoch),
                checkpoint_seq=format_index(seq),
                accounts=rows,
            )

    def get_rights_record(self, record_digest: str) -> RightsRecordResponse:
        with self._state_lock, self._guard_storage_read("rights record read"):
            # Only _meta has passed quorum and the atomic metadata commit.
            row = self._meta.rights_records.get(record_digest)
            if row is None:
                raise LedgerProblemError.not_found("no such finalised rights record")
            if row["type"] == "royalty_policy":
                body = self._meta.royalty_policies[record_digest]
            elif row["type"] == "rights.use_receipt":
                body = self._meta.use_receipts[record_digest]
            else:
                body = row["body"]
            return RightsRecordResponse(
                record_digest=record_digest,
                record_type=row["type"],
                body=copy.deepcopy(body),
                key_id=row["key_id"],
                account_id=row["account_id"],
            )

    def get_royalty_allocation(self, use_receipt_digest: str) -> RoyaltyAllocationResponse:
        with self._state_lock, self._guard_storage_read("royalty allocation read"):
            row = self._store.get_royalty_allocation(use_receipt_digest)
            if row is None:
                raise LedgerProblemError.not_found("no finalised allocation for this receipt")
            allocation_digest, allocation = row
            return RoyaltyAllocationResponse(allocation_digest=allocation_digest, allocation=allocation)

    def get_ledger_hold(self, hold_id: str) -> LedgerHoldResponse:
        with self._state_lock, self._guard_storage_read("ledger hold read"):
            row = self._journal.hold(hold_id)
            if row is None:
                raise LedgerProblemError.not_found(f"hold {hold_id!r} not found")
            epoch = self._journal.clock()
            if row.status == "open":
                state = "FROZEN" if row.frozen_slice > 0 else "OPEN"
                live_amt = value_at(Account(row.booked, row.ref_epoch), epoch)
            else:
                state = CLOSED_LEDGER_HOLD_STATES[row.status]
                live_amt = 0

            frozen_slices: list[LedgerFrozenSlice] = []
            if row.frozen_slice > 0 and row.slice_id is not None:
                frozen_slices.append(
                    LedgerFrozenSlice(
                        slice_id=row.slice_id,
                        hold_id=row.hold_id,
                        asset_id=row.asset_id,
                        amount=format_amount(row.frozen_slice),
                    )
                )
            extra_hold_fields: dict[str, Any] = {}
            if "bond_lien_released" in LedgerHoldResponse.model_fields:
                extra_hold_fields["bond_lien_released"] = (
                    None
                    if row.bond_lien_released is None
                    else format_amount(row.bond_lien_released)
                )
            return LedgerHoldResponse(
                hold_id=row.hold_id,
                term_cid=row.term_cid,
                payer_account=row.payer_account,
                hold_account=row.hold_account,
                asset_id=row.asset_id,
                exponent=self.genesis.ledger.exponent,
                principal_amount=format_amount(row.principal),
                carry_amount=format_amount(row.carry),
                locked_amount=format_amount(row.principal + row.carry),
                booked=format_amount(row.booked),
                ref_epoch=format_index(row.ref_epoch),
                live_amount=format_amount(live_amt),
                state=state,  # type: ignore[arg-type]
                max_hold_epochs=format_index(row.limit_epoch - row.opened_epoch),
                reference_amount=format_amount(row.reference),
                limit_epoch=format_index(row.limit_epoch),
                funded_epoch=format_index(row.funded_epoch),
                frozen_slices=frozen_slices,
                open_claims=open_claims_wire(row.open_claims),  # type: ignore[arg-type]
                **extra_hold_fields,
            )

    def get_ledger_journal(
        self,
        *,
        after_seq: str | None = None,
        limit: int = 50,
        op: LedgerOp | None = None,
    ) -> LedgerJournalPageResponse:
        after_int = None if after_seq is None else parse_index(after_seq)
        with self._state_lock, self._guard_storage_read("ledger journal read"):
            rows, has_more = self._store.list_journal(
                after_seq=after_int,
                limit=limit,
                op=None if op is None else op.value,
            )
            try:
                self._journal.verify_conservation()
                sum_ok = True
            except JournalError:
                sum_ok = False
            paid = [self._journal.paid_to_payer(r.transaction["tx_id"]) for r in rows]
        entries = [
            JournalEntryView(
                seq=format_index(r.seq),
                checkpoint_seq=format_index(r.checkpoint_seq),
                recorded_epoch=format_index(r.recorded_epoch),
                transaction=r.transaction,
                payer_amount=None if amount is None else format_amount(amount),
            )
            for r, amount in zip(rows, paid, strict=True)
        ]
        next_after = format_index(rows[-1].seq) if rows else after_seq
        return LedgerJournalPageResponse(
            entries=entries,
            next_after_seq=next_after,
            has_more=has_more,
            sum_zero_verified=sum_ok,
        )

    def get_ledger_stream(
        self,
        *,
        cursor: str | None = None,
        wait_ms: int = 0,
        limit: int = 50,
    ) -> LedgerStreamResponse:
        after_seq = 0
        if cursor:
            try:
                after_seq = parse_index(cursor)
            except ValueError as exc:
                raise LedgerProblemError(
                    code="SCHEMA_INVALID",
                    status=400,
                    title="Invalid Cursor",
                    detail=f"invalid stream cursor {cursor!r}",
                ) from exc

        deadline = time.monotonic() + (wait_ms / 1000.0)
        while True:
            with self._state_lock, self._guard_storage_read("ledger stream read"):
                rows, has_more = self._store.list_stream(after_seq=after_seq, limit=limit)
            if rows or wait_ms <= 0:
                break
            rem = deadline - time.monotonic()
            if rem <= 0:
                break
            with self._stream_cond:
                if self._closed:
                    break
                self._stream_cond.wait(timeout=min(rem, 0.25))

        events = [
            LedgerStreamEvent(
                seq=format_index(r.seq),
                event_id=r.event_id,
                event_type=r.event_type,
                tx_id=r.tx_id,
                checkpoint_seq=None if r.checkpoint_seq is None else format_index(r.checkpoint_seq),
                recorded_epoch=r.recorded_epoch,
                payload=r.payload,
            )
            for r in rows
        ]
        next_cursor = format_index(rows[-1].seq) if rows else format_index(after_seq)
        return LedgerStreamResponse(events=events, next_cursor=next_cursor, has_more=has_more)


__all__ = ["SequencerService"]

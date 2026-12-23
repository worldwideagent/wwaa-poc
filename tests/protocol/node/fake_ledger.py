"""In-process ledger sequencer fake implementing ``SequencerBackend`` for NODE tests.

Because the real ledger service (``protocol/wwaa_services/ledger_node/{sequencer,validator,core.py}``)
is developed in parallel on another branch, this test helper implements the frozen
``SequencerBackend`` Protocol using ONLY the real merged ledger libraries:

- ``wwaa_ledger.journal.Journal`` (SQLite double-entry journal, sum-zero verified)
- ``wwaa_ledger.apply.apply`` (real deterministic operation handlers & Q64.64 demurrage)
- ``wwaa_ledger.state.substate_digests`` (real deterministic sub-state digests)
- ``wwaa_ledger.checkpoint.{build_checkpoint, finalize_checkpoint}``
- ``wwaa_ledger.quorum.{sign_checkpoint, SigningProfile}`` with real SLH-DSA validator keys
- ``wwaa_core.wwap.{verify_envelope, verify_cosigned}`` for real envelope & co-sign verification
- ``wwaa_core.mandates.verify_signature_block`` for real cold-root policy update verification
- ``wwaa_core.merkle.merkle_proof`` for real Merkle inclusion proofs

No cryptography is mocked anywhere.
"""

from __future__ import annotations

import copy
import sqlite3
import threading
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from wwaa_core.canonical import (
    dumps,
    format_amount,
    format_index,
    parse_amount,
    parse_index,
)
from wwaa_core.crypto_pq import SUITE_SLH_DSA_128S
from wwaa_core.crypto_pq.secret import KeyPair
from wwaa_core.crypto_pq.secret import sign as pq_sign
from wwaa_core.demurrage_q64 import Account, value_at
from wwaa_core.dst import digest, digest_text
from wwaa_core.errors import Decision, ReasonCode, Stage
from wwaa_core.mandates import verify_signature_block
from wwaa_core.merkle import inclusion_proof
from wwaa_core.types import record_digest, validate
from wwaa_core.types.signing import SignPurpose
from wwaa_core.vouch.holds import Hold
from wwaa_core.vouch.holds import release as vouch_release
from wwaa_core.wwap import AccountSnapshot, MemoryNonceStore, verify_cosigned, verify_envelope
from wwaa_ledger.apply import ApplyResult
from wwaa_ledger.apply import apply as apply_ledger_op
from wwaa_ledger.checkpoint import (
    FinalizedCheckpoint,
    build_checkpoint,
    canonical_leaf_bytes,
    finalize_checkpoint,
)
from wwaa_ledger.journal import Journal, JournalError
from wwaa_ledger.quorum import SigningProfile, create_validator_vote
from wwaa_ledger.sql import SCHEMA_SQL
from wwaa_ledger.sql.effects import open_claims_wire
from wwaa_ledger.state import substate_digests
from wwaa_ledger.txtypes import LedgerOp
from wwaa_services.agent_node.api_contract import ProblemDetail
from wwaa_services.bootstrap.genesis import Genesis
from wwaa_services.ledger_node.contract import (
    CLOSED_LEDGER_HOLD_STATES,
    AccountStatusResponse,
    FinalizedCheckpointView,
    InclusionProofResponse,
    JournalEntryView,
    LedgerAccountResponse,
    LedgerAccountRow,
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
    SequencerHealthResponse,
)
from wwaa_services.ledger_node.sequencer.translation import (
    ReplicaMetadata,
    _labels_after_key_change,
    extract_envelope_scope,
)

_STATUS_TAG = "wwaa-poc/v1/node.test.receipt"
_MAX_STATUS_AGE = 24


class LocalApiError(Exception):
    """Non-2xx response from the Local Agent API listener (shared across pytest module identities)."""

    def __init__(self, status_code: int, body: dict[str, Any] | str) -> None:
        self.status_code = status_code
        self.body = body
        self.problem: ProblemDetail | None = None
        if isinstance(body, dict):
            try:
                self.problem = ProblemDetail.model_validate(body)
            except Exception:
                self.problem = None
        super().__init__(f"HTTP {status_code}: {body}")


class FakeLedgerSequencer:
    """In-process ``SequencerBackend`` backed by real journal, chain, and PQ verification."""

    def __init__(
        self,
        *,
        db_path: Path,
        genesis: Genesis,
        validator_keypairs: Mapping[str, KeyPair],
        signing_profile: SigningProfile = SigningProfile.TEST_128F,
        defer_settle_checkpoint: bool = False,
    ) -> None:
        self.genesis = genesis
        self.signing_profile = signing_profile
        self.defer_settle_checkpoint = defer_settle_checkpoint
        self._validator_keypairs = dict(validator_keypairs)
        self._lock = threading.RLock()
        db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(db_path), isolation_level=None, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        conn.executescript(SCHEMA_SQL)
        self.journal = Journal(conn)
        self._nonce_store = MemoryNonceStore()
        self._cosign_nonce_store = MemoryNonceStore()
        self.registered_mandates: dict[str, dict[str, Any]] = {}

        self._validator_set = dict(genesis.validators.validator_set)
        self._validator_key_records = genesis.validator_keys_by_id()
        self._validator_key_by_id = {
            m.validator_id: dict(m.key.key_record) for m in genesis.validators.members
        }

        # Mutable per-account policy state, keysets, keys, and delegate bindings (seeded from Genesis).
        self._policy_states: dict[str, dict[str, Any]] = {}
        self._keysets: dict[str, dict[str, Any]] = {}
        self._keys: dict[str, dict[str, dict[str, Any]]] = {}
        self._delegate_bindings = ReplicaMetadata.from_genesis(genesis).delegate_bindings
        self._writer_fences: dict[str, str | None] = {}
        self._policy_records: dict[str, dict[str, Any]] = {}
        self._bond_by_terms_digest: dict[str, str] = {}
        self._default_bond_account: str | None = None

        for acct_id, entry in genesis.accounts.items():
            if entry.role == "system":
                continue
            assert entry.policy_state is not None and entry.keyset is not None
            self._policy_states[acct_id] = dict(entry.policy_state)
            self._keysets[acct_id] = dict(entry.keyset)
            self._keys[acct_id] = genesis.all_keys_for_account(acct_id)
            self._writer_fences[acct_id] = None

        # Ordered committed journal transactions (wire ``ledger.transaction`` dicts) and checkpoints.
        self._all_txs: list[dict[str, Any]] = []
        self._tx_checkpoint_seq: list[int | None] = []
        self._tx_recorded_epoch: list[int] = []
        self._pending_block_txs: list[dict[str, Any]] = []
        self._checkpoints: list[FinalizedCheckpoint] = []
        self._leaf_index: dict[str, tuple[int, int]] = {}  # leaf_digest -> (checkpoint_seq, history_idx)
        self._operations: dict[str, dict[str, Any]] = {}
        self._operations_by_scope: dict[tuple[str, str], dict[str, Any]] = {}
        self._idempotency: dict[tuple[str, str], tuple[str, dict[str, Any]]] = {}
        self._stream_events: list[LedgerStreamEvent] = []
        self._term_payers: dict[str, str] = {}
        self._term_payees: dict[str, str] = {}
        self._pinned_terms: dict[str, dict[str, Any]] = {}
        self._registered_lone_observations: list[dict[str, Any]] = []
        self._registered_cosigned_pairs: dict[tuple[str, frozenset[str]], dict[str, Any]] = {}
        self._settled_by_evidence: dict[tuple[str, str], dict[str, Any]] = {}

        # Configurable fault/refusal controls for Round 2+ negative tests.
        self.inject_next_op_status: str | None = None
        self.inject_next_op_reasons: list[ReasonCode] = []
        self.drop_next_op_after_apply: bool = False
        self.fail_next_op_before_apply: bool = False
        self.fail_next_policy_update: bool = False
        self.drop_next_policy_update_after_apply: bool = False
        self.simulated_quorum_ms: int | None = None
        self.status_read_override: dict[str, tuple[str, list[ReasonCode]]] = {}
        self.checkpoint_fault: str | None = None
        self.return_200_rejected: bool = True

        # Request observation logs for contract/settings tests (Round 13).
        self.recorded_op_requests: list[tuple[str, str, int]] = []
        self.recorded_policy_requests: list[tuple[str, int]] = []
        self.recorded_get_op_calls: list[tuple[str, str | None]] = []

        self._seed_from_genesis()

    # -- genesis seeding & checkpoint sealing ----------------------------------

    def _seed_from_genesis(self) -> None:
        for idx, init_op in enumerate(self.genesis.initial_ledger_ops):
            op_enum = init_op.op
            payload = init_op.payload
            tx_id = f"tx-genesis-{idx}"
            tx_header = {
                "schema": "wwaa-poc/ledger.transaction/1",
                "tx_id": tx_id,
                "op": op_enum.value,
                "idem_key": init_op.idem_key,
                "principal_id": init_op.principal_id,
                "payload_digest": init_op.payload_digest,
                "reversal_of": None,
                "decision_ref": None,
                "postings": [],
            }
            supplement: dict[str, Any] = {}
            if op_enum is LedgerOp.BOND_POST:
                b_acct = str(payload["bond_account"])
                t_digest = str(payload["bond_terms_digest"])
                b_terms = dict(self.genesis.initial_bond_terms[t_digest])
                self._bond_by_terms_digest[t_digest] = b_acct
                if self._default_bond_account is None:
                    self._default_bond_account = b_acct
                claimant = str(b_terms["claimant"])
                if not claimant.startswith("spendable:"):
                    # CR-NODE-08 shim: seed.v1.json uses 'commons:reserve' while
                    # wwaa_ledger.handlers.bond requires a spendable:* claimant account.
                    claimant = "spendable:commons-claimant"
                supplement = {
                    "claimant_account": claimant,
                    "loss_unit": b_terms["base_amount"],
                    "cap_amount": b_terms["cap_amount"],
                    "response_window_epochs": b_terms["response_window_epochs"],
                }
            res = apply_ledger_op(self.journal, tx_header, payload, supplement=supplement)
            self._record_committed_tx(tx_header, res)

        self.seal_checkpoint()

    @staticmethod
    def _payload_type_for_op(op: LedgerOp) -> str:
        from wwaa_ledger.txtypes import PAYLOAD_TYPE

        return PAYLOAD_TYPE[op]

    def _record_committed_tx(self, tx_header: Mapping[str, Any], res: ApplyResult) -> dict[str, Any]:
        wire_tx = validate(
            "ledger.transaction",
            {
                "schema": "wwaa-poc/ledger.transaction/1",
                "tx_id": tx_header["tx_id"],
                "op": tx_header["op"],
                "idem_key": tx_header["idem_key"],
                "principal_id": tx_header["principal_id"],
                "payload_digest": tx_header["payload_digest"],
                "reversal_of": tx_header["reversal_of"],
                "decision_ref": tx_header["decision_ref"],
                "postings": [dict(p) for p in res.postings],
            },
        )
        self._all_txs.append(wire_tx)
        self._tx_checkpoint_seq.append(None)
        self._tx_recorded_epoch.append(res.ledger_epoch)
        self._pending_block_txs.append(wire_tx)
        return wire_tx

    def seal_checkpoint(self) -> FinalizedCheckpoint:
        """Propose, sign with threshold real validators, and finalize the next checkpoint block."""
        with self._lock:
            height = len(self._checkpoints)
            prev_digest = None if height == 0 else self._checkpoints[-1].body_digest
            block_txs = list(self._pending_block_txs)
            sub_roots = substate_digests(self.journal)
            epoch = self.journal.clock()
            proposed = build_checkpoint(
                height=height,
                previous_checkpoint_digest=prev_digest,
                block_transactions=block_txs,
                substate_roots=sub_roots,
                validator_set=self._validator_set,
                epoch=epoch,
                issued_at=epoch,
                covered_stream_position=len(self._all_txs),
                cumulative_events=self._all_txs,
                issuer=self.genesis.ledger.issuer,
                log_namespace=self.genesis.ledger.log_namespace,
                branch_id=self.genesis.ledger.branch_id,
            )
            threshold = int(self._validator_set["threshold"])
            validator_ids = sorted(self._validator_keypairs)[:threshold]
            votes = []
            for vid in validator_ids:
                kp = self._validator_keypairs[vid]
                key_rec = self._validator_key_by_id[vid]

                def _sign_fn(suite: str, data: bytes, *, _kp: KeyPair = kp) -> bytes:
                    return pq_sign(suite, _kp.secret_key, data)

                vote = create_validator_vote(
                    proposed.body,
                    validator_id=vid,
                    key_record=key_rec,
                    execution_domain_digest=self.genesis.ledger.execution_domain_digest,
                    sign_fn=_sign_fn,
                    signing_profile=self.signing_profile,
                )
                votes.append(vote)

            finalized = finalize_checkpoint(
                proposed,
                votes,
                validator_set=self._validator_set,
                key_records=self._validator_key_records,
                signing_profile=self.signing_profile,
                expected_execution_domain_digest=self.genesis.ledger.execution_domain_digest,
            )
            self._checkpoints.append(finalized)
            self._pending_block_txs.clear()

            # Tag previously unsealed transactions with this checkpoint seq & index their leaf digests.
            for idx, cp_seq in enumerate(self._tx_checkpoint_seq):
                if cp_seq is None:
                    self._tx_checkpoint_seq[idx] = height
                    leaf_d = digest_text(record_digest("ledger.transaction", self._all_txs[idx]))
                    self._leaf_index[leaf_d] = (height, idx)

            # Refresh checkpoint_digest on all account policy states so status stays anchored to head.
            for pstate in self._policy_states.values():
                pstate["checkpoint_digest"] = finalized.body_digest

            self._append_stream_event(
                event_type="checkpoint.finalized",
                checkpoint_seq=height,
                payload={"sequence": format_index(height), "body_digest": finalized.body_digest},
            )
            return finalized

    def advance_clock(self, hours: int) -> int:
        """Advance the logical ledger clock by ``hours`` 1-hour epochs via real ``CLOCK_ADVANCE`` ops."""
        with self._lock:
            for _ in range(hours):
                cur = self.journal.clock()
                nxt = cur + 1
                payload = validate(
                    "ledger.payload.clock_advance",
                    {
                        "schema": "wwaa-poc/ledger.payload.clock_advance/1",
                        "from_epoch": format_index(cur),
                        "to_epoch": format_index(nxt),
                    },
                )
                p_digest = digest_text(record_digest("ledger.payload.clock_advance", payload))
                tx_id = f"tx-clock-{nxt}"
                tx_header = {
                    "schema": "wwaa-poc/ledger.transaction/1",
                    "tx_id": tx_id,
                    "op": LedgerOp.CLOCK_ADVANCE.value,
                    "idem_key": f"clock-{nxt}",
                    "principal_id": self.genesis.ledger.issuer,
                    "payload_digest": p_digest,
                    "reversal_of": None,
                    "decision_ref": None,
                    "postings": [],
                }
                res = apply_ledger_op(self.journal, tx_header, payload)
                self._record_committed_tx(tx_header, res)
            return self.journal.clock()

    def _append_stream_event(
        self,
        *,
        event_type: str,
        tx_id: str | None = None,
        checkpoint_seq: int | None = None,
        payload: dict[str, Any] | None = None,
    ) -> None:
        seq = len(self._stream_events) + 1
        self._stream_events.append(
            LedgerStreamEvent(
                seq=format_index(seq),
                event_id=f"lev-{seq}",
                event_type=event_type,
                tx_id=tx_id,
                checkpoint_seq=None if checkpoint_seq is None else format_index(checkpoint_seq),
                recorded_epoch=format_index(self.journal.clock()),
                payload=dict(payload or {}),
            )
        )

    def _account_snapshot_for(self, account_id: str) -> AccountSnapshot:
        if account_id not in self._policy_states:
            raise LedgerProblemError.not_found(f"unknown account {account_id}")
        return AccountSnapshot(
            policy_state=copy.deepcopy(self._policy_states[account_id]),
            keyset=copy.deepcopy(self._keysets[account_id]),
            keys={k: copy.deepcopy(v) for k, v in self._keys[account_id].items()},
            stale=False,
        )

    def _verify_inbound_envelope(self, envelope: Mapping[str, Any]) -> tuple[str, int]:
        atts = envelope.get("att")
        sig = atts[0] if isinstance(atts, list) and atts else None
        ctx = sig.get("ctx") if isinstance(sig, Mapping) else None
        if not isinstance(ctx, Mapping) or "account_id" not in ctx:
            raise LedgerProblemError.from_reason(
                ReasonCode.EVIDENCE_SIGNATURE_INVALID, "envelope missing signed context account_id"
            )
        sender_id = str(ctx["account_id"])
        snap = self._account_snapshot_for(sender_id)
        now_epoch = self.journal.clock()
        res = verify_envelope(
            envelope,
            snapshot=snap,
            audience=self.genesis.ledger.issuer,
            ledger_epoch=now_epoch,
            nonce_store=self._nonce_store,
        )
        if res.decision is not Decision.ALLOW:
            reason = res.reasons[0] if res.reasons else ReasonCode.EVIDENCE_SIGNATURE_INVALID
            raise LedgerProblemError.from_reason(
                reason,
                f"ledger envelope verification failed: {[r.value for r in res.reasons]}",
                extra_reasons=res.reasons,
            )
        return sender_id, now_epoch

    def _proof_for_tx_index(self, tx_idx: int, checkpoint: FinalizedCheckpoint) -> MerkleProofView:
        leaves = [canonical_leaf_bytes(tx) for tx in self._all_txs[: parse_index(checkpoint.body["history_size"])]]
        proof = inclusion_proof(leaves, tx_idx)
        return MerkleProofView.model_validate(proof.to_dict())

    def _make_receipt(
        self,
        *,
        accepted_contract_digest: str,
        tx_digest: str,
        checkpoint: FinalizedCheckpoint | None,
    ) -> dict[str, Any]:
        finality = checkpoint.body_digest if checkpoint is not None else self._checkpoints[-1].body_digest
        return validate(
            "vouch.receipt",
            {
                "schema": "wwaa-poc/vouch.receipt/1",
                "accepted_contract_digest": accepted_contract_digest,
                "allocation_digest": tx_digest,
                "status": "ACCEPTED",
                "finality_basis": finality,
            },
        )

    def _resolve_bond_account(self, terms: Mapping[str, Any]) -> str:
        bond_ref = terms.get("bond_ref")
        if isinstance(bond_ref, str) and bond_ref in self._bond_by_terms_digest:
            return self._bond_by_terms_digest[bond_ref]
        if self._default_bond_account is not None:
            return self._default_bond_account
        raise LedgerProblemError.from_reason(ReasonCode.TERMS_NOT_PINNED, "no bond posted on ledger")

    # -- SequencerBackend methods ----------------------------------------------

    def get_healthz(self) -> SequencerHealthResponse:
        with self._lock:
            head = self._checkpoints[-1]
            return SequencerHealthResponse(
                status="ok",
                issuer=self.genesis.ledger.issuer,
                current_epoch=format_index(self.journal.clock()),
                latest_checkpoint_seq=head.body["sequence"],
                latest_checkpoint_digest=head.body_digest,
                validator_set_digest=head.body["validator_set_digest"],
                threshold=int(head.body["threshold"]),
            )

    def submit_ledger_op(
        self,
        body: LedgerOpRequest,
        *,
        idempotency_key: str,
    ) -> LedgerOpResponse:
        with self._lock:
            self.recorded_op_requests.append(
                (body.operation_id, str(body.envelope["type"]), int(body.wait_ms))
            )
            if self.fail_next_op_before_apply:
                self.fail_next_op_before_apply = False
                raise LedgerProblemError(
                    code="INDETERMINATE",
                    status=503,
                    title="Simulated Pre-Apply Failure",
                    detail="validator quorum not reached within wait limit",
                    operation_id=body.operation_id,
                    retryable=True,
                )
            account_scope, _ = extract_envelope_scope(body.envelope)
            req_digest = digest_text(digest(_STATUS_TAG, dumps(body.model_dump(mode="json"))))
            idem_key = (account_scope, idempotency_key)
            if idem_key in self._idempotency:
                prev_digest, prev_resp = self._idempotency[idem_key]
                if prev_digest != req_digest:
                    raise LedgerProblemError(
                        code="IDEMPOTENCY_KEY_REUSED",
                        status=409,
                        title="Idempotency Key Reused",
                        detail=f"idempotency key {idempotency_key} reused with a different body",
                    )
                replayed = dict(prev_resp)
                replayed["replayed"] = True
                return LedgerOpResponse.model_validate(replayed)

            op_scope_key = (account_scope, body.operation_id)
            if op_scope_key in self._operations_by_scope:
                existing = self._operations_by_scope[op_scope_key]
                return LedgerOpResponse(
                    operation_id=body.operation_id,
                    status=existing["status"],
                    reason_codes=list(existing["reason_codes"]),
                    tx_id=existing["tx_id"],
                    tx_digest=existing["tx_digest"],
                    receipt=existing["receipt"],
                    checkpoint_seq=existing["checkpoint_seq"],
                    checkpoint_digest=existing["checkpoint_digest"],
                    inclusion_proof=existing["inclusion_proof"],
                    replayed=True,
                )

            if self.inject_next_op_status == "REJECTED":
                self.inject_next_op_status = None
                reasons = list(self.inject_next_op_reasons) or [ReasonCode.BUDGET_EXCEEDED]
                self.inject_next_op_reasons = []
                self._record_operation(
                    account_scope,
                    body.operation_id,
                    {
                        "status": "REJECTED",
                        "stage": Stage.DENIED,
                        "reason_codes": reasons,
                        "tx_id": None,
                        "tx_digest": None,
                        "receipt": None,
                        "checkpoint_seq": None,
                        "checkpoint_digest": None,
                        "inclusion_proof": None,
                    },
                )
                resp = LedgerOpResponse(
                    operation_id=body.operation_id,
                    status="REJECTED",
                    reason_codes=reasons,
                    replayed=False,
                )
                self._idempotency[idem_key] = (req_digest, resp.model_dump(mode="json"))
                return resp

            force_accepted_only = False
            if self.inject_next_op_status == "ACCEPTED":
                self.inject_next_op_status = None
                force_accepted_only = True

            env_type = str(body.envelope["type"])
            payload = dict(body.envelope["payload"])
            env_digest = digest_text(record_digest("wwap.envelope", body.envelope))

            if env_type == "auth.mandate":
                resp = self._apply_mandate_registration(
                    operation_id=body.operation_id,
                    account_scope=account_scope,
                    envelope=body.envelope,
                    force_accepted_only=force_accepted_only,
                )
            elif env_type == "vouch.instruction" and not (body.envelope.get("att") or []) and body.evidence:
                # SERVICE-CONTRACTS.md §10c & Rulings 15/19: unsigned HOLD_SETTLE instruction
                # authorized by self-authenticating co-signed observation evidence (0 extra delegate sigs).
                cosigned_obj = self._extract_cosigned_evidence(body.evidence, operation_id=body.operation_id)
                resp = self._apply_cosigned_settlement(
                    operation_id=body.operation_id,
                    account_scope=account_scope,
                    sender_id=None,
                    cosigned=cosigned_obj,
                    env_digest=env_digest,
                    force_accepted_only=force_accepted_only,
                    instruction=payload,
                )
            elif env_type == "obs.statement" and len(body.envelope.get("att") or []) == 1:
                # Ruling 19 Guard (2): register a lone obs.statement body without recording its nonce.
                resp = self._register_lone_observation(
                    operation_id=body.operation_id,
                    account_scope=account_scope,
                    envelope=body.envelope,
                    force_accepted_only=force_accepted_only,
                )
            elif env_type == "obs.statement" and len(body.envelope.get("att") or []) == 2:
                # Self-authenticating co-signed observation (no third delegate signature).
                cosigned_obj = validate(
                    "obs.cosigned",
                    {
                        "schema": "wwaa-poc/obs.cosigned/1",
                        "statement": payload,
                        "att": list(body.envelope["att"]),
                    },
                )
                att_accounts = [str(s["ctx"]["account_id"]) for s in body.envelope["att"]]
                resp = self._apply_cosigned_settlement(
                    operation_id=body.operation_id,
                    account_scope=account_scope,
                    sender_id=att_accounts[0],
                    cosigned=cosigned_obj,
                    env_digest=env_digest,
                    force_accepted_only=force_accepted_only,
                )
            else:
                sender_id, _now_epoch = self._verify_inbound_envelope(body.envelope)
                if env_type == "terms":
                    resp = self._apply_terms_pay_hold(
                        operation_id=body.operation_id,
                        account_scope=account_scope,
                        sender_id=sender_id,
                        terms=payload,
                        env_digest=env_digest,
                        force_accepted_only=force_accepted_only,
                    )
                elif env_type == "obs.cosigned":
                    resp = self._apply_cosigned_settlement(
                        operation_id=body.operation_id,
                        account_scope=account_scope,
                        sender_id=sender_id,
                        cosigned=payload,
                        env_digest=env_digest,
                        force_accepted_only=force_accepted_only,
                    )
                elif env_type == "vouch.instruction":
                    resp = self._apply_vouch_instruction(
                        operation_id=body.operation_id,
                        account_scope=account_scope,
                        sender_id=sender_id,
                        instruction=payload,
                        env_digest=env_digest,
                        force_accepted_only=force_accepted_only,
                    )
                else:
                    raise LedgerProblemError.from_reason(
                        ReasonCode.ACTION_NOT_IN_MANDATE,
                        f"unsupported ledger envelope payload type {env_type}",
                        operation_id=body.operation_id,
                    )

            self._idempotency[idem_key] = (req_digest, resp.model_dump(mode="json"))
            if self.drop_next_op_after_apply:
                self.drop_next_op_after_apply = False
                raise LedgerProblemError(
                    code="INDETERMINATE",
                    status=503,
                    title="Simulated Drop After Apply",
                    detail="validator quorum not reached within wait limit",
                    operation_id=body.operation_id,
                    retryable=True,
                )
            if (
                self.simulated_quorum_ms is not None
                and body.await_finality
                and body.wait_ms < self.simulated_quorum_ms
            ):
                raise LedgerProblemError(
                    code="INDETERMINATE",
                    status=503,
                    title="Quorum Wait Limit Exceeded",
                    detail="validator quorum not reached within wait limit",
                    operation_id=body.operation_id,
                    retryable=True,
                )
            return resp

    def _record_operation(self, account_scope: str, operation_id: str, entry: dict[str, Any]) -> None:
        self._operations_by_scope[(account_scope, operation_id)] = entry
        self._operations[operation_id] = entry

    def _apply_mandate_registration(
        self,
        *,
        operation_id: str,
        account_scope: str,
        envelope: Mapping[str, Any],
        force_accepted_only: bool = False,
    ) -> LedgerOpResponse:
        """Verify and register a cold-root-signed ``auth.mandate`` (Amendment 4 / Ruling 18)."""
        atts = envelope.get("att")
        if not isinstance(atts, list) or len(atts) != 1:
            return self._rejected_op_response(
                operation_id, ReasonCode.MANDATE_ISSUER_NOT_COLD_ROOT, account_scope=account_scope
            )
        sig_block = atts[0]
        mandate_body = validate("auth.mandate", dict(envelope["payload"]))
        principal_id = str(mandate_body["principal_id"])
        if principal_id not in self._keysets:
            return self._rejected_op_response(
                operation_id, ReasonCode.PRINCIPAL_MISMATCH, account_scope=account_scope
            )
        cold_root_kid = str(self._keysets[principal_id]["cold_root_key_id"])
        cold_root_key = self._keys[principal_id].get(cold_root_kid)
        if cold_root_key is None:
            return self._rejected_op_response(
                operation_id, ReasonCode.KEY_NOT_IN_KEYSET, account_scope=account_scope
            )
        m_digest = digest_text(record_digest("auth.mandate", mandate_body))
        sig_reasons = verify_signature_block(
            sig_block,
            expected_purpose=SignPurpose.ROOT_MANDATE,
            expected_payload_digest=m_digest,
            expected_suite=SUITE_SLH_DSA_128S,
            key_record=cold_root_key,
            expected_key_id=cold_root_kid,
        )
        if sig_reasons:
            return self._rejected_op_response(operation_id, sig_reasons[0], account_scope=account_scope)
        self.registered_mandates[m_digest] = mandate_body
        cp: FinalizedCheckpoint | None = None
        status_str = "ACCEPTED"
        if not force_accepted_only:
            cp = self.seal_checkpoint()
            status_str = "FINAL"
        cp_seq = None if cp is None else cp.body["sequence"]
        cp_dig = None if cp is None else cp.body_digest
        self._record_operation(
            account_scope,
            operation_id,
            {
                "status": status_str,
                "stage": Stage.CONFIRMED if status_str == "FINAL" else Stage.DISPATCHED,
                "reason_codes": [],
                "tx_id": f"tx-mandate-{operation_id[:20]}",
                "tx_digest": m_digest,
                "receipt": None,
                "checkpoint_seq": cp_seq,
                "checkpoint_digest": cp_dig,
                "inclusion_proof": None,
            },
        )
        return LedgerOpResponse(
            operation_id=operation_id,
            status=status_str,
            reason_codes=[],
            tx_id=f"tx-mandate-{operation_id[:20]}",
            tx_digest=m_digest,
            checkpoint_seq=cp_seq,
            checkpoint_digest=cp_dig,
            replayed=False,
        )

    def _rejected_op_response(
        self,
        operation_id: str,
        reason: ReasonCode,
        *,
        account_scope: str = "unauthenticated",
    ) -> LedgerOpResponse:
        self._record_operation(
            account_scope,
            operation_id,
            {
                "status": "REJECTED",
                "stage": Stage.DENIED,
                "reason_codes": [reason],
                "tx_id": None,
                "tx_digest": None,
                "receipt": None,
                "checkpoint_seq": None,
                "checkpoint_digest": None,
                "inclusion_proof": None,
            },
        )
        return LedgerOpResponse(
            operation_id=operation_id,
            status="REJECTED",
            reason_codes=[reason],
            replayed=False,
        )

    def _apply_terms_pay_hold(
        self,
        *,
        operation_id: str,
        account_scope: str,
        sender_id: str,
        terms: dict[str, Any],
        env_digest: str,
        force_accepted_only: bool = False,
    ) -> LedgerOpResponse:
        term_cid = digest_text(record_digest("terms", terms))
        bond_acct = self._resolve_bond_account(terms)
        payee_id = bond_acct.split(":", 1)[1]
        self._pinned_terms[term_cid] = dict(terms)
        self._term_payers[term_cid] = sender_id
        self._term_payees[term_cid] = payee_id
        holds = list(terms.get("holds") or [])
        if not holds:
            raise LedgerProblemError.from_reason(
                ReasonCode.TERMS_NOT_PINNED, "terms record contains no holds", operation_id=operation_id
            )

        last_tx_id: str | None = None
        last_tx_idx: int | None = None
        last_tx_digest: str | None = None
        for idx, line in enumerate(holds):
            hold_id = str(line["hold_id"])
            lp = validate(
                "ledger.payload.hold_open",
                {
                    "schema": "wwaa-poc/ledger.payload.hold_open/1",
                    "hold_id": hold_id,
                    "payer_account": f"spendable:{sender_id}",
                    "hold_account": f"hold:{hold_id}",
                    "asset_id": terms["asset_id"],
                    "exponent": int(terms["exponent"]),
                    "amount": line["amount"],
                    "max_hold_epochs": line["max_hold_epochs"],
                    "term_cid": term_cid,
                    "dispatch_digest": env_digest,
                },
            )
            p_digest = digest_text(record_digest("ledger.payload.hold_open", lp))
            tx_id = f"tx-open-{operation_id[:20]}-{idx}"
            tx_header = {
                "schema": "wwaa-poc/ledger.transaction/1",
                "tx_id": tx_id,
                "op": LedgerOp.HOLD_OPEN.value,
                "idem_key": f"open-{operation_id[:20]}-{idx}",
                "principal_id": sender_id,
                "payload_digest": p_digest,
                "reversal_of": None,
                "decision_ref": env_digest,
                "postings": [],
            }
            try:
                res = apply_ledger_op(
                    self.journal,
                    tx_header,
                    lp,
                    supplement={
                        "bond_account": bond_acct,
                        "default_action": "release",
                        **{key: line[key] for key in ("claim_window_epochs",) if key in line},
                    },
                )
            except JournalError as exc:
                reason = exc.reason or ReasonCode.BUDGET_EXCEEDED
                if self.return_200_rejected:
                    return self._rejected_op_response(operation_id, reason, account_scope=account_scope)
                raise LedgerProblemError.from_reason(
                    reason,
                    str(exc),
                    operation_id=operation_id,
                ) from exc
            wire_tx = self._record_committed_tx(tx_header, res)
            last_tx_id = tx_id
            last_tx_idx = len(self._all_txs) - 1
            last_tx_digest = digest_text(record_digest("ledger.transaction", wire_tx))

        assert last_tx_id is not None and last_tx_idx is not None and last_tx_digest is not None
        cp: FinalizedCheckpoint | None = None
        proof: MerkleProofView | None = None
        status_str: str = "ACCEPTED"
        if not force_accepted_only:
            cp = self.seal_checkpoint()
            proof = self._proof_for_tx_index(last_tx_idx, cp)
            status_str = "FINAL"
        receipt = self._make_receipt(
            accepted_contract_digest=term_cid,
            tx_digest=last_tx_digest,
            checkpoint=cp,
        )
        cp_seq = None if cp is None else cp.body["sequence"]
        cp_dig = None if cp is None else cp.body_digest
        self._record_operation(
            account_scope,
            operation_id,
            {
                "status": status_str,
                "stage": Stage.CONFIRMED if status_str == "FINAL" else Stage.DISPATCHED,
                "reason_codes": [],
                "tx_id": last_tx_id,
                "tx_digest": last_tx_digest,
                "receipt": receipt,
                "checkpoint_seq": cp_seq,
                "checkpoint_digest": cp_dig,
                "inclusion_proof": proof,
            },
        )
        self._append_stream_event(
            event_type="hold.opened",
            tx_id=last_tx_id,
            checkpoint_seq=None if cp is None else parse_index(cp.body["sequence"]),
            payload={"operation_id": operation_id, "term_cid": term_cid},
        )
        return LedgerOpResponse(
            operation_id=operation_id,
            status=status_str,  # type: ignore[arg-type]
            reason_codes=[],
            tx_id=last_tx_id,
            tx_digest=last_tx_digest,
            receipt=receipt,
            checkpoint_seq=cp_seq,
            checkpoint_digest=cp_dig,
            inclusion_proof=proof,
            replayed=False,
        )

    def _extract_cosigned_evidence(
        self,
        evidence: list[Any],
        *,
        operation_id: str,
    ) -> dict[str, Any]:
        """Extract the validated ``obs.cosigned`` record from ``LedgerOpRequest.evidence``."""
        for item in evidence:
            if item.record_type == "obs.cosigned":
                return dict(item.body)
            if item.record_type == "wwap.envelope":
                env = item.body
                if env.get("type") == "obs.cosigned":
                    return dict(env["payload"])
                if env.get("type") == "obs.statement" and len(env.get("att") or []) >= 2:
                    return validate(
                        "obs.cosigned",
                        {
                            "schema": "wwaa-poc/obs.cosigned/1",
                            "statement": env["payload"],
                            "att": list(env["att"][:2]),
                        },
                    )
        raise LedgerProblemError.from_reason(
            ReasonCode.COSIGN_MISSING,
            "evidence list contains no co-signed observation record",
            operation_id=operation_id,
        )

    def _register_lone_observation(
        self,
        *,
        operation_id: str,
        account_scope: str,
        envelope: Mapping[str, Any],
        force_accepted_only: bool = False,
    ) -> LedgerOpResponse:
        """Register a lone ``obs.statement`` body WITHOUT recording its nonce (Ruling 19 Guard 2)."""
        atts = envelope.get("att") or []
        if len(atts) != 1:
            return self._rejected_op_response(
                operation_id, ReasonCode.EVIDENCE_SIGNATURE_INVALID, account_scope=account_scope
            )
        ctx = atts[0].get("ctx") or {}
        sender_id = str(ctx.get("account_id", ""))
        if sender_id not in self._policy_states:
            return self._rejected_op_response(
                operation_id, ReasonCode.PRINCIPAL_MISMATCH, account_scope=account_scope
            )
        snap = self._account_snapshot_for(sender_id)
        now_epoch = self.journal.clock()
        res = verify_envelope(
            envelope,
            snapshot=snap,
            audience=self.genesis.ledger.issuer,
            ledger_epoch=now_epoch,
            nonce_store=MemoryNonceStore(),  # Ruling 19 Guard (2): NEVER burn nonce on lone body!
        )
        if res.decision is not Decision.ALLOW:
            reason = res.reasons[0] if res.reasons else ReasonCode.EVIDENCE_SIGNATURE_INVALID
            return self._rejected_op_response(operation_id, reason, account_scope=account_scope)
        wf = self._writer_fences.get(sender_id)
        if wf is not None and ctx.get("validity_and_fence", {}).get("writer_fence") != wf:
            return self._rejected_op_response(
                operation_id, ReasonCode.WRITER_FENCED, account_scope=account_scope
            )
        stmt = dict(envelope["payload"])
        stmt_digest = digest_text(record_digest("obs.statement", stmt))
        self._registered_lone_observations.append(
            {"sender_id": sender_id, "statement_digest": stmt_digest, "statement": stmt}
        )
        head = self._checkpoints[-1]
        status_str = "ACCEPTED" if force_accepted_only else "FINAL"
        tx_id = f"tx-obs-lone-{stmt_digest[5:21]}"
        self._record_operation(
            account_scope,
            operation_id,
            {
                "status": status_str,
                "stage": Stage.CONFIRMED if status_str == "FINAL" else Stage.DISPATCHED,
                "reason_codes": [],
                "tx_id": tx_id,
                "tx_digest": stmt_digest,
                "receipt": None,
                "checkpoint_seq": head.body["sequence"],
                "checkpoint_digest": head.body_digest,
                "inclusion_proof": None,
            },
        )
        return LedgerOpResponse(
            operation_id=operation_id,
            status=status_str,  # type: ignore[arg-type]
            reason_codes=[],
            tx_id=tx_id,
            tx_digest=stmt_digest,
            checkpoint_seq=head.body["sequence"],
            checkpoint_digest=head.body_digest,
            replayed=False,
        )

    def _apply_cosigned_settlement(
        self,
        *,
        operation_id: str,
        account_scope: str,
        sender_id: str | None,
        cosigned: dict[str, Any],
        env_digest: str,
        force_accepted_only: bool = False,
        instruction: Mapping[str, Any] | None = None,
    ) -> LedgerOpResponse:
        """Mirror Ruling 19 ledger guards and idempotent evidence settlement."""
        sigs = list(cosigned.get("att") or cosigned.get("signatures") or [])
        if len(sigs) < 2:
            if self.return_200_rejected:
                return self._rejected_op_response(
                    operation_id, ReasonCode.COSIGN_MISSING, account_scope=account_scope
                )
            raise LedgerProblemError.from_reason(
                ReasonCode.COSIGN_MISSING,
                "co-signed observation requires two distinct signatures",
                operation_id=operation_id,
            )

        stmt = cosigned["statement"]
        term_cid = str(stmt["subject_ref"])
        slot = str(stmt["observation_slot"])

        # Ruling 19 Guard (1) BEFORE any nonce is recorded:
        # subject_ref must name pinned terms, slot must be declared in them, and the
        # two signers must be exactly the pinned payer and payee (plus writer fence check).
        pinned_terms = self._pinned_terms.get(term_cid)
        if pinned_terms is None:
            return self._rejected_op_response(
                operation_id, ReasonCode.TERMS_NOT_PINNED, account_scope=account_scope
            )
        declared_slots = tuple(pinned_terms.get("observation_slots") or ())
        if slot not in declared_slots:
            return self._rejected_op_response(
                operation_id, ReasonCode.COSIGN_MISSING, account_scope=account_scope
            )

        expected_payer = self._term_payers.get(term_cid)
        expected_payee = self._term_payees.get(term_cid)
        party_ids = [str(s["ctx"]["account_id"]) for s in sigs[:2]]
        if len(set(party_ids)) != 2 or set(party_ids) != {expected_payer, expected_payee}:
            return self._rejected_op_response(
                operation_id, ReasonCode.PRINCIPAL_MISMATCH, account_scope=account_scope
            )

        for sig_block in sigs[:2]:
            pid = str(sig_block["ctx"]["account_id"])
            wf = self._writer_fences.get(pid)
            block_wf = sig_block["ctx"].get("validity_and_fence", {}).get("writer_fence")
            if wf is not None and block_wf != wf:
                return self._rejected_op_response(
                    operation_id, ReasonCode.WRITER_FENCED, account_scope=account_scope
                )

        merged_keys: dict[str, dict[str, Any]] = {}
        expected_kids: list[str] = []
        for pid in party_ids:
            if pid not in self._keys:
                raise LedgerProblemError.not_found(f"unknown account {pid}")
            merged_keys.update(self._keys[pid])
            expected_kids.append(str(self._keysets[pid]["delegate_key_ids"][0]))

        stmt_digest = digest_text(record_digest("obs.statement", stmt))
        cosigned_digest = digest_text(record_digest("obs.cosigned", cosigned))
        pair_key = (stmt_digest, frozenset(party_ids))
        already_registered = pair_key in self._registered_cosigned_pairs

        # Ruling 19 ("The pair is evidence, not a ticket"): if already registered for the same
        # statement digest and same two parties, still verify signatures & epoch window against
        # a fresh nonce store and accept idempotently instead of raising NONCE_REPLAY.
        res_v = verify_cosigned(
            cosigned,
            slot=slot,
            expected_key_ids=(expected_kids[0], expected_kids[1]),
            keys=merged_keys,
            ledger_epoch=self.journal.clock(),
            verifier_id=self.genesis.ledger_issuer(),
            nonce_store=MemoryNonceStore() if already_registered else self._cosign_nonce_store,
            declared_slots=declared_slots,
        )
        if not res_v.ok:
            reason = res_v.reason_code or ReasonCode.COSIGN_MISSING
            if self.return_200_rejected:
                return self._rejected_op_response(operation_id, reason, account_scope=account_scope)
            raise LedgerProblemError.from_reason(
                reason,
                f"co-signed observation verification failed: {res_v.reason_code}",
                operation_id=operation_id,
            )

        if not already_registered:
            self._registered_cosigned_pairs[pair_key] = {
                "cosigned_digest": cosigned_digest,
                "slot": slot,
                "term_cid": term_cid,
            }

        target_hold_id: str | None = None
        if instruction is not None:
            if instruction.get("op") != "HOLD_SETTLE":
                return self._rejected_op_response(
                    operation_id, ReasonCode.ACTION_NOT_IN_MANDATE, account_scope=account_scope
                )
            target_hold_id = str(instruction["hold_id"])
            if target_hold_id in {h["hold_id"] for h in pinned_terms.get("holds") or []}:
                # Idempotent re-submission for the exact same registered evidence pair.
                prior = self._settled_by_evidence.get((target_hold_id, stmt_digest))
                if prior is not None:
                    self._record_operation(account_scope, operation_id, dict(prior))
                    return LedgerOpResponse(
                        operation_id=operation_id,
                        status=prior["status"],
                        reason_codes=[],
                        tx_id=prior["tx_id"],
                        tx_digest=prior["tx_digest"],
                        receipt=prior["receipt"],
                        checkpoint_seq=prior["checkpoint_seq"],
                        checkpoint_digest=prior["checkpoint_digest"],
                        inclusion_proof=prior["inclusion_proof"],
                        replayed=True,
                    )

        open_holds = [h for h in self.journal.holds() if h.term_cid == term_cid and h.status == "open"]
        if not open_holds:
            # Check if any hold for term_cid was already settled by this exact statement digest.
            for (hid, sd), prior in self._settled_by_evidence.items():
                if sd == stmt_digest and (target_hold_id is None or hid == target_hold_id):
                    self._record_operation(account_scope, operation_id, dict(prior))
                    return LedgerOpResponse(
                        operation_id=operation_id,
                        status=prior["status"],
                        reason_codes=[],
                        tx_id=prior["tx_id"],
                        tx_digest=prior["tx_digest"],
                        receipt=prior["receipt"],
                        checkpoint_seq=prior["checkpoint_seq"],
                        checkpoint_digest=prior["checkpoint_digest"],
                        inclusion_proof=prior["inclusion_proof"],
                        replayed=True,
                    )
            if self.return_200_rejected:
                return self._rejected_op_response(
                    operation_id, ReasonCode.TERMS_NOT_PINNED, account_scope=account_scope
                )
            raise LedgerProblemError.from_reason(
                ReasonCode.TERMS_NOT_PINNED,
                f"no open hold for term_cid {term_cid}",
                operation_id=operation_id,
            )

        if target_hold_id is not None:
            primary = next((h for h in open_holds if h.hold_id == target_hold_id), None)
            if primary is None:
                return self._rejected_op_response(
                    operation_id, ReasonCode.TERMS_NOT_PINNED, account_scope=account_scope
                )
            if str(instruction["amount"]) != format_amount(primary.principal):  # type: ignore[index]
                return self._rejected_op_response(
                    operation_id, ReasonCode.UNTYPED_PROPOSAL, account_scope=account_scope
                )
        else:
            # Select the primary hold (prefer "primary" in hold_id, else first open).
            primary = next((h for h in open_holds if "primary" in h.hold_id), open_holds[0])

        payee_id = expected_payee or sender_id or party_ids[0]
        lp = validate(
            "ledger.payload.hold_settle",
            {
                "schema": "wwaa-poc/ledger.payload.hold_settle/1",
                "hold_id": primary.hold_id,
                "hold_account": primary.hold_account,
                "payee_account": f"spendable:{payee_id}",
                "asset_id": primary.asset_id,
                "exponent": 6,
                "amount": format_amount(primary.principal),
                "basis_digest": cosigned_digest,
            },
        )
        p_digest = digest_text(record_digest("ledger.payload.hold_settle", lp))
        # Ruling 19: derive the settle operation id in the ledger's own namespace.
        ledger_settle_id = f"ledger-settle-{primary.hold_id}-{stmt_digest[5:21]}"
        tx_id = f"tx-{ledger_settle_id}"
        tx_header = {
            "schema": "wwaa-poc/ledger.transaction/1",
            "tx_id": tx_id,
            "op": LedgerOp.HOLD_SETTLE.value,
            "idem_key": ledger_settle_id,
            "principal_id": payee_id,
            "payload_digest": p_digest,
            "reversal_of": None,
            "decision_ref": env_digest,
            "postings": [],
        }
        try:
            res = apply_ledger_op(self.journal, tx_header, lp, supplement={})
        except JournalError as exc:
            reason = exc.reason or ReasonCode.EFFECT_UNKNOWN
            if self.return_200_rejected:
                return self._rejected_op_response(operation_id, reason, account_scope=account_scope)
            raise LedgerProblemError.from_reason(reason, str(exc), operation_id=operation_id) from exc
        wire_tx = self._record_committed_tx(tx_header, res)
        tx_idx = len(self._all_txs) - 1
        tx_digest = digest_text(record_digest("ledger.transaction", wire_tx))

        cp: FinalizedCheckpoint | None = None
        proof: MerkleProofView | None = None
        status_str: str = "ACCEPTED"
        if not self.defer_settle_checkpoint and not force_accepted_only:
            cp = self.seal_checkpoint()
            proof = self._proof_for_tx_index(tx_idx, cp)
            status_str = "FINAL"

        receipt = self._make_receipt(
            accepted_contract_digest=term_cid,
            tx_digest=tx_digest,
            checkpoint=cp,
        )
        cp_seq = None if cp is None else cp.body["sequence"]
        cp_dig = None if cp is None else cp.body_digest
        op_entry = {
            "status": status_str,
            "stage": Stage.CONFIRMED,
            "reason_codes": [],
            "tx_id": tx_id,
            "tx_digest": tx_digest,
            "receipt": receipt,
            "checkpoint_seq": cp_seq,
            "checkpoint_digest": cp_dig,
            "inclusion_proof": proof,
        }
        self._record_operation(account_scope, operation_id, op_entry)
        self._settled_by_evidence[(primary.hold_id, stmt_digest)] = dict(op_entry)
        self._append_stream_event(
            event_type="hold.settled",
            tx_id=tx_id,
            checkpoint_seq=None if cp is None else parse_index(cp.body["sequence"]),
            payload={"operation_id": operation_id, "hold_id": primary.hold_id, "term_cid": term_cid},
        )
        return LedgerOpResponse(
            operation_id=operation_id,
            status=status_str,  # type: ignore[arg-type]
            reason_codes=[],
            tx_id=tx_id,
            tx_digest=tx_digest,
            receipt=receipt,
            checkpoint_seq=cp_seq,
            checkpoint_digest=cp_dig,
            inclusion_proof=proof,
            replayed=False,
        )

    def _apply_vouch_instruction(
        self,
        *,
        operation_id: str,
        account_scope: str,
        sender_id: str,
        instruction: dict[str, Any],
        env_digest: str,
        force_accepted_only: bool = False,
    ) -> LedgerOpResponse:
        op_name = str(instruction["op"])
        hold_id = str(instruction["hold_id"])
        hold_row = self.journal.hold(hold_id)
        if hold_row is None or hold_row.status != "open":
            if self.return_200_rejected:
                return self._rejected_op_response(
                    operation_id, ReasonCode.TERMS_NOT_PINNED, account_scope=account_scope
                )
            raise LedgerProblemError.from_reason(
                ReasonCode.TERMS_NOT_PINNED,
                f"open hold {hold_id} not found",
                operation_id=operation_id,
            )

        if op_name == "HOLD_SETTLE":
            payee_id = self._term_payees.get(hold_row.term_cid) or sender_id
            lp = validate(
                "ledger.payload.hold_settle",
                {
                    "schema": "wwaa-poc/ledger.payload.hold_settle/1",
                    "hold_id": hold_id,
                    "hold_account": hold_row.hold_account,
                    "payee_account": f"spendable:{payee_id}",
                    "asset_id": hold_row.asset_id,
                    "exponent": int(instruction["exponent"]),
                    "amount": format_amount(hold_row.principal),
                    "basis_digest": instruction["basis_digest"],
                },
            )
            p_digest = digest_text(record_digest("ledger.payload.hold_settle", lp))
            tx_id = f"tx-settle-{operation_id[:20]}"
            tx_header = {
                "schema": "wwaa-poc/ledger.transaction/1",
                "tx_id": tx_id,
                "op": LedgerOp.HOLD_SETTLE.value,
                "idem_key": f"settle-{operation_id[:20]}",
                "principal_id": sender_id,
                "payload_digest": p_digest,
                "reversal_of": None,
                "decision_ref": env_digest,
                "postings": [],
            }
            try:
                res = apply_ledger_op(self.journal, tx_header, lp, supplement={})
            except JournalError as exc:
                raise LedgerProblemError.from_reason(
                    exc.reason or ReasonCode.EFFECT_UNKNOWN, str(exc), operation_id=operation_id
                ) from exc
            wire_tx = self._record_committed_tx(tx_header, res)
            tx_idx = len(self._all_txs) - 1
            tx_digest = digest_text(record_digest("ledger.transaction", wire_tx))
            cp: FinalizedCheckpoint | None = None
            proof: MerkleProofView | None = None
            status_str: str = "ACCEPTED"
            if not self.defer_settle_checkpoint and not force_accepted_only:
                cp = self.seal_checkpoint()
                proof = self._proof_for_tx_index(tx_idx, cp)
                status_str = "FINAL"
            receipt = self._make_receipt(
                accepted_contract_digest=hold_row.term_cid,
                tx_digest=tx_digest,
                checkpoint=cp,
            )
            cp_seq = None if cp is None else cp.body["sequence"]
            cp_dig = None if cp is None else cp.body_digest
            self._record_operation(
                account_scope,
                operation_id,
                {
                    "status": status_str,
                    "stage": Stage.CONFIRMED,
                    "reason_codes": [],
                    "tx_id": tx_id,
                    "tx_digest": tx_digest,
                    "receipt": receipt,
                    "checkpoint_seq": cp_seq,
                    "checkpoint_digest": cp_dig,
                    "inclusion_proof": proof,
                },
            )
            self._append_stream_event(
                event_type="hold.settled",
                tx_id=tx_id,
                checkpoint_seq=None if cp is None else parse_index(cp.body["sequence"]),
                payload={"operation_id": operation_id, "hold_id": hold_id, "term_cid": hold_row.term_cid},
            )
            return LedgerOpResponse(
                operation_id=operation_id,
                status=status_str,  # type: ignore[arg-type]
                reason_codes=[],
                tx_id=tx_id,
                tx_digest=tx_digest,
                receipt=receipt,
                checkpoint_seq=cp_seq,
                checkpoint_digest=cp_dig,
                inclusion_proof=proof,
                replayed=False,
            )

        if op_name == "HOLD_RELEASE":
            # Compute exact live return amount using wwaa_core.vouch.holds.release.
            h_obj = Hold(
                principal=hold_row.principal,
                account=Account(hold_row.booked, hold_row.ref_epoch),
                carry=hold_row.carry,
                reference=hold_row.reference,
                lien=Account(hold_row.lien_booked, hold_row.lien_ref),
                opened_epoch=hold_row.opened_epoch,
                limit_epoch=hold_row.limit_epoch,
                funded_epoch=hold_row.funded_epoch,
                default=hold_row.default_action,
                frozen_slice=hold_row.frozen_slice,
                status=hold_row.status,
            )
            rel_res = vouch_release(h_obj, self.journal.clock())
            lp = validate(
                "ledger.payload.hold_release",
                {
                    "schema": "wwaa-poc/ledger.payload.hold_release/1",
                    "hold_id": hold_id,
                    "hold_account": hold_row.hold_account,
                    "payer_account": hold_row.payer_account,
                    "asset_id": hold_row.asset_id,
                    "exponent": int(instruction["exponent"]),
                    "amount": format_amount(rel_res.payer_amount),
                    "basis_digest": instruction["basis_digest"],
                },
            )
            p_digest = digest_text(record_digest("ledger.payload.hold_release", lp))
            tx_id = f"tx-release-{operation_id[:20]}"
            tx_header = {
                "schema": "wwaa-poc/ledger.transaction/1",
                "tx_id": tx_id,
                "op": LedgerOp.HOLD_RELEASE.value,
                "idem_key": f"release-{operation_id[:20]}",
                "principal_id": sender_id,
                "payload_digest": p_digest,
                "reversal_of": None,
                "decision_ref": env_digest,
                "postings": [],
            }
            try:
                res = apply_ledger_op(self.journal, tx_header, lp)
            except JournalError as exc:
                raise LedgerProblemError.from_reason(
                    exc.reason or ReasonCode.EFFECT_UNKNOWN, str(exc), operation_id=operation_id
                ) from exc
            wire_tx = self._record_committed_tx(tx_header, res)
            tx_idx = len(self._all_txs) - 1
            tx_digest = digest_text(record_digest("ledger.transaction", wire_tx))
            cp_rel: FinalizedCheckpoint | None = None
            proof_rel: MerkleProofView | None = None
            rel_status: str = "ACCEPTED"
            if not force_accepted_only:
                cp_rel = self.seal_checkpoint()
                proof_rel = self._proof_for_tx_index(tx_idx, cp_rel)
                rel_status = "FINAL"
            receipt = self._make_receipt(
                accepted_contract_digest=hold_row.term_cid,
                tx_digest=tx_digest,
                checkpoint=cp_rel,
            )
            cp_rel_seq = None if cp_rel is None else cp_rel.body["sequence"]
            cp_rel_dig = None if cp_rel is None else cp_rel.body_digest
            self._record_operation(
                account_scope,
                operation_id,
                {
                    "status": rel_status,
                    "stage": Stage.CONFIRMED if rel_status == "FINAL" else Stage.DISPATCHED,
                    "reason_codes": [],
                    "tx_id": tx_id,
                    "tx_digest": tx_digest,
                    "receipt": receipt,
                    "checkpoint_seq": cp_rel_seq,
                    "checkpoint_digest": cp_rel_dig,
                    "inclusion_proof": proof_rel,
                },
            )
            self._append_stream_event(
                event_type="hold.released",
                tx_id=tx_id,
                checkpoint_seq=None if cp_rel is None else parse_index(cp_rel.body["sequence"]),
                payload={"operation_id": operation_id, "hold_id": hold_id, "term_cid": hold_row.term_cid},
            )
            return LedgerOpResponse(
                operation_id=operation_id,
                status=rel_status,  # type: ignore[arg-type]
                reason_codes=[],
                tx_id=tx_id,
                tx_digest=tx_digest,
                receipt=receipt,
                checkpoint_seq=cp_rel_seq,
                checkpoint_digest=cp_rel_dig,
                inclusion_proof=proof_rel,
                replayed=False,
            )

        raise LedgerProblemError.from_reason(
            ReasonCode.ACTION_NOT_IN_MANDATE,
            f"unsupported vouch.instruction op {op_name}",
            operation_id=operation_id,
        )

    def submit_policy_update(
        self,
        body: PolicyUpdateRequest,
        *,
        idempotency_key: str,
    ) -> PolicyUpdateResponse:
        with self._lock:
            self.recorded_policy_requests.append((str(body.record_type), int(body.wait_ms)))
            if self.fail_next_policy_update:
                self.fail_next_policy_update = False
                raise LedgerProblemError(
                    code="VERIFICATION_UNAVAILABLE",
                    status=503,
                    title="Simulated Policy Update Failure",
                    detail="ledger temporarily unavailable during policy update",
                    retryable=True,
                )
            acct_id = str(body.body["account_id"])
            if acct_id not in self._policy_states:
                raise LedgerProblemError.not_found(f"account {acct_id} not found")
            current_state = self._policy_states[acct_id]
            current_epoch = parse_index(current_state["policy_epoch"])
            expected_epoch = parse_index(body.body["expected_policy_epoch"])
            new_epoch = parse_index(body.body["policy_epoch"])

            # Verify cold-root signature against attested cold-root key.
            cold_kid = self._keysets[acct_id]["cold_root_key_id"]
            cold_key = self._keys[acct_id][cold_kid]
            rec_digest = digest_text(record_digest(body.record_type, body.body))
            sig_reasons = verify_signature_block(
                body.signature,
                expected_purpose=SignPurpose.POLICY_UPDATE,
                expected_payload_digest=rec_digest,
                expected_suite=SUITE_SLH_DSA_128S,
                key_record=cold_key,
                expected_key_id=cold_kid,
            )
            if sig_reasons:
                raise LedgerProblemError.from_reason(
                    ReasonCode.POLICY_UPDATE_NOT_COLD_ROOT,
                    f"cold-root signature check failed: {[r.value for r in sig_reasons]}",
                    extra_reasons=sig_reasons,
                )

            if expected_epoch != current_epoch or new_epoch != current_epoch + 1:
                raise LedgerProblemError.from_reason(
                    ReasonCode.POLICY_EPOCH_CAS_CONFLICT,
                    f"expected epoch {expected_epoch} != current epoch {current_epoch}",
                )

            if body.record_type == "auth.policy_update":
                # As strict as the real ledger: a new epoch comes with a keyset of its own.
                if (
                    body.new_keyset is None
                    or body.new_keyset["policy_epoch"] != body.body["policy_epoch"]
                    or digest_text(record_digest("keyset", body.new_keyset)) != body.body["keyset_commitment"]
                ):
                    raise LedgerProblemError.from_reason(
                        ReasonCode.KEY_NOT_IN_KEYSET, "new_keyset is missing or is not the one of this update"
                    )
                self._delegate_bindings[acct_id] = _labels_after_key_change(
                    self._delegate_bindings.get(acct_id, {}), self._keysets[acct_id], body.new_keyset
                )
                self._keysets[acct_id] = copy.deepcopy(body.new_keyset)
            if body.new_keys:
                self._keys[acct_id].update({k: copy.deepcopy(v) for k, v in body.new_keys.items()})
            self._keysets[acct_id]["policy_epoch"] = format_index(new_epoch)
            new_kset_commit = body.body.get("keyset_commitment") or digest_text(
                record_digest("keyset", self._keysets[acct_id])
            )
            if "writer_fence" in body.body:
                self._writer_fences[acct_id] = body.body["writer_fence"]

            cp = self.seal_checkpoint()
            new_state = validate(
                "account.policy_state",
                {
                    "schema": "wwaa-poc/account.policy_state/1",
                    "account_id": acct_id,
                    "policy_epoch": format_index(new_epoch),
                    "keyset_commitment": new_kset_commit,
                    "active_policy_root": body.body.get("active_policy_root", current_state["active_policy_root"]),
                    "predecessor_update_digest": body.body["predecessor_update_digest"],
                    "checkpoint_digest": cp.body_digest,
                    "update_digest": rec_digest,
                },
            )
            self._policy_states[acct_id] = new_state
            self._policy_records[acct_id] = {
                "schema": "wwaa-poc/wwap.envelope/1",
                "v": 1,
                "type": body.record_type,
                "payload": copy.deepcopy(body.body),
                "att": [copy.deepcopy(body.signature)],
            }
            self._append_stream_event(
                event_type="policy.updated",
                checkpoint_seq=parse_index(cp.body["sequence"]),
                payload={"account_id": acct_id, "policy_epoch": format_index(new_epoch)},
            )
            resp = PolicyUpdateResponse(
                account_id=acct_id,
                policy_epoch=format_index(new_epoch),
                status="FINAL",
                reason_codes=[],
                policy_state=copy.deepcopy(new_state),
                unresolved_effects_digest=None,
                checkpoint_seq=cp.body["sequence"],
                checkpoint_digest=cp.body_digest,
            )
            if self.drop_next_policy_update_after_apply:
                self.drop_next_policy_update_after_apply = False
                raise LedgerProblemError(
                    code="INDETERMINATE",
                    status=503,
                    title="Simulated Policy Update Timeout After Apply",
                    detail="validator quorum not reached within wait limit",
                    retryable=True,
                )
            if (
                self.simulated_quorum_ms is not None
                and body.await_finality
                and body.wait_ms < self.simulated_quorum_ms
            ):
                raise LedgerProblemError(
                    code="INDETERMINATE",
                    status=503,
                    title="Quorum Wait Limit Exceeded",
                    detail="validator quorum not reached within wait limit",
                    retryable=True,
                )
            return resp

    @staticmethod
    def _op_row_to_status(operation_id: str, row: dict[str, Any]) -> LedgerOperationStatusResponse:
        return LedgerOperationStatusResponse(
            operation_id=operation_id,
            original_operation_id=operation_id,
            status=row["status"],
            stage=row["stage"],
            reason_codes=list(row["reason_codes"]),
            tx_id=row["tx_id"],
            receipt=row["receipt"],
            checkpoint_seq=row["checkpoint_seq"],
            checkpoint_digest=row["checkpoint_digest"],
            inclusion_proof=row["inclusion_proof"],
        )

    def get_ledger_operation(
        self,
        operation_id: str,
        *,
        account_id: str | None = None,
    ) -> LedgerOperationStatusResponse:
        """Mirror ``SequencerService.get_ledger_operation`` per-account scoping (Ruling 21 T2/T9)."""
        with self._lock:
            self.recorded_get_op_calls.append((operation_id, account_id))
            if operation_id in self.status_read_override:
                ov_status, ov_reasons = self.status_read_override[operation_id]
                ov_stage = (
                    Stage.CONFIRMED
                    if ov_status == "FINAL"
                    else (Stage.DENIED if ov_status == "REJECTED" else Stage.UNKNOWN)
                )
                return LedgerOperationStatusResponse(
                    operation_id=operation_id,
                    original_operation_id=operation_id,
                    status=ov_status,  # type: ignore[arg-type]
                    stage=ov_stage,
                    reason_codes=list(ov_reasons),
                )
            if account_id is not None:
                row = self._operations_by_scope.get((f"acct:{account_id}", operation_id))
                if row is None:
                    raise LedgerProblemError.not_found(
                        f"operation {operation_id!r} not found for account {account_id!r}"
                    )
                return self._op_row_to_status(operation_id, row)

            matches = [
                (scope, row)
                for (scope, oid), row in self._operations_by_scope.items()
                if oid == operation_id
            ]
            distinct_scopes = {scope for scope, _ in matches}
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
            if len(matches) == 1:
                return self._op_row_to_status(operation_id, matches[0][1])
            raise LedgerProblemError.not_found(f"operation {operation_id!r} not found")

    def get_account_status(self, account_id: str) -> AccountStatusResponse:
        with self._lock:
            if account_id not in self._policy_states:
                raise LedgerProblemError.not_found(f"account {account_id} not found")
            head = self._checkpoints[0] if self.checkpoint_fault == "regress_seq" else self._checkpoints[-1]
            cp_digest = (
                "s512:" + ("ff" * 64) if self.checkpoint_fault == "wrong_digest" else head.body_digest
            )
            exec_domain = (
                "s512:" + ("ee" * 64)
                if self.checkpoint_fault == "wrong_domain"
                else self.genesis.ledger.execution_domain_digest
            )
            return AccountStatusResponse(
                account_id=account_id,
                policy_state=copy.deepcopy(self._policy_states[account_id]),
                keyset=copy.deepcopy(self._keysets[account_id]),
                keys={k: copy.deepcopy(v) for k, v in self._keys[account_id].items()},
                delegate_bindings={
                    k: list(v) for k, v in self._delegate_bindings.get(account_id, {}).items()
                },
                active_writer_fence=self._writer_fences.get(account_id),
                active_update=copy.deepcopy(self._policy_records.get(account_id)),
                observed_epoch=format_index(self.journal.clock()),
                max_status_age=format_index(_MAX_STATUS_AGE),
                checkpoint_seq=head.body["sequence"],
                checkpoint_digest=cp_digest,
                execution_domain_digest=exec_domain,
                validator_set_digest=head.body["validator_set_digest"],
            )

    def get_latest_checkpoint(self) -> FinalizedCheckpointView:
        with self._lock:
            head = self._checkpoints[0] if self.checkpoint_fault == "regress_seq" else self._checkpoints[-1]
            raw = head.to_dict()
            if self.checkpoint_fault == "bad_sig" and raw.get("signatures"):
                for vote in raw["signatures"]:
                    vote["signature"]["sig"] = vote["signature"]["sig"][::-1]
            return FinalizedCheckpointView.model_validate(raw)

    def get_checkpoint(self, seq: str) -> FinalizedCheckpointView:
        with self._lock:
            idx = parse_index(seq)
            if idx >= len(self._checkpoints):
                raise LedgerProblemError.not_found(f"checkpoint {seq} not found")
            return FinalizedCheckpointView.model_validate(self._checkpoints[idx].to_dict())

    def get_inclusion_proof(self, leaf_digest: str) -> InclusionProofResponse:
        with self._lock:
            entry = self._leaf_index.get(leaf_digest)
            if entry is None:
                raise LedgerProblemError.not_found(f"leaf {leaf_digest} not found")
            cp_seq, tx_idx = entry
            cp = self._checkpoints[cp_seq]
            return InclusionProofResponse(
                leaf_digest=leaf_digest,
                checkpoint_seq=cp.body["sequence"],
                checkpoint_digest=cp.body_digest,
                history_root=cp.body["history_root"],
                proof=self._proof_for_tx_index(tx_idx, cp),
            )

    def get_ledger_account(self, account_id: str) -> LedgerAccountResponse:
        with self._lock:
            now_epoch = self.journal.clock()
            head = self._checkpoints[-1]
            rows: list[LedgerAccountRow] = []
            # Collect spendable, bond_free, bond_frozen, hold, and lien accounts belonging to account_id.
            owner_holds = {
                h.hold_id
                for h in self.journal.holds()
                if h.payer_account == f"spendable:{account_id}"
            }
            payee_holds = {
                h.hold_id
                for h in self.journal.holds()
                if h.bond_account == f"bond_free:{account_id}"
            }
            for acc in self.journal.accounts():
                include = (
                    acc.account_ref in {
                        f"spendable:{account_id}",
                        f"bond_free:{account_id}",
                        f"bond_frozen:{account_id}",
                    }
                    or (acc.kind == "hold" and acc.account_ref.split(":", 1)[1] in owner_holds)
                    or (acc.kind == "lien" and acc.account_ref.split(":", 1)[1] in payee_holds)
                )
                if not include:
                    continue
                live = (
                    acc.booked
                    if acc.kind in {"commons", "issuer", "suspense"}
                    else value_at(Account(acc.booked, acc.ref_epoch), now_epoch)
                )
                rows.append(
                    LedgerAccountRow(
                        account_ref=acc.account_ref,
                        kind=acc.kind,  # type: ignore[arg-type]
                        asset_id=acc.asset_id,
                        exponent=acc.exponent,
                        booked=format_amount(acc.booked),
                        ref_epoch=format_index(acc.ref_epoch),
                        live=format_amount(live),
                    )
                )
            # Match the sequencer: no rows and not a genesis account is authoritative 404.
            if not rows and account_id not in self.genesis.accounts:
                raise LedgerProblemError.not_found(f"ledger account {account_id!r} not found")
            return LedgerAccountResponse(
                account_id=account_id,
                current_epoch=format_index(now_epoch),
                checkpoint_seq=head.body["sequence"],
                accounts=rows,
            )

    def get_ledger_hold(self, hold_id: str) -> LedgerHoldResponse:
        with self._lock:
            row = self.journal.hold(hold_id)
            if row is None:
                raise LedgerProblemError.not_found(f"hold {hold_id} not found")
            now_epoch = self.journal.clock()
            if row.status == "open":
                state = "FROZEN" if row.frozen_slice else "OPEN"
            else:
                state = CLOSED_LEDGER_HOLD_STATES[row.status]
            live = (
                0
                if row.booked == 0
                else value_at(Account(row.booked, row.ref_epoch), now_epoch)
            )
            slices: list[LedgerFrozenSlice] = []
            if row.frozen_slice > 0 and row.slice_id is not None:
                slices.append(
                    LedgerFrozenSlice(
                        slice_id=row.slice_id,
                        hold_id=row.hold_id,
                        asset_id=row.asset_id,
                        amount=format_amount(row.frozen_slice),
                    )
                )
            return LedgerHoldResponse(
                hold_id=row.hold_id,
                term_cid=row.term_cid,
                payer_account=row.payer_account,
                hold_account=row.hold_account,
                asset_id=row.asset_id,
                exponent=6,
                principal_amount=format_amount(row.principal),
                carry_amount=format_amount(row.carry),
                locked_amount=format_amount(row.principal + row.carry),
                booked=format_amount(row.booked),
                ref_epoch=format_index(row.ref_epoch),
                live_amount=format_amount(live),
                state=state,  # type: ignore[arg-type]
                max_hold_epochs=format_index(row.limit_epoch - row.opened_epoch),
                frozen_slices=slices,
                bond_lien_released=None if row.bond_lien_released is None else format_amount(row.bond_lien_released),
                open_claims=open_claims_wire(row.open_claims),  # type: ignore[arg-type]
            )

    def get_ledger_journal(
        self,
        *,
        after_seq: str | None = None,
        limit: int = 50,
        op: LedgerOp | None = None,
    ) -> LedgerJournalPageResponse:
        with self._lock:
            start = 0 if after_seq is None else parse_index(after_seq)
            entries: list[JournalEntryView] = []
            for idx, wire_tx in enumerate(self._all_txs, start=1):
                if idx <= start:
                    continue
                if op is not None and wire_tx["op"] != op.value:
                    continue
                cp_seq = self._tx_checkpoint_seq[idx - 1]
                paid = self.journal.paid_to_payer(wire_tx["tx_id"])
                entries.append(
                    JournalEntryView(
                        seq=format_index(idx),
                        checkpoint_seq=None if cp_seq is None else format_index(cp_seq),
                        recorded_epoch=format_index(self._tx_recorded_epoch[idx - 1]),
                        transaction=copy.deepcopy(wire_tx),
                        payer_amount=None if paid is None else format_amount(paid),
                    )
                )
            has_more = len(entries) > limit
            page = entries[:limit]
            next_after = page[-1].seq if page and has_more else None
            # Verify double-entry sum-zero across every transaction in the journal.
            sum_zero_ok = all(
                sum(parse_amount(p["amount"]) for p in tx["postings"] if p["direction"] == "DEBIT")
                == sum(parse_amount(p["amount"]) for p in tx["postings"] if p["direction"] == "CREDIT")
                for tx in self._all_txs
            )
            return LedgerJournalPageResponse(
                entries=page,
                next_after_seq=next_after,
                has_more=has_more,
                sum_zero_verified=sum_zero_ok,
            )

    def get_ledger_stream(
        self,
        *,
        cursor: str | None = None,
        wait_ms: int = 0,
        limit: int = 50,
    ) -> LedgerStreamResponse:
        with self._lock:
            after = int(cursor) if cursor and cursor.isdigit() else 0
            filtered = [ev for ev in self._stream_events if parse_index(ev.seq) > after]
            has_more = len(filtered) > limit
            page = filtered[:limit]
            next_cursor = page[-1].seq if page else str(after)
            return LedgerStreamResponse(events=page, next_cursor=next_cursor, has_more=has_more)

    def close(self) -> None:
        self.journal.close()

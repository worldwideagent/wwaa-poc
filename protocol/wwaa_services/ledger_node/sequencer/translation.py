"""Deterministic envelope verification, operation translation, and replica state.

Shared between the keyless sequencer and the three validators so every replica
executes the exact same deterministic state transition and arrives at identical
sub-state digests (``wwaa_ledger.state.substate_digests``) and checkpoint roots.

Honesty note:
- This module implements a local, permissioned chain operated by one operator
  on one machine. The public WWAA v5.3 draft defines no native blockchain
  (p. 71) and labels checkpoints "issuer finality is not blockchain finality"
  (p. 464).
- Envelope verification uses ``wwaa_core.wwap.verify_envelope`` against
  block-attested account snapshots (spec p. 576; review U-09), never reading
  policy epochs or keys from inbound envelopes.
- Co-signed observations use ``wwaa_core.wwap.verify_cosigned`` (spec p. 497).
- Documented PoC shims (listed under CHANGE REQUESTS):
  1. ``BOND_POST`` claimant shim: ``deploy/seed/seed.v1.json`` sets
     ``bond.terms.claimant = "commons:reserve"``, while
     ``wwaa_ledger.handlers.bond.apply_post`` requires a ``spendable:`` ref.
     Exempt claimant refs are mapped deterministically to
     ``spendable:<ref-with-hyphens>``.
  2. Hold ``default_action`` shim: ``terms.holds[]`` has no ``default_action``
     field; lines whose ``release_rule_digest`` equals
     ``DEFAULT_SETTLE_RULE_DIGEST`` default to ``"settle"``, others to
     ``"release"``.
  3. Initial policy epoch 1 shim: ``Genesis`` starts accounts at policy epoch
     1, while ``wwaa_ledger.handlers.policy`` defaults missing rows to 0.
     Genesis block 0 seeds epoch 0 -> 1 rows; the first post-genesis update
     (1 -> 2) accepts ``predecessor_update_digest`` equal to either ``None``
     or the genesis update digest.
  4. Co-signed observation submission shim: ``vouch.instruction`` carries only
     ``basis_digest``, so callers submit ``obs.cosigned`` as an envelope on
     ``/ledger/v1/ops`` first; the sequencer verifies both signatures and
     attaches that envelope to the consuming ``HOLD_SETTLE`` block so every
     validator re-verifies it independently.

This module never imports ``wwaa_core.crypto_pq.secret``.
"""

from __future__ import annotations

import copy
import sqlite3
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from wwaa_core.canonical import (
    CanonicalError,
    dumps,
    format_amount,
    format_index,
    parse_amount,
    parse_hex,
    parse_index,
)
from wwaa_core.crypto_pq import SIG_SUITES
from wwaa_core.crypto_pq.public import verify as pq_verify
from wwaa_core.demurrage_q64 import Account
from wwaa_core.dst import digest, digest_text, parse_digest_text
from wwaa_core.errors import Decision, ReasonCode
from wwaa_core.types import SchemaError, record_digest, validate
from wwaa_core.types.signing import SignPurpose
from wwaa_core.vouch.holds import Hold, refund_on_breach
from wwaa_core.vouch.holds import release as vouch_release
from wwaa_core.wwap import AccountSnapshot, NonceStore, verify_cosigned, verify_envelope
from wwaa_ledger.apply import ApplyResult
from wwaa_ledger.checkpoint import canonical_leaf_bytes
from wwaa_ledger.evidence import verify_equivocation_evidence
from wwaa_ledger.journal import Journal, JournalError
from wwaa_ledger.sql import SCHEMA_SQL
from wwaa_ledger.sql.effects import HoldDraft
from wwaa_ledger.txtypes import PAYLOAD_TYPE, LedgerOp, is_account_ref, is_exempt

from wwaa_services.bootstrap.genesis import Genesis
from wwaa_services.ledger_node.contract import ValidatorProposalRequest

# Well-known release_rule_digest marker selecting default_action="settle" on HOLD_OPEN.
DEFAULT_SETTLE_RULE_DIGEST: str = digest_text(digest("wwaa-poc/v1/terms", b"default:settle"))
DEFAULT_RELEASE_RULE_DIGEST: str = digest_text(digest("wwaa-poc/v1/terms", b"default:release"))


class TranslationRejected(Exception):
    """Deterministic domain or verification refusal with a frozen ``ReasonCode``."""

    def __init__(self, reason: ReasonCode, detail: str) -> None:
        self.reason = reason
        self.detail = detail
        super().__init__(detail)


@dataclass(frozen=True, slots=True)
class PlannedTx:
    """One journal transaction ready for ``wwaa_ledger.apply``."""

    tx_header: dict[str, Any]
    payload: dict[str, Any]
    supplement: dict[str, Any] | None = None


@dataclass(frozen=True, slots=True)
class PinnedTermsRecord:
    """Terms record pinned by a payer's ``terms`` envelope."""

    term_cid: str
    payer_id: str
    payee_id: str
    bond_account: str
    terms: dict[str, Any]
    hold_ids: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "term_cid": self.term_cid,
            "payer_id": self.payer_id,
            "payee_id": self.payee_id,
            "bond_account": self.bond_account,
            "terms": copy.deepcopy(self.terms),
            "hold_ids": list(self.hold_ids),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> PinnedTermsRecord:
        return cls(
            term_cid=str(data["term_cid"]),
            payer_id=str(data["payer_id"]),
            payee_id=str(data["payee_id"]),
            bond_account=str(data["bond_account"]),
            terms=copy.deepcopy(dict(data["terms"])),
            hold_ids=tuple(str(h) for h in data["hold_ids"]),
        )


@dataclass(frozen=True, slots=True)
class VerifiedObservationRecord:
    """Verified co-signed observation bound to two block-attested accounts."""

    cosigned_digest: str
    statement_digest: str
    slot: str
    kind: str
    account_ids: tuple[str, str]
    signer_key_ids: tuple[str, str]
    envelope: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "cosigned_digest": self.cosigned_digest,
            "statement_digest": self.statement_digest,
            "slot": self.slot,
            "kind": self.kind,
            "account_ids": list(self.account_ids),
            "signer_key_ids": list(self.signer_key_ids),
            "envelope": copy.deepcopy(self.envelope),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> VerifiedObservationRecord:
        a0, a1 = data["account_ids"]
        k0, k1 = data["signer_key_ids"]
        return cls(
            cosigned_digest=str(data["cosigned_digest"]),
            statement_digest=str(data["statement_digest"]),
            slot=str(data["slot"]),
            kind=str(data["kind"]),
            account_ids=(str(a0), str(a1)),
            signer_key_ids=(str(k0), str(k1)),
            envelope=copy.deepcopy(dict(data["envelope"])),
        )


class _SetNonceStore:
    """``NonceStore`` view backed by a mutable set on ``ReplicaMetadata``."""

    def __init__(self, target: set[tuple[str, str]]) -> None:
        self._target = target

    def seen(self, signer_key_id: str, nonce: str) -> bool:
        return (signer_key_id, nonce) in self._target

    def remember(self, signer_key_id: str, nonce: str) -> bool:
        pair = (signer_key_id, nonce)
        if pair in self._target:
            return False
        self._target.add(pair)
        return True


@dataclass
class ReplicaMetadata:
    """Cloneable deterministic metadata tracked alongside one SQLite ``Journal``.

    Both the sequencer and each validator maintain this structure from genesis
    through every finalised block, and clone it onto staged replicas during
    block proposal and validation.
    """

    account_policy_states: dict[str, dict[str, Any]] = field(default_factory=dict)
    account_keysets: dict[str, dict[str, Any]] = field(default_factory=dict)
    account_keys: dict[str, dict[str, dict[str, Any]]] = field(default_factory=dict)
    delegate_bindings: dict[str, dict[str, list[str]]] = field(default_factory=dict)
    writer_fences: dict[str, str | None] = field(default_factory=dict)
    last_external_update: dict[str, str | None] = field(default_factory=dict)
    genesis_update_digests: dict[str, str] = field(default_factory=dict)
    pinned_terms: dict[str, PinnedTermsRecord] = field(default_factory=dict)
    hold_terms: dict[str, str] = field(default_factory=dict)
    verified_observations: dict[str, VerifiedObservationRecord] = field(default_factory=dict)
    royalty_policies: dict[str, dict[str, Any]] = field(default_factory=dict)
    use_receipts: dict[str, dict[str, Any]] = field(default_factory=dict)
    used_utilization_events: set[str] = field(default_factory=set)
    nonces: set[tuple[str, str]] = field(default_factory=set)
    history_leaves_hex: list[str] = field(default_factory=list)

    @classmethod
    def from_genesis(cls, genesis: Genesis) -> ReplicaMetadata:
        """Initialise account policy states, keysets, keys, and bindings from ``genesis``."""
        meta = cls()
        for acct_id, acct in sorted(genesis.accounts.items()):
            if acct.policy_state is None or acct.keyset is None:
                continue
            meta.account_policy_states[acct_id] = dict(acct.policy_state)
            meta.account_keysets[acct_id] = dict(acct.keyset)
            meta.account_keys[acct_id] = genesis.all_keys_for_account(acct_id)
            meta.writer_fences[acct_id] = None
            meta.last_external_update[acct_id] = None

            bindings: dict[str, list[str]] = {}
            primary_delegate = next(
                (entry for entry in acct.delegate_keys if entry.source == "runtime"),
                None,
            )
            if primary_delegate is not None:
                if acct.runtime_id is not None:
                    bindings[acct.runtime_id] = [primary_delegate.key_id]
                    bindings[f"delegate-{acct.runtime_id}"] = [primary_delegate.key_id]
                if acct.node_id is not None:
                    bindings[acct.node_id] = [primary_delegate.key_id]
            for entry in acct.delegate_keys:
                if entry.source == "extra_delegate" and entry.label is not None:
                    bindings[entry.label] = [entry.key_id]
            meta.delegate_bindings[acct_id] = bindings
        return meta

    def clone(self) -> ReplicaMetadata:
        """Deep copy for staged execution without mutating finalised state."""
        return ReplicaMetadata(
            account_policy_states=copy.deepcopy(self.account_policy_states),
            account_keysets=copy.deepcopy(self.account_keysets),
            account_keys=copy.deepcopy(self.account_keys),
            delegate_bindings=copy.deepcopy(self.delegate_bindings),
            writer_fences=dict(self.writer_fences),
            last_external_update=dict(self.last_external_update),
            genesis_update_digests=dict(self.genesis_update_digests),
            pinned_terms=dict(self.pinned_terms),
            hold_terms=dict(self.hold_terms),
            verified_observations=dict(self.verified_observations),
            royalty_policies=copy.deepcopy(self.royalty_policies),
            use_receipts=copy.deepcopy(self.use_receipts),
            used_utilization_events=set(self.used_utilization_events),
            nonces=set(self.nonces),
            history_leaves_hex=list(self.history_leaves_hex),
        )

    def nonce_store(self) -> NonceStore:
        return _SetNonceStore(self.nonces)

    def envelope_snapshot(self, account_id: str, *, stale: bool = False) -> AccountSnapshot | None:
        ps = self.account_policy_states.get(account_id)
        ks = self.account_keysets.get(account_id)
        keys = self.account_keys.get(account_id)
        if ps is None or ks is None or keys is None:
            return None
        return AccountSnapshot(
            policy_state=copy.deepcopy(ps),
            keyset=copy.deepcopy(ks),
            keys=copy.deepcopy(keys),
            stale=stale,
        )

    def history_leaves(self) -> list[bytes]:
        return [bytes.fromhex(h) for h in self.history_leaves_hex]

    def append_history_leaf(self, wire_tx: Mapping[str, Any]) -> int:
        leaf = canonical_leaf_bytes(wire_tx)
        idx = len(self.history_leaves_hex)
        self.history_leaves_hex.append(leaf.hex())
        return idx

    def to_dict(self) -> dict[str, Any]:
        return {
            "account_policy_states": copy.deepcopy(self.account_policy_states),
            "account_keysets": copy.deepcopy(self.account_keysets),
            "account_keys": copy.deepcopy(self.account_keys),
            "delegate_bindings": copy.deepcopy(self.delegate_bindings),
            "writer_fences": dict(self.writer_fences),
            "last_external_update": dict(self.last_external_update),
            "genesis_update_digests": dict(self.genesis_update_digests),
            "pinned_terms": {k: v.to_dict() for k, v in self.pinned_terms.items()},
            "hold_terms": dict(self.hold_terms),
            "verified_observations": {
                k: v.to_dict() for k, v in self.verified_observations.items()
            },
            "royalty_policies": copy.deepcopy(self.royalty_policies),
            "use_receipts": copy.deepcopy(self.use_receipts),
            "used_utilization_events": sorted(self.used_utilization_events),
            "nonces": sorted([kid, nonce] for kid, nonce in self.nonces),
            "history_leaves_hex": list(self.history_leaves_hex),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ReplicaMetadata:
        return cls(
            account_policy_states=copy.deepcopy(dict(data["account_policy_states"])),
            account_keysets=copy.deepcopy(dict(data["account_keysets"])),
            account_keys=copy.deepcopy(dict(data["account_keys"])),
            delegate_bindings=copy.deepcopy(dict(data["delegate_bindings"])),
            writer_fences=dict(data["writer_fences"]),
            last_external_update=dict(data["last_external_update"]),
            genesis_update_digests=dict(data["genesis_update_digests"]),
            pinned_terms={
                k: PinnedTermsRecord.from_dict(v) for k, v in data["pinned_terms"].items()
            },
            hold_terms=dict(data["hold_terms"]),
            verified_observations={
                k: VerifiedObservationRecord.from_dict(v)
                for k, v in data["verified_observations"].items()
            },
            royalty_policies=copy.deepcopy(dict(data["royalty_policies"])),
            use_receipts=copy.deepcopy(dict(data["use_receipts"])),
            used_utilization_events=set(data["used_utilization_events"]),
            nonces={(str(pair[0]), str(pair[1])) for pair in data["nonces"]},
            history_leaves_hex=[str(h) for h in data["history_leaves_hex"]],
        )


def open_threadsafe_journal(path: str | Path = ":memory:") -> Journal:
    """Open a ``Journal`` with ``check_same_thread=False`` for mutex-guarded service threads."""
    connection = sqlite3.connect(str(path), isolation_level=None, check_same_thread=False)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    connection.executescript(SCHEMA_SQL)
    return Journal(connection)


def clone_journal_in_memory(source: Journal) -> Journal:
    """Create a fast, isolated in-memory clone of ``source`` via SQLite backup."""
    staged = open_threadsafe_journal(":memory:")
    source.connection.backup(staged.connection)
    return staged


def derive_line_id(prefix: str, suffix: str) -> str:
    """Derive a deterministic, valid ``ID_PATTERN`` identifier for a sub-operation."""
    raw = f"{prefix}:{suffix}".lower()
    cleaned = "".join(ch if ch.isalnum() or ch in "._:-" else "-" for ch in raw)
    if not cleaned or not cleaned[0].isalnum():
        cleaned = "x" + cleaned
    if len(cleaned) <= 128:
        return cleaned
    tag = digest("wwaa-poc/v1/ledger.transaction", raw.encode("utf-8"))[:16].hex()
    return f"{cleaned[:95]}:{tag}"


def build_wire_tx(tx_header: Mapping[str, Any], result: ApplyResult) -> dict[str, Any]:
    """Build a validated ``ledger.transaction`` wire record from header + ``ApplyResult``."""
    return validate(
        "ledger.transaction",
        {
            "schema": "wwaa-poc/ledger.transaction/1",
            "tx_id": tx_header["tx_id"],
            "op": tx_header["op"],
            "idem_key": tx_header["idem_key"],
            "principal_id": tx_header["principal_id"],
            "payload_digest": tx_header["payload_digest"],
            "reversal_of": tx_header.get("reversal_of"),
            "decision_ref": tx_header.get("decision_ref"),
            "postings": [dict(p) for p in result.postings],
        },
    )


def _shim_bond_claimant(raw_claimant: str) -> str:
    """Map ``bond.terms.claimant`` to a ``spendable:`` ref accepted by ``wwaa_ledger``.

    PoC shim (CHANGE REQUEST): ``seed.v1.json`` uses ``commons:reserve``, whereas
    ``wwaa_ledger.handlers.bond.apply_post`` requires ``kind_of(claimant) == 'spendable'``.
    """
    if raw_claimant.startswith("spendable:"):
        return raw_claimant
    if is_exempt(raw_claimant):
        return f"spendable:{raw_claimant.replace(':', '-')}"
    if is_account_ref(raw_claimant):
        return f"spendable:{raw_claimant.split(':', 1)[1]}"
    return f"spendable:{raw_claimant}"


def genesis_operations(genesis: Genesis, meta: ReplicaMetadata) -> list[PlannedTx]:
    """Build the deterministic height-zero transaction list from ``genesis``.

    Applies ``genesis.initial_ledger_ops`` (``ISSUE_FIXTURE`` then ``BOND_POST``)
    followed by deterministic ``0 -> initial_policy_epoch`` ``POLICY_UPDATE``
    rows so ``wwaa_ledger.handlers.policy`` matches genesis policy epoch 1.
    """
    planned: list[PlannedTx] = []
    for idx, init_op in enumerate(genesis.initial_ledger_ops):
        payload = init_op.payload
        tx_id = derive_line_id("genesis", f"{idx}-{init_op.idem_key}")
        supplement: dict[str, Any] | None = None
        if init_op.op is LedgerOp.BOND_POST:
            terms_digest = str(payload["bond_terms_digest"])
            bond_terms = genesis.initial_bond_terms.get(terms_digest)
            if bond_terms is None:
                raise TranslationRejected(
                    ReasonCode.TERMS_NOT_PINNED,
                    f"genesis bond terms missing for {terms_digest}",
                )
            supplement = {
                "claimant_account": _shim_bond_claimant(str(bond_terms["claimant"])),
                "loss_unit": str(bond_terms["base_amount"]),
                "cap_amount": str(bond_terms["cap_amount"]),
                "response_window_epochs": str(bond_terms["response_window_epochs"]),
            }
        planned.append(
            PlannedTx(
                tx_header={
                    "schema": "wwaa-poc/ledger.transaction/1",
                    "tx_id": tx_id,
                    "op": init_op.op.value,
                    "idem_key": init_op.idem_key,
                    "principal_id": init_op.principal_id,
                    "payload_digest": init_op.payload_digest,
                    "reversal_of": None,
                    "decision_ref": None,
                    "postings": [],
                },
                payload=payload,
                supplement=supplement,
            )
        )

    # Seed policy_state rows for accounts starting at policy_epoch >= 1.
    for acct_id in sorted(genesis.accounts):
        acct = genesis.accounts[acct_id]
        if acct.policy_state is None or acct.policy_epoch is None or acct.policy_epoch < 1:
            continue
        if acct.policy_epoch != 1:
            raise TranslationRejected(
                ReasonCode.POLICY_EPOCH_CAS_CONFLICT,
                f"genesis initial policy epoch must be 1, got {acct.policy_epoch}",
            )
        gen_update = validate(
            "auth.policy_update",
            {
                "schema": "wwaa-poc/auth.policy_update/1",
                "account_id": acct_id,
                "expected_policy_epoch": "0",
                "policy_epoch": "1",
                "active_policy_root": acct.active_policy_root,
                "predecessor_update_digest": None,
                "keyset_commitment": acct.keyset_commitment,
            },
        )
        upd_digest = digest_text(record_digest("auth.policy_update", gen_update))
        meta.genesis_update_digests[acct_id] = upd_digest
        payload = validate(
            PAYLOAD_TYPE[LedgerOp.POLICY_UPDATE],
            {
                "schema": f"wwaa-poc/{PAYLOAD_TYPE[LedgerOp.POLICY_UPDATE]}/1",
                "policy_update_digest": upd_digest,
            },
        )
        p_digest = digest_text(record_digest(PAYLOAD_TYPE[LedgerOp.POLICY_UPDATE], payload))
        planned.append(
            PlannedTx(
                tx_header={
                    "schema": "wwaa-poc/ledger.transaction/1",
                    "tx_id": derive_line_id("genesis-policy", acct_id),
                    "op": LedgerOp.POLICY_UPDATE.value,
                    "idem_key": derive_line_id("genesis-policy", acct_id),
                    "principal_id": acct_id,
                    "payload_digest": p_digest,
                    "reversal_of": None,
                    "decision_ref": None,
                    "postings": [],
                },
                payload=payload,
                supplement={
                    "policy_update": gen_update,
                    "checkpoint_digest": genesis.ledger.genesis_checkpoint_digest,
                },
            )
        )
    return planned


def plan_clock_advance(
    journal: Journal,
    *,
    hours: int,
    idempotency_key: str,
    principal_id: str = "ledger-sequencer",
) -> list[PlannedTx]:
    """Plan ``hours`` sequential ``CLOCK_ADVANCE`` transactions for one block (ruling 9)."""
    if type(hours) is not int or hours < 1:
        raise TranslationRejected(ReasonCode.UNTYPED_PROPOSAL, "hours must be a positive integer")
    base_epoch = journal.clock()
    planned: list[PlannedTx] = []
    for step in range(hours):
        src = base_epoch + step
        dst = src + 1
        payload = validate(
            PAYLOAD_TYPE[LedgerOp.CLOCK_ADVANCE],
            {
                "schema": f"wwaa-poc/{PAYLOAD_TYPE[LedgerOp.CLOCK_ADVANCE]}/1",
                "from_epoch": format_index(src),
                "to_epoch": format_index(dst),
            },
        )
        p_digest = digest_text(record_digest(PAYLOAD_TYPE[LedgerOp.CLOCK_ADVANCE], payload))
        tx_id = derive_line_id(f"clock-{idempotency_key}", f"{src}-{dst}")
        planned.append(
            PlannedTx(
                tx_header={
                    "schema": "wwaa-poc/ledger.transaction/1",
                    "tx_id": tx_id,
                    "op": LedgerOp.CLOCK_ADVANCE.value,
                    "idem_key": tx_id,
                    "principal_id": principal_id,
                    "payload_digest": p_digest,
                    "reversal_of": None,
                    "decision_ref": None,
                    "postings": [],
                },
                payload=payload,
                supplement=None,
            )
        )
    return planned


def _as_vouch_hold(row: HoldDraft) -> Hold:
    return Hold(
        principal=row.principal,
        account=Account(row.booked, row.ref_epoch),
        carry=row.carry,
        lien=Account(row.lien_booked, row.lien_ref),
        opened_epoch=row.opened_epoch,
        limit_epoch=row.limit_epoch,
        default=row.default_action,
        frozen_slice=row.frozen_slice,
        status=row.status,
    )


def _reason_from_border(reason_str: str | None) -> ReasonCode:
    if reason_str is None:
        return ReasonCode.EVIDENCE_SIGNATURE_INVALID
    try:
        return ReasonCode(reason_str)
    except ValueError:
        return ReasonCode.EVIDENCE_SIGNATURE_INVALID


def _verify_inbound_wwap_envelope(
    envelope: Mapping[str, Any],
    *,
    genesis: Genesis,
    journal: Journal,
    meta: ReplicaMetadata,
) -> tuple[dict[str, Any], dict[str, Any], str]:
    """Verify one inbound ``wwap.envelope`` against block-attested state."""
    try:
        validated_env = validate("wwap.envelope", dict(envelope))
    except (SchemaError, CanonicalError, ValueError) as exc:
        raise TranslationRejected(ReasonCode.UNTYPED_PROPOSAL, str(exc)) from exc

    att = validated_env["att"]
    if len(att) != 1:
        raise TranslationRejected(
            ReasonCode.EVIDENCE_SIGNATURE_INVALID,
            "ledger operation envelope must carry exactly one signature block",
        )
    ctx = att[0]["ctx"]
    account_id = str(ctx["account_id"])
    if ctx["execution_domain_digest"] != genesis.ledger.execution_domain_digest:
        raise TranslationRejected(
            ReasonCode.EVIDENCE_SIGNATURE_INVALID,
            "envelope execution_domain_digest does not match genesis",
        )
    snapshot = meta.envelope_snapshot(account_id)
    if snapshot is None:
        raise TranslationRejected(
            ReasonCode.PRINCIPAL_MISMATCH,
            f"unknown or unattested account {account_id!r}",
        )
    active_fence = meta.writer_fences.get(account_id)
    if active_fence is not None and ctx["validity_and_fence"]["writer_fence"] != active_fence:
        raise TranslationRejected(
            ReasonCode.WRITER_FENCED,
            "envelope writer_fence does not match active writer fence",
        )

    border = verify_envelope(
        validated_env,
        snapshot=snapshot,
        audience=genesis.ledger.issuer,
        ledger_epoch=journal.clock(),
        nonce_store=meta.nonce_store(),
    )
    if border.decision is not Decision.ALLOW or border.envelope is None:
        raise TranslationRejected(
            _reason_from_border(border.reason_code),
            f"envelope rejected by border check: {border.reason_code}",
        )
    return border.envelope, ctx, account_id


def _verify_cosigned_observation(
    payload: Mapping[str, Any],
    carrier_envelope: Mapping[str, Any],
    *,
    genesis: Genesis,
    meta: ReplicaMetadata,
    check_audience: str | None = None,
    ledger_epoch: int | None = None,
    check_nonces: bool = False,
) -> VerifiedObservationRecord:
    """Verify both signatures on ``obs.cosigned`` strictly against block-attested keys."""
    try:
        cosigned = validate("obs.cosigned", dict(payload))
    except (SchemaError, CanonicalError, ValueError) as exc:
        raise TranslationRejected(ReasonCode.UNTYPED_PROPOSAL, str(exc)) from exc

    blocks = cosigned["att"]
    if len(blocks) != 2:
        raise TranslationRejected(
            ReasonCode.COSIGN_MISSING,
            "co-signed observation must carry exactly two signature blocks",
        )

    statement = cosigned["statement"]
    obs_slot = str(statement.get("observation_slot") or statement["kind"])
    kind_slot = str(statement["kind"])

    signer_accounts: list[str] = []
    signer_keys: list[str] = []
    attested_keys: dict[str, dict[str, Any]] = {}

    for block in blocks:
        ctx = block["ctx"]
        acct_id = str(ctx["account_id"])
        kid = str(block["key_id"])
        if ctx["execution_domain_digest"] != genesis.ledger.execution_domain_digest:
            raise TranslationRejected(
                ReasonCode.EVIDENCE_SIGNATURE_INVALID,
                "co-signature execution_domain_digest mismatch",
            )
        if check_audience is not None and ctx["audience"] != check_audience:
            raise TranslationRejected(
                ReasonCode.RECIPIENT_NOT_ALLOWED,
                "co-signature audience mismatch",
            )
        if ledger_epoch is not None:
            win = ctx["validity_and_fence"]
            if ledger_epoch < parse_index(win["not_before"]):
                raise TranslationRejected(ReasonCode.NOT_YET_VALID, "co-signature not yet valid")
            if ledger_epoch > parse_index(win["expires_at"]):
                raise TranslationRejected(ReasonCode.VALIDITY_EXPIRED, "co-signature expired")
        ks = meta.account_keysets.get(acct_id)
        ps = meta.account_policy_states.get(acct_id)
        acct_keys = meta.account_keys.get(acct_id)
        if ks is None or ps is None or acct_keys is None:
            raise TranslationRejected(
                ReasonCode.PRINCIPAL_MISMATCH,
                f"co-signer account {acct_id!r} is not enrolled",
            )
        if parse_index(ctx["policy_epoch"]) != parse_index(ps["policy_epoch"]):
            raise TranslationRejected(
                ReasonCode.POLICY_EPOCH_SUPERSEDED,
                f"co-signer {acct_id!r} signed under stale policy epoch",
            )
        if kid not in ks["delegate_key_ids"] or kid not in acct_keys:
            raise TranslationRejected(
                ReasonCode.KEY_NOT_IN_KEYSET,
                f"co-signer key {kid} not enrolled in {acct_id!r} keyset",
            )
        signer_accounts.append(acct_id)
        signer_keys.append(kid)
        attested_keys[kid] = dict(acct_keys[kid])

    if signer_keys[0] == signer_keys[1]:
        raise TranslationRejected(ReasonCode.COSIGN_SAME_KEY, "co-signers must use distinct keys")
    if signer_accounts[0] == signer_accounts[1]:
        raise TranslationRejected(
            ReasonCode.COSIGN_SAME_KEY,
            "co-signers must be two distinct accounts",
        )

    # Call wwaa_core.wwap.verify_cosigned; while WWAP adopts amendment 1
    # (observation_slot vs kind), pass kind_slot when they differ, and still
    # enforce obs_slot against pinned terms' observation_slots.
    report = verify_cosigned(
        cosigned,
        slot=kind_slot,
        expected_key_ids=(signer_keys[0], signer_keys[1]),
        keys=attested_keys,
    )
    if not report.ok:
        raise TranslationRejected(
            _reason_from_border(report.reason_code),
            f"co-signed observation verification failed: {report.reason_code}",
        )

    if check_nonces:
        nstore = meta.nonce_store()
        for block in blocks:
            if not nstore.remember(str(block["key_id"]), str(block["ctx"]["nonce"])):
                raise TranslationRejected(ReasonCode.NONCE_REPLAY, "co-signature nonce replayed")

    cosigned_digest = digest_text(record_digest("obs.cosigned", cosigned))
    statement_digest = digest_text(record_digest("obs.statement", statement))
    return VerifiedObservationRecord(
        cosigned_digest=cosigned_digest,
        statement_digest=statement_digest,
        slot=obs_slot,
        kind=kind_slot,
        account_ids=(signer_accounts[0], signer_accounts[1]),
        signer_key_ids=(signer_keys[0], signer_keys[1]),
        envelope=copy.deepcopy(dict(carrier_envelope)),
    )


def _resolve_bond_for_terms(
    journal: Journal, terms: Mapping[str, Any]
) -> tuple[str, str]:
    """Resolve ``(bond_account, payee_account_id)`` from ``terms['bond_ref']``."""
    bond_ref = terms.get("bond_ref")
    if not isinstance(bond_ref, str):
        raise TranslationRejected(
            ReasonCode.TERMS_NOT_PINNED,
            "terms.bond_ref is required to bind obligor bond cover",
        )
    for bond in journal.bonds():
        if bond.terms_digest == bond_ref:
            payee_id = bond.bond_account.split(":", 1)[1]
            return bond.bond_account, payee_id
    raise TranslationRejected(
        ReasonCode.TERMS_NOT_PINNED,
        f"no posted bond matches terms.bond_ref {bond_ref}",
    )


def _build_royalty_weights(policy: Mapping[str, Any]) -> list[dict[str, Any]]:
    """Convert frozen ``royalty_policy`` basis points into ``HOLD_SETTLE`` supplement weights."""
    pool_id = str(policy["pool_account_id"])
    pool_children = [
        {
            "beneficiary": _account_ref_for_beneficiary(str(row["payee_account_id"])),
            "weight": int(row["basis_points"]),
        }
        for row in policy["pool_split"]
    ]
    weights: list[dict[str, Any]] = []
    for row in policy["fee_split"]:
        pid = str(row["payee_account_id"])
        entry: dict[str, Any] = {
            "beneficiary": _account_ref_for_beneficiary(pid),
            "weight": int(row["basis_points"]),
        }
        if pid == pool_id:
            entry["children"] = pool_children
        weights.append(entry)
    return weights


def _account_ref_for_beneficiary(account_id: str) -> str:
    if is_account_ref(account_id):
        return account_id
    return f"spendable:{account_id}"


@dataclass(frozen=True, slots=True)
class EnvelopePlan:
    """Result of verifying and translating one inbound ``wwap.envelope``."""

    transactions: tuple[PlannedTx, ...]
    extra_envelopes: tuple[dict[str, Any], ...] = ()
    term_cid: str | None = None
    hold_ids: tuple[str, ...] = ()


def verify_and_plan_envelope(
    envelope: Mapping[str, Any],
    *,
    operation_id: str,
    idempotency_key: str,
    genesis: Genesis,
    journal: Journal,
    meta: ReplicaMetadata,
) -> EnvelopePlan:
    """Verify one signed ``wwap.envelope`` and plan its ledger transactions.

    Mutates ``meta`` (e.g. nonces, pinned terms, verified observations) on
    success; callers must run this on a cloned ``ReplicaMetadata`` until a
    block reaches quorum finality.
    """
    # Special case: co-signed ``obs.statement`` carrying two detached signatures in ``att``
    # (spec p.497). Needed because two 128f hex signatures (~70 KiB) exceed the frozen
    # 65,536-byte ``wwap.envelope.payload`` cap on ``obs.cosigned`` (CHANGE REQUEST).
    try:
        pre_env = validate("wwap.envelope", dict(envelope))
    except (SchemaError, CanonicalError, ValueError) as exc:
        raise TranslationRejected(ReasonCode.UNTYPED_PROPOSAL, str(exc)) from exc

    if pre_env["type"] == "obs.statement" and len(pre_env["att"]) == 2:
        cosigned_obj = {
            "schema": "wwaa-poc/obs.cosigned/1",
            "statement": pre_env["payload"],
            "att": pre_env["att"],
        }
        obs_rec = _verify_cosigned_observation(
            cosigned_obj,
            pre_env,
            genesis=genesis,
            meta=meta,
            check_audience=genesis.ledger.issuer,
            ledger_epoch=journal.clock(),
            check_nonces=True,
        )
        meta.verified_observations[obs_rec.cosigned_digest] = obs_rec
        meta.verified_observations[obs_rec.statement_digest] = obs_rec
        return EnvelopePlan(transactions=())

    validated_env, ctx, signer_id = _verify_inbound_wwap_envelope(
        pre_env, genesis=genesis, journal=journal, meta=meta
    )
    env_type = str(validated_env["type"])
    payload = validated_env["payload"]

    # 1. Payer opens all hold lines in pinned terms in one block (Ruling 9).
    if env_type == "terms":
        holds_list = payload["holds"]
        if not holds_list:
            raise TranslationRejected(
                ReasonCode.TERMS_NOT_PINNED,
                "terms envelope must declare at least one hold line",
            )
        bond_account, payee_id = _resolve_bond_for_terms(journal, payload)
        if signer_id == payee_id:
            raise TranslationRejected(
                ReasonCode.PRINCIPAL_MISMATCH,
                "payer and bond obligor/payee must differ",
            )
        term_cid = digest_text(record_digest("terms", payload))
        dispatch_digest = digest_text(record_digest("wwap.envelope", validated_env))
        planned: list[PlannedTx] = []
        hold_ids: list[str] = []
        seen_holds: set[str] = set()

        for line in holds_list:
            hid = str(line["hold_id"])
            if hid in seen_holds:
                raise TranslationRejected(ReasonCode.UNTYPED_PROPOSAL, f"duplicate hold_id {hid!r}")
            seen_holds.add(hid)
            hold_ids.append(hid)
            hold_payload = validate(
                PAYLOAD_TYPE[LedgerOp.HOLD_OPEN],
                {
                    "schema": f"wwaa-poc/{PAYLOAD_TYPE[LedgerOp.HOLD_OPEN]}/1",
                    "asset_id": payload["asset_id"],
                    "exponent": payload["exponent"],
                    "hold_id": hid,
                    "term_cid": term_cid,
                    "dispatch_digest": dispatch_digest,
                    "payer_account": f"spendable:{signer_id}",
                    "hold_account": f"hold:{hid}",
                    "amount": line["amount"],
                    "max_hold_epochs": line["max_hold_epochs"],
                },
            )
            p_digest = digest_text(record_digest(PAYLOAD_TYPE[LedgerOp.HOLD_OPEN], hold_payload))
            default_action = (
                "settle"
                if line["release_rule_digest"] == DEFAULT_SETTLE_RULE_DIGEST
                else "release"
            )
            tx_id = derive_line_id(operation_id, hid)
            line_idem = derive_line_id(idempotency_key, hid)
            planned.append(
                PlannedTx(
                    tx_header={
                        "schema": "wwaa-poc/ledger.transaction/1",
                        "tx_id": tx_id,
                        "op": LedgerOp.HOLD_OPEN.value,
                        "idem_key": line_idem,
                        "principal_id": signer_id,
                        "payload_digest": p_digest,
                        "reversal_of": None,
                        "decision_ref": None,
                        "postings": [],
                    },
                    payload=hold_payload,
                    supplement={
                        "bond_account": bond_account,
                        "default_action": default_action,
                    },
                )
            )
            meta.hold_terms[hid] = term_cid

        meta.pinned_terms[term_cid] = PinnedTermsRecord(
            term_cid=term_cid,
            payer_id=signer_id,
            payee_id=payee_id,
            bond_account=bond_account,
            terms=copy.deepcopy(payload),
            hold_ids=tuple(hold_ids),
        )
        return EnvelopePlan(
            transactions=tuple(planned),
            term_cid=term_cid,
            hold_ids=tuple(hold_ids),
        )

    # 2. Co-signed observation evidence registration (Ruling 9).
    # Support both ``obs.cosigned`` (when signatures fit inside 65,536-byte payload)
    # and ``obs.statement`` with two detached signatures in ``wwap.envelope.att``
    # (spec p.497; avoids the 65,536-byte payload cap with two 128f signatures).
    if env_type == "obs.cosigned":
        obs_rec = _verify_cosigned_observation(
            payload, validated_env, genesis=genesis, meta=meta
        )
        meta.verified_observations[obs_rec.cosigned_digest] = obs_rec
        meta.verified_observations[obs_rec.statement_digest] = obs_rec
        return EnvelopePlan(transactions=())

    # 3. Royalty policy & rights use-receipt registration (Act 2).
    if env_type == "royalty_policy":
        p_digest = digest_text(record_digest("royalty_policy", payload))
        meta.royalty_policies[p_digest] = copy.deepcopy(payload)
        return EnvelopePlan(transactions=())

    if env_type == "rights.use_receipt":
        r_digest = digest_text(record_digest("rights.use_receipt", payload))
        meta.use_receipts[r_digest] = copy.deepcopy(payload)
        return EnvelopePlan(transactions=())

    # 4. Hold instructions: HOLD_SETTLE / HOLD_RELEASE / HOLD_REFUND_BREACH.
    if env_type == "vouch.instruction":
        return _plan_hold_instruction(
            payload,
            signer_id=signer_id,
            operation_id=operation_id,
            idempotency_key=idempotency_key,
            genesis=genesis,
            journal=journal,
            meta=meta,
        )

    # 5. Dispute provisional slice freeze.
    if env_type == "dispute.case_intent":
        return _plan_dispute_freeze(
            payload,
            signer_id=signer_id,
            operation_id=operation_id,
            idempotency_key=idempotency_key,
            journal=journal,
            meta=meta,
        )

    # 6. Equivocation evidence -> DECISION_RECORD + BOND_FREEZE.
    if env_type == "equivocation.evidence":
        return _plan_equivocation_evidence(
            payload,
            signer_id=signer_id,
            operation_id=operation_id,
            idempotency_key=idempotency_key,
            journal=journal,
            meta=meta,
        )

    # 7. Direct ledger payloads (bond_post, bond_release, bond_slash, bond_unfreeze, demurrage_sweep).
    direct_ops: dict[str, LedgerOp] = {
        PAYLOAD_TYPE[LedgerOp.BOND_RELEASE]: LedgerOp.BOND_RELEASE,
        PAYLOAD_TYPE[LedgerOp.BOND_SLASH]: LedgerOp.BOND_SLASH,
        PAYLOAD_TYPE[LedgerOp.BOND_UNFREEZE]: LedgerOp.BOND_UNFREEZE,
        PAYLOAD_TYPE[LedgerOp.DEMURRAGE_SWEEP]: LedgerOp.DEMURRAGE_SWEEP,
    }
    if env_type in direct_ops:
        op = direct_ops[env_type]
        p_digest = digest_text(record_digest(env_type, payload))
        tx_id = derive_line_id(operation_id, op.value.lower())
        return EnvelopePlan(
            transactions=(
                PlannedTx(
                    tx_header={
                        "schema": "wwaa-poc/ledger.transaction/1",
                        "tx_id": tx_id,
                        "op": op.value,
                        "idem_key": derive_line_id(idempotency_key, op.value.lower()),
                        "principal_id": signer_id,
                        "payload_digest": p_digest,
                        "reversal_of": None,
                        "decision_ref": payload.get("decision_digest"),
                        "postings": [],
                    },
                    payload=copy.deepcopy(payload),
                    supplement=None,
                ),
            )
        )

    raise TranslationRejected(
        ReasonCode.UNTYPED_PROPOSAL,
        f"envelope type {env_type!r} is not an admitted ledger operation",
    )


def _plan_hold_instruction(
    payload: Mapping[str, Any],
    *,
    signer_id: str,
    operation_id: str,
    idempotency_key: str,
    genesis: Genesis,
    journal: Journal,
    meta: ReplicaMetadata,
) -> EnvelopePlan:
    hold_id = str(payload["hold_id"])
    hold_row = journal.hold(hold_id)
    if hold_row is None or hold_row.status != "open":
        raise TranslationRejected(
            ReasonCode.TERMS_NOT_PINNED,
            f"hold {hold_id!r} is not open",
        )
    pinned = meta.pinned_terms.get(hold_row.term_cid)
    if pinned is None:
        raise TranslationRejected(
            ReasonCode.TERMS_NOT_PINNED,
            f"pinned terms missing for hold {hold_id!r}",
        )

    inst_op = str(payload["op"])
    basis_digest = str(payload["basis_digest"])
    req_amount = parse_amount(payload["amount"])

    if inst_op == LedgerOp.HOLD_SETTLE.value:
        # Ruling 9: only the payee named in the pinned terms may instruct settlement,
        # and only with a co-signed observation verified against block-attested keys.
        if signer_id != pinned.payee_id:
            raise TranslationRejected(
                ReasonCode.PRINCIPAL_MISMATCH,
                f"only pinned payee {pinned.payee_id!r} may instruct HOLD_SETTLE",
            )
        obs = meta.verified_observations.get(basis_digest)
        if obs is None:
            raise TranslationRejected(
                ReasonCode.COSIGN_MISSING,
                "HOLD_SETTLE requires a verified co-signed observation matching basis_digest",
            )
        declared_slots = tuple(pinned.terms.get("observation_slots", ()))
        if declared_slots and obs.slot not in declared_slots and obs.kind not in declared_slots:
            raise TranslationRejected(
                ReasonCode.SLOT_MISMATCH,
                f"observation slot {obs.slot!r} is not declared in pinned terms",
            )
        if set(obs.account_ids) != {pinned.payer_id, pinned.payee_id}:
            raise TranslationRejected(
                ReasonCode.COSIGN_MISSING,
                "co-signed observation must be signed by both pinned payer and payee",
            )
        # Re-verify co-signed observation against current block-attested keys.
        obs_payload = (
            {
                "schema": "wwaa-poc/obs.cosigned/1",
                "statement": obs.envelope["payload"],
                "att": obs.envelope["att"],
            }
            if obs.envelope["type"] == "obs.statement"
            else obs.envelope["payload"]
        )
        _verify_cosigned_observation(
            obs_payload, obs.envelope, genesis=genesis, meta=meta
        )

        # Optional Act 2 rights fee split.
        supplement: dict[str, Any] | None = None
        rights_deps = pinned.terms.get("rights_dependencies", [])
        if rights_deps:
            dep = rights_deps[0]
            rpol_digest = str(dep["royalty_policy_digest"])
            bom_digest = str(dep["bom_revision_digest"])
            policy = meta.royalty_policies.get(rpol_digest)
            receipt = next(
                (
                    r
                    for r in meta.use_receipts.values()
                    if r["royalty_policy_digest"] == rpol_digest
                    and r["bom_revision_digest"] == bom_digest
                ),
                None,
            )
            if policy is None or receipt is None:
                raise TranslationRejected(
                    ReasonCode.ROYALTY_NO_UTILIZATION_EVENT,
                    "rights dependency requires registered royalty_policy and rights.use_receipt",
                )
            util_id = str(receipt["utilization_event_digest"])
            if util_id in meta.used_utilization_events:
                raise TranslationRejected(
                    ReasonCode.ROYALTY_NO_UTILIZATION_EVENT,
                    "utilization event already allocated",
                )
            meta.used_utilization_events.add(util_id)
            supplement = {
                "fee": str(dep["fee"]),
                "weights": _build_royalty_weights(policy),
            }

        settle_payload = validate(
            PAYLOAD_TYPE[LedgerOp.HOLD_SETTLE],
            {
                "schema": f"wwaa-poc/{PAYLOAD_TYPE[LedgerOp.HOLD_SETTLE]}/1",
                "asset_id": payload["asset_id"],
                "exponent": payload["exponent"],
                "hold_id": hold_id,
                "hold_account": hold_row.hold_account,
                "payee_account": f"spendable:{pinned.payee_id}",
                "amount": payload["amount"],
                "basis_digest": basis_digest,
            },
        )
        p_digest = digest_text(record_digest(PAYLOAD_TYPE[LedgerOp.HOLD_SETTLE], settle_payload))
        tx_id = derive_line_id(operation_id, hold_id)
        return EnvelopePlan(
            transactions=(
                PlannedTx(
                    tx_header={
                        "schema": "wwaa-poc/ledger.transaction/1",
                        "tx_id": tx_id,
                        "op": LedgerOp.HOLD_SETTLE.value,
                        "idem_key": derive_line_id(idempotency_key, hold_id),
                        "principal_id": signer_id,
                        "payload_digest": p_digest,
                        "reversal_of": None,
                        "decision_ref": None,
                        "postings": [],
                    },
                    payload=settle_payload,
                    supplement=supplement,
                ),
            ),
            extra_envelopes=(copy.deepcopy(obs.envelope),),
            term_cid=pinned.term_cid,
            hold_ids=(hold_id,),
        )

    if inst_op == LedgerOp.HOLD_RELEASE.value:
        # Ruling 9: payee may release at any time; payer may release at limit
        # when no slice is frozen and pinned default is release.
        epoch = journal.clock()
        if signer_id == pinned.payee_id:
            pass
        elif (
            signer_id == pinned.payer_id
            and epoch >= hold_row.limit_epoch
            and hold_row.frozen_slice == 0
            and hold_row.default_action == "release"
        ):
            pass
        else:
            raise TranslationRejected(
                ReasonCode.PRINCIPAL_MISMATCH,
                f"account {signer_id!r} is not authorized to release hold {hold_id!r} at epoch {epoch}",
            )
        try:
            computed = vouch_release(_as_vouch_hold(hold_row), epoch)
        except (ValueError, ArithmeticError) as exc:
            raise TranslationRejected(ReasonCode.EFFECT_UNKNOWN, str(exc)) from exc
        if req_amount not in (computed.payer_amount, hold_row.principal):
            raise TranslationRejected(
                ReasonCode.UNTYPED_PROPOSAL,
                f"release amount {req_amount} does not match live return {computed.payer_amount} or principal",
            )
        rel_payload = validate(
            PAYLOAD_TYPE[LedgerOp.HOLD_RELEASE],
            {
                "schema": f"wwaa-poc/{PAYLOAD_TYPE[LedgerOp.HOLD_RELEASE]}/1",
                "asset_id": payload["asset_id"],
                "exponent": payload["exponent"],
                "hold_id": hold_id,
                "hold_account": hold_row.hold_account,
                "payer_account": hold_row.payer_account,
                "amount": format_amount(computed.payer_amount),
                "basis_digest": basis_digest,
            },
        )
        p_digest = digest_text(record_digest(PAYLOAD_TYPE[LedgerOp.HOLD_RELEASE], rel_payload))
        tx_id = derive_line_id(operation_id, hold_id)
        return EnvelopePlan(
            transactions=(
                PlannedTx(
                    tx_header={
                        "schema": "wwaa-poc/ledger.transaction/1",
                        "tx_id": tx_id,
                        "op": LedgerOp.HOLD_RELEASE.value,
                        "idem_key": derive_line_id(idempotency_key, hold_id),
                        "principal_id": signer_id,
                        "payload_digest": p_digest,
                        "reversal_of": None,
                        "decision_ref": None,
                        "postings": [],
                    },
                    payload=rel_payload,
                    supplement=None,
                ),
            ),
            term_cid=pinned.term_cid,
            hold_ids=(hold_id,),
        )

    if inst_op == LedgerOp.HOLD_REFUND_BREACH.value:
        if signer_id != pinned.payee_id and journal.decision(basis_digest) is None:
            raise TranslationRejected(
                ReasonCode.PRINCIPAL_MISMATCH,
                "HOLD_REFUND_BREACH requires payee admission or recorded decision",
            )
        epoch = journal.clock()
        try:
            computed = refund_on_breach(_as_vouch_hold(hold_row), epoch)
        except (ValueError, ArithmeticError) as exc:
            raise TranslationRejected(ReasonCode.EFFECT_UNKNOWN, str(exc)) from exc
        if req_amount not in (computed.payer_amount, hold_row.principal):
            raise TranslationRejected(
                ReasonCode.UNTYPED_PROPOSAL,
                f"refund amount {req_amount} does not match full recovery {computed.payer_amount}",
            )
        ref_payload = validate(
            PAYLOAD_TYPE[LedgerOp.HOLD_REFUND_BREACH],
            {
                "schema": f"wwaa-poc/{PAYLOAD_TYPE[LedgerOp.HOLD_REFUND_BREACH]}/1",
                "asset_id": payload["asset_id"],
                "exponent": payload["exponent"],
                "hold_id": hold_id,
                "hold_account": hold_row.hold_account,
                "payer_account": hold_row.payer_account,
                "amount": format_amount(computed.payer_amount),
                "basis_digest": basis_digest,
            },
        )
        p_digest = digest_text(record_digest(PAYLOAD_TYPE[LedgerOp.HOLD_REFUND_BREACH], ref_payload))
        tx_id = derive_line_id(operation_id, hold_id)
        return EnvelopePlan(
            transactions=(
                PlannedTx(
                    tx_header={
                        "schema": "wwaa-poc/ledger.transaction/1",
                        "tx_id": tx_id,
                        "op": LedgerOp.HOLD_REFUND_BREACH.value,
                        "idem_key": derive_line_id(idempotency_key, hold_id),
                        "principal_id": signer_id,
                        "payload_digest": p_digest,
                        "reversal_of": None,
                        "decision_ref": None,
                        "postings": [],
                    },
                    payload=ref_payload,
                    supplement=None,
                ),
            ),
            term_cid=pinned.term_cid,
            hold_ids=(hold_id,),
        )

    raise TranslationRejected(
        ReasonCode.UNTYPED_PROPOSAL,
        f"unsupported hold instruction op {inst_op!r}",
    )


def _plan_dispute_freeze(
    payload: Mapping[str, Any],
    *,
    signer_id: str,
    operation_id: str,
    idempotency_key: str,
    journal: Journal,
    meta: ReplicaMetadata,
) -> EnvelopePlan:
    hold_id = str(payload["hold_id"])
    hold_row = journal.hold(hold_id)
    if hold_row is None or hold_row.status != "open":
        raise TranslationRejected(ReasonCode.TERMS_NOT_PINNED, f"hold {hold_id!r} is not open")
    pinned = meta.pinned_terms.get(hold_row.term_cid)
    if pinned is None or signer_id not in (pinned.payer_id, pinned.payee_id):
        raise TranslationRejected(
            ReasonCode.PRINCIPAL_MISMATCH,
            "dispute freeze must be submitted by a party to the pinned terms",
        )
    slice_id = derive_line_id("slice", str(payload["case_id"]))
    freeze_payload = validate(
        PAYLOAD_TYPE[LedgerOp.HOLD_FREEZE_SLICE],
        {
            "schema": f"wwaa-poc/{PAYLOAD_TYPE[LedgerOp.HOLD_FREEZE_SLICE]}/1",
            "asset_id": payload["asset_id"],
            "exponent": payload["exponent"],
            "hold_id": hold_id,
            "slice_id": slice_id,
            "hold_account": hold_row.hold_account,
            "frozen_account": f"lien:{slice_id}",
            "amount": payload["held_amount"],
        },
    )
    p_digest = digest_text(record_digest(PAYLOAD_TYPE[LedgerOp.HOLD_FREEZE_SLICE], freeze_payload))
    tx_id = derive_line_id(operation_id, slice_id)
    return EnvelopePlan(
        transactions=(
            PlannedTx(
                tx_header={
                    "schema": "wwaa-poc/ledger.transaction/1",
                    "tx_id": tx_id,
                    "op": LedgerOp.HOLD_FREEZE_SLICE.value,
                    "idem_key": derive_line_id(idempotency_key, slice_id),
                    "principal_id": signer_id,
                    "payload_digest": p_digest,
                    "reversal_of": None,
                    "decision_ref": None,
                    "postings": [],
                },
                payload=freeze_payload,
                supplement=None,
            ),
        ),
        term_cid=pinned.term_cid,
        hold_ids=(hold_id,),
    )


def _plan_equivocation_evidence(
    payload: Mapping[str, Any],
    *,
    signer_id: str,
    operation_id: str,
    idempotency_key: str,
    journal: Journal,
    meta: ReplicaMetadata,
) -> EnvelopePlan:
    key_id = str(payload["key_id"])
    owner_id: str | None = None
    key_rec: dict[str, Any] | None = None
    for acct_id, keys in meta.account_keys.items():
        if key_id in keys:
            owner_id = acct_id
            key_rec = keys[key_id]
            break
    if owner_id is None or key_rec is None:
        raise TranslationRejected(ReasonCode.KEY_NOT_IN_KEYSET, "unknown equivocating key_id")

    ev_result = verify_equivocation_evidence(payload, key_rec)
    if not ev_result.is_equivocation:
        raise TranslationRejected(ev_result.reason_code, ev_result.detail)

    bond_account = f"bond_free:{owner_id}"
    bond = journal.bond(bond_account)
    if bond is None:
        raise TranslationRejected(ReasonCode.TERMS_NOT_PINNED, f"no bond found for {owner_id!r}")

    ev_digest = digest_text(record_digest("equivocation.evidence", payload))
    decision_rec = validate(
        "decision.record",
        {
            "schema": "wwaa-poc/decision.record/1",
            "asset_id": "knc:fixture:wwaa-poc",
            "exponent": 6,
            "duty": "ONE_STATEMENT_PER_COORDINATE",
            "evidence_digest": ev_digest,
            "finding": "EQUIVOCATION_PROVEN",
            "subject_authority_id": owner_id,
            "authority_id": "ledger-sequencer",
            "amount": format_amount(bond.loss_unit),
            "remaining_cap": format_amount(bond.cap_amount),
            "appeal": "RECORDED_NO_PROCESS",
        },
    )
    dec_digest = digest_text(record_digest("decision.record", decision_rec))
    dec_payload = validate(
        PAYLOAD_TYPE[LedgerOp.DECISION_RECORD],
        {
            "schema": f"wwaa-poc/{PAYLOAD_TYPE[LedgerOp.DECISION_RECORD]}/1",
            "decision_record_digest": dec_digest,
        },
    )
    dec_p_digest = digest_text(record_digest(PAYLOAD_TYPE[LedgerOp.DECISION_RECORD], dec_payload))
    freeze_amt = min(bond.loss_unit, bond.free_booked)
    freeze_payload = validate(
        PAYLOAD_TYPE[LedgerOp.BOND_FREEZE],
        {
            "schema": f"wwaa-poc/{PAYLOAD_TYPE[LedgerOp.BOND_FREEZE]}/1",
            "asset_id": "knc:fixture:wwaa-poc",
            "exponent": 6,
            "bond_account": bond.bond_account,
            "frozen_account": bond.frozen_account,
            "amount": format_amount(freeze_amt),
            "decision_digest": dec_digest,
        },
    )
    frz_p_digest = digest_text(record_digest(PAYLOAD_TYPE[LedgerOp.BOND_FREEZE], freeze_payload))

    return EnvelopePlan(
        transactions=(
            PlannedTx(
                tx_header={
                    "schema": "wwaa-poc/ledger.transaction/1",
                    "tx_id": derive_line_id(operation_id, "decision"),
                    "op": LedgerOp.DECISION_RECORD.value,
                    "idem_key": derive_line_id(idempotency_key, "decision"),
                    "principal_id": signer_id,
                    "payload_digest": dec_p_digest,
                    "reversal_of": None,
                    "decision_ref": dec_digest,
                    "postings": [],
                },
                payload=dec_payload,
                supplement=None,
            ),
            PlannedTx(
                tx_header={
                    "schema": "wwaa-poc/ledger.transaction/1",
                    "tx_id": derive_line_id(operation_id, "bond-freeze"),
                    "op": LedgerOp.BOND_FREEZE.value,
                    "idem_key": derive_line_id(idempotency_key, "bond-freeze"),
                    "principal_id": signer_id,
                    "payload_digest": frz_p_digest,
                    "reversal_of": None,
                    "decision_ref": dec_digest,
                    "postings": [],
                },
                payload=freeze_payload,
                supplement=None,
            ),
        )
    )


@dataclass(frozen=True, slots=True)
class PolicyUpdatePlan:
    """Validated policy update or client rebind ready for block staging."""

    tx: PlannedTx
    account_id: str
    new_policy_epoch: int
    new_policy_state: dict[str, Any]
    new_keyset: dict[str, Any]
    new_keys: dict[str, dict[str, Any]]
    new_delegate_bindings: dict[str, list[str]]
    new_writer_fence: str | None
    external_update_digest: str
    wrapped_envelopes: tuple[dict[str, Any], ...]


def verify_and_plan_policy_update(
    *,
    record_type: str,
    body: Mapping[str, Any],
    signature: Mapping[str, Any],
    new_keyset: Mapping[str, Any] | None,
    new_keys: Mapping[str, Mapping[str, Any]],
    idempotency_key: str,
    genesis: Genesis,
    journal: Journal,
    meta: ReplicaMetadata,
    checkpoint_anchor: str,
) -> PolicyUpdatePlan:
    """Verify cold-root signature and CAS epoch for ``auth.policy_update`` or ``client.rebind``."""
    if record_type not in ("auth.policy_update", "client.rebind"):
        raise TranslationRejected(ReasonCode.UNTYPED_PROPOSAL, f"unknown record_type {record_type!r}")
    try:
        validated_body = validate(record_type, dict(body))
        sig_block = validate("signature.block", dict(signature))
    except (SchemaError, CanonicalError, ValueError) as exc:
        raise TranslationRejected(ReasonCode.UNTYPED_PROPOSAL, str(exc)) from exc

    account_id = str(validated_body["account_id"])
    cur_ps = meta.account_policy_states.get(account_id)
    cur_ks = meta.account_keysets.get(account_id)
    cur_keys = meta.account_keys.get(account_id)
    if cur_ps is None or cur_ks is None or cur_keys is None:
        raise TranslationRejected(ReasonCode.PRINCIPAL_MISMATCH, f"unknown account {account_id!r}")

    # 1. Verify cold-root signature against block-attested cold_root_key_id.
    cold_kid = str(cur_ks["cold_root_key_id"])
    if sig_block["key_id"] != cold_kid:
        raise TranslationRejected(
            ReasonCode.POLICY_UPDATE_NOT_COLD_ROOT,
            "policy update must be signed by the account's enrolled cold root key",
        )
    cold_key_rec = cur_keys.get(cold_kid)
    if cold_key_rec is None:
        raise TranslationRejected(
            ReasonCode.KEY_NOT_IN_KEYSET,
            "enrolled cold root key record missing",
        )
    ctx = sig_block["ctx"]
    if ctx["purpose"] != SignPurpose.POLICY_UPDATE.value:
        raise TranslationRejected(
            ReasonCode.GRANT_RESTRICTED,
            "policy update signature must use purpose POLICY_UPDATE",
        )
    if ctx["account_id"] != account_id:
        raise TranslationRejected(ReasonCode.PRINCIPAL_MISMATCH, "signed context account mismatch")
    if ctx["execution_domain_digest"] != genesis.ledger.execution_domain_digest:
        raise TranslationRejected(
            ReasonCode.EVIDENCE_SIGNATURE_INVALID,
            "policy update execution_domain_digest mismatch",
        )
    body_digest = digest_text(record_digest(record_type, validated_body))
    if ctx["payload_digest"] != body_digest:
        raise TranslationRejected(
            ReasonCode.PAYLOAD_DIGEST_MISMATCH,
            "policy update signature payload_digest mismatch",
        )
    suite_id = str(cold_key_rec["suite_id"])
    if sig_block["alg"] != suite_id or ctx["suite_id"] != suite_id:
        raise TranslationRejected(ReasonCode.EVIDENCE_SIGNATURE_INVALID, "cold root suite mismatch")
    spec = SIG_SUITES.get(suite_id)
    if spec is None:
        raise TranslationRejected(ReasonCode.EVIDENCE_SIGNATURE_INVALID, "unsupported suite")
    pk_bytes = parse_hex(cold_key_rec["public_key"])
    sig_bytes = parse_hex(sig_block["sig"])
    if len(pk_bytes) != spec.public_key_len or len(sig_bytes) != spec.signature_len:
        raise TranslationRejected(ReasonCode.EVIDENCE_SIGNATURE_INVALID, "invalid key/signature length")
    if not pq_verify(suite_id, pk_bytes, dumps(ctx), sig_bytes):
        raise TranslationRejected(
            ReasonCode.EVIDENCE_SIGNATURE_INVALID,
            "cold-root signature verification failed",
        )

    # 2. Compare-and-swap on (account, expected_policy_epoch) and predecessor digest.
    expected_epoch = parse_index(validated_body["expected_policy_epoch"])
    new_epoch = parse_index(validated_body["policy_epoch"])
    current_epoch = parse_index(cur_ps["policy_epoch"])
    if expected_epoch != current_epoch or new_epoch != current_epoch + 1:
        raise TranslationRejected(
            ReasonCode.POLICY_EPOCH_CAS_CONFLICT,
            f"expected policy epoch {expected_epoch}, current is {current_epoch}",
        )

    stored_journal_policy = journal.policy(account_id)
    stored_update_digest = (
        None if stored_journal_policy is None else stored_journal_policy.update_digest
    )
    submitted_pred = validated_body["predecessor_update_digest"]
    last_ext = meta.last_external_update.get(account_id)
    if last_ext is None:
        if submitted_pred not in (None, stored_update_digest):
            raise TranslationRejected(
                ReasonCode.POLICY_EPOCH_CAS_CONFLICT,
                "first policy update predecessor must be None or genesis update digest",
            )
    elif submitted_pred not in (last_ext, stored_update_digest):
        raise TranslationRejected(
            ReasonCode.POLICY_EPOCH_CAS_CONFLICT,
            "predecessor_update_digest does not match latest policy update",
        )

    # 3. Validate and assemble new keyset / keys / writer fence.
    merged_keys = copy.deepcopy(cur_keys)
    wrapped_key_envs: list[dict[str, Any]] = []
    for kid, raw_krec in sorted(new_keys.items()):
        validated_krec = validate("key", dict(raw_krec))
        computed_kid = digest_text(record_digest("key", validated_krec))
        if computed_kid != kid:
            raise TranslationRejected(ReasonCode.KEY_NOT_IN_KEYSET, f"new_keys digest mismatch for {kid}")
        merged_keys[kid] = validated_krec
        wrapped_key_envs.append(
            validate(
                "wwap.envelope",
                {
                    "schema": "wwaa-poc/wwap.envelope/1",
                    "v": 1,
                    "type": "key",
                    "payload": validated_krec,
                    "att": [],
                },
            )
        )

    # Also allow keys from standby runtimes in genesis (for client rebind).
    runtime_keys: dict[str, dict[str, Any]] = {}
    for rt in genesis.runtimes.values():
        runtime_keys[rt.delegate_key.key_id] = rt.delegate_key.key_record
        runtime_keys[rt.adjudicator_key.key_id] = rt.adjudicator_key.key_record
        runtime_keys[rt.kem_key.key_id] = rt.kem_key.key_record

    updated_bindings = copy.deepcopy(meta.delegate_bindings.get(account_id, {}))
    updated_fence = meta.writer_fences.get(account_id)
    wrapped_keyset_envs: list[dict[str, Any]] = []

    if record_type == "auth.policy_update":
        target_kset_commit = str(validated_body["keyset_commitment"])
        if new_keyset is not None:
            resolved_ks = validate("keyset", dict(new_keyset))
            if resolved_ks["account_id"] != account_id:
                raise TranslationRejected(ReasonCode.PRINCIPAL_MISMATCH, "new_keyset account mismatch")
            if resolved_ks["cold_root_key_id"] != cold_kid:
                raise TranslationRejected(
                    ReasonCode.POLICY_UPDATE_NOT_COLD_ROOT,
                    "cold_root_key_id cannot change in policy update",
                )
            if digest_text(record_digest("keyset", resolved_ks)) != target_kset_commit:
                raise TranslationRejected(
                    ReasonCode.KEY_NOT_IN_KEYSET,
                    "new_keyset commitment does not match policy_update.keyset_commitment",
                )
            wrapped_keyset_envs.append(
                validate(
                    "wwap.envelope",
                    {
                        "schema": "wwaa-poc/wwap.envelope/1",
                        "v": 1,
                        "type": "keyset",
                        "payload": resolved_ks,
                        "att": [],
                    },
                )
            )
        else:
            if cur_ps["keyset_commitment"] != target_kset_commit:
                raise TranslationRejected(
                    ReasonCode.KEY_NOT_IN_KEYSET,
                    "keyset_commitment changed but new_keyset was omitted",
                )
            resolved_ks = copy.deepcopy(cur_ks)
        active_policy_root = str(validated_body["active_policy_root"])
        journal_policy_body = validate(
            "auth.policy_update",
            {
                "schema": "wwaa-poc/auth.policy_update/1",
                "account_id": account_id,
                "expected_policy_epoch": validated_body["expected_policy_epoch"],
                "policy_epoch": validated_body["policy_epoch"],
                "active_policy_root": active_policy_root,
                "predecessor_update_digest": stored_update_digest,
                "keyset_commitment": target_kset_commit,
            },
        )
    else:
        # client.rebind: bind new delegate key + writer fence.
        new_del_kid = str(validated_body["new_delegate_key_id"])
        if new_del_kid not in merged_keys:
            if new_del_kid in runtime_keys:
                merged_keys[new_del_kid] = runtime_keys[new_del_kid]
            else:
                raise TranslationRejected(
                    ReasonCode.KEY_NOT_IN_KEYSET,
                    f"rebind new_delegate_key_id {new_del_kid} not found in new_keys or genesis",
                )
        if new_keyset is not None:
            resolved_ks = validate("keyset", dict(new_keyset))
            if new_del_kid not in resolved_ks["delegate_key_ids"]:
                raise TranslationRejected(
                    ReasonCode.KEY_NOT_IN_KEYSET,
                    "new_keyset must include new_delegate_key_id",
                )
            wrapped_keyset_envs.append(
                validate(
                    "wwap.envelope",
                    {
                        "schema": "wwaa-poc/wwap.envelope/1",
                        "v": 1,
                        "type": "keyset",
                        "payload": resolved_ks,
                        "att": [],
                    },
                )
            )
        else:
            resolved_ks = validate(
                "keyset",
                {
                    "schema": "wwaa-poc/keyset/1",
                    "account_id": account_id,
                    "policy_epoch": validated_body["policy_epoch"],
                    "delegate_key_ids": [new_del_kid],
                    "adjudicator_key_ids": list(cur_ks["adjudicator_key_ids"]),
                    "kem_key_id": cur_ks["kem_key_id"],
                    "cold_root_key_id": cold_kid,
                },
            )
        target_kset_commit = digest_text(record_digest("keyset", resolved_ks))
        updated_fence = str(validated_body["writer_fence"])
        updated_bindings = {account_id: [new_del_kid], f"delegate-{account_id}": [new_del_kid]}
        active_policy_root = digest_text(
            digest(
                "wwaa-poc/v1/client.rebind",
                dumps({"rebind_digest": body_digest, "keyset_commitment": target_kset_commit}),
            )
        )
        journal_policy_body = validate(
            "auth.policy_update",
            {
                "schema": "wwaa-poc/auth.policy_update/1",
                "account_id": account_id,
                "expected_policy_epoch": validated_body["expected_policy_epoch"],
                "policy_epoch": validated_body["policy_epoch"],
                "active_policy_root": active_policy_root,
                "predecessor_update_digest": stored_update_digest,
                "keyset_commitment": target_kset_commit,
            },
        )

    # Ensure every key referenced by resolved_ks is present in merged_keys.
    referenced_kids = (
        list(resolved_ks["delegate_key_ids"])
        + list(resolved_ks["adjudicator_key_ids"])
        + [resolved_ks["cold_root_key_id"]]
        + ([resolved_ks["kem_key_id"]] if resolved_ks["kem_key_id"] is not None else [])
    )
    filtered_keys: dict[str, dict[str, Any]] = {}
    for kid in referenced_kids:
        if kid not in merged_keys:
            if kid in runtime_keys:
                merged_keys[kid] = runtime_keys[kid]
            else:
                raise TranslationRejected(
                    ReasonCode.KEY_NOT_IN_KEYSET,
                    f"keyset references unknown key_id {kid}",
                )
        filtered_keys[kid] = merged_keys[kid]

    j_upd_digest = digest_text(record_digest("auth.policy_update", journal_policy_body))
    tx_payload = validate(
        PAYLOAD_TYPE[LedgerOp.POLICY_UPDATE],
        {
            "schema": f"wwaa-poc/{PAYLOAD_TYPE[LedgerOp.POLICY_UPDATE]}/1",
            "policy_update_digest": j_upd_digest,
        },
    )
    tx_p_digest = digest_text(record_digest(PAYLOAD_TYPE[LedgerOp.POLICY_UPDATE], tx_payload))
    tx_id = derive_line_id("policy", f"{account_id}-{new_epoch}-{idempotency_key}")

    new_ps = validate(
        "account.policy_state",
        {
            "schema": "wwaa-poc/account.policy_state/1",
            "account_id": account_id,
            "policy_epoch": format_index(new_epoch),
            "keyset_commitment": target_kset_commit,
            "active_policy_root": active_policy_root,
            "predecessor_update_digest": submitted_pred,
            "checkpoint_digest": checkpoint_anchor,
        },
    )

    carrier_env = validate(
        "wwap.envelope",
        {
            "schema": "wwaa-poc/wwap.envelope/1",
            "v": 1,
            "type": record_type,
            "payload": validated_body,
            "att": [sig_block],
        },
    )
    wrapped = tuple([*wrapped_key_envs, *wrapped_keyset_envs, carrier_env])

    return PolicyUpdatePlan(
        tx=PlannedTx(
            tx_header={
                "schema": "wwaa-poc/ledger.transaction/1",
                "tx_id": tx_id,
                "op": LedgerOp.POLICY_UPDATE.value,
                "idem_key": derive_line_id("policy", idempotency_key),
                "principal_id": account_id,
                "payload_digest": tx_p_digest,
                "reversal_of": None,
                "decision_ref": None,
                "postings": [],
            },
            payload=tx_payload,
            supplement={
                "policy_update": journal_policy_body,
                "checkpoint_digest": checkpoint_anchor,
            },
        ),
        account_id=account_id,
        new_policy_epoch=new_epoch,
        new_policy_state=new_ps,
        new_keyset=resolved_ks,
        new_keys=filtered_keys,
        new_delegate_bindings=updated_bindings,
        new_writer_fence=updated_fence,
        external_update_digest=body_digest,
        wrapped_envelopes=wrapped,
    )


def apply_policy_plan_metadata(
    meta: ReplicaMetadata, plan: PolicyUpdatePlan, *, finalized_checkpoint_digest: str | None = None
) -> None:
    """Apply a validated ``PolicyUpdatePlan`` to ``meta``."""
    ps = copy.deepcopy(plan.new_policy_state)
    if finalized_checkpoint_digest is not None:
        ps["checkpoint_digest"] = finalized_checkpoint_digest
    meta.account_policy_states[plan.account_id] = ps
    meta.account_keysets[plan.account_id] = copy.deepcopy(plan.new_keyset)
    meta.account_keys[plan.account_id] = copy.deepcopy(plan.new_keys)
    meta.delegate_bindings[plan.account_id] = copy.deepcopy(plan.new_delegate_bindings)
    meta.writer_fences[plan.account_id] = plan.new_writer_fence
    meta.last_external_update[plan.account_id] = plan.external_update_digest


def reexecute_proposal_transactions(
    *,
    genesis: Genesis,
    journal: Journal,
    meta: ReplicaMetadata,
    proposal: ValidatorProposalRequest,
    checkpoint_anchor: str,
) -> list[dict[str, Any]]:
    """Deterministically re-verify envelopes and re-execute a proposal on ``journal`` and ``meta``.

    Used by every validator to independently reproduce every transaction and
    verify that ``proposal.transactions`` matches the re-executed postings and
    digests byte for byte.
    """
    seq = parse_index(proposal.body["sequence"])
    if seq == 0:
        planned = genesis_operations(genesis, meta)
        return _apply_and_verify_txs(journal, meta, planned, proposal.transactions)

    # Separate auxiliary key/keyset envelopes, co-signed observations, policy updates, and ops.
    aux_keys: dict[str, dict[str, Any]] = {}
    aux_keysets: dict[str, dict[str, Any]] = {}
    ordered_txs: list[PlannedTx] = []
    tx_cursor = 0
    proposed_txs = proposal.transactions

    # Pre-register auxiliary unsigned key/keyset envelopes and verified observations.
    op_envelopes: list[dict[str, Any]] = []
    for raw_env in proposal.envelopes:
        env = validate("wwap.envelope", dict(raw_env))
        etype = env["type"]
        if etype == "key" and not env["att"]:
            kid = digest_text(record_digest("key", env["payload"]))
            aux_keys[kid] = dict(env["payload"])
        elif etype == "keyset" and not env["att"]:
            kcommit = digest_text(record_digest("keyset", env["payload"]))
            aux_keysets[kcommit] = dict(env["payload"])
        elif etype == "obs.cosigned":
            # Verify both signatures on obs.cosigned against block-attested keys.
            obs_rec = _verify_cosigned_observation(
                env["payload"], env, genesis=genesis, meta=meta
            )
            meta.verified_observations[obs_rec.cosigned_digest] = obs_rec
            meta.verified_observations[obs_rec.statement_digest] = obs_rec
        elif etype == "obs.statement" and len(env["att"]) == 2:
            obs_rec = _verify_cosigned_observation(
                {
                    "schema": "wwaa-poc/obs.cosigned/1",
                    "statement": env["payload"],
                    "att": env["att"],
                },
                env,
                genesis=genesis,
                meta=meta,
            )
            meta.verified_observations[obs_rec.cosigned_digest] = obs_rec
            meta.verified_observations[obs_rec.statement_digest] = obs_rec
        else:
            op_envelopes.append(env)

    # Walk proposed transactions in order, matching CLOCK_ADVANCE directly and
    # matching every non-clock transaction to the next ordered envelope.
    env_cursor = 0
    applied_wire: list[dict[str, Any]] = []

    while tx_cursor < len(proposed_txs):
        ptx = proposed_txs[tx_cursor]
        op = LedgerOp(ptx["op"])

        if op is LedgerOp.CLOCK_ADVANCE:
            cur_epoch = journal.clock()
            payload = validate(
                PAYLOAD_TYPE[LedgerOp.CLOCK_ADVANCE],
                {
                    "schema": f"wwaa-poc/{PAYLOAD_TYPE[LedgerOp.CLOCK_ADVANCE]}/1",
                    "from_epoch": format_index(cur_epoch),
                    "to_epoch": format_index(cur_epoch + 1),
                },
            )
            p_digest = digest_text(record_digest(PAYLOAD_TYPE[LedgerOp.CLOCK_ADVANCE], payload))
            if p_digest != ptx["payload_digest"]:
                raise TranslationRejected(
                    ReasonCode.PAYLOAD_DIGEST_MISMATCH,
                    "CLOCK_ADVANCE payload digest does not match next logical epoch",
                )
            planned_one = PlannedTx(
                tx_header={
                    "schema": "wwaa-poc/ledger.transaction/1",
                    "tx_id": ptx["tx_id"],
                    "op": op.value,
                    "idem_key": ptx["idem_key"],
                    "principal_id": ptx["principal_id"],
                    "payload_digest": p_digest,
                    "reversal_of": ptx["reversal_of"],
                    "decision_ref": ptx["decision_ref"],
                    "postings": [],
                },
                payload=payload,
                supplement=None,
            )
            applied_wire.extend(
                _apply_and_verify_txs(journal, meta, [planned_one], [ptx])
            )
            tx_cursor += 1
            continue

        if env_cursor >= len(op_envelopes):
            raise TranslationRejected(
                ReasonCode.UNTYPED_PROPOSAL,
                f"proposal transaction {ptx['tx_id']!r} has no backing signed envelope",
            )
        env = op_envelopes[env_cursor]
        env_cursor += 1
        etype = env["type"]

        if etype in ("auth.policy_update", "client.rebind"):
            if len(env["att"]) != 1:
                raise TranslationRejected(
                    ReasonCode.EVIDENCE_SIGNATURE_INVALID,
                    "policy update envelope must have one cold-root signature",
                )
            target_ks = (
                aux_keysets.get(env["payload"].get("keyset_commitment", ""))
                if etype == "auth.policy_update"
                else next(iter(aux_keysets.values()), None)
            )
            plan = verify_and_plan_policy_update(
                record_type=etype,
                body=env["payload"],
                signature=env["att"][0],
                new_keyset=target_ks,
                new_keys=aux_keys,
                idempotency_key=ptx["idem_key"],
                genesis=genesis,
                journal=journal,
                meta=meta,
                checkpoint_anchor=checkpoint_anchor,
            )
            # Align tx_id / idem_key with proposed header while enforcing payload_digest equality.
            aligned = PlannedTx(
                tx_header={
                    **plan.tx.tx_header,
                    "tx_id": ptx["tx_id"],
                    "idem_key": ptx["idem_key"],
                },
                payload=plan.tx.payload,
                supplement=plan.tx.supplement,
            )
            applied_wire.extend(_apply_and_verify_txs(journal, meta, [aligned], [ptx]))
            apply_policy_plan_metadata(meta, plan)
            tx_cursor += 1
            continue

        # Ordinary signed WWAP envelope (terms, vouch.instruction, dispute, equivocation, etc.).
        env_op_id = str(env["att"][0]["ctx"]["operation_id"]) if env["att"] else ptx["tx_id"]
        env_plan = verify_and_plan_envelope(
            env,
            operation_id=env_op_id,
            idempotency_key=ptx["idem_key"],
            genesis=genesis,
            journal=journal,
            meta=meta,
        )
        n_tx = len(env_plan.transactions)
        if n_tx == 0:
            continue
        slice_proposed = proposed_txs[tx_cursor : tx_cursor + n_tx]
        if len(slice_proposed) != n_tx:
            raise TranslationRejected(
                ReasonCode.PAYLOAD_DIGEST_MISMATCH,
                "proposal transaction count does not match envelope expansion",
            )
        aligned_list: list[PlannedTx] = []
        for planned_item, prop_item in zip(env_plan.transactions, slice_proposed, strict=True):
            aligned_list.append(
                PlannedTx(
                    tx_header={
                        **planned_item.tx_header,
                        "tx_id": prop_item["tx_id"],
                        "idem_key": prop_item["idem_key"],
                    },
                    payload=planned_item.payload,
                    supplement=planned_item.supplement,
                )
            )
        applied_wire.extend(
            _apply_and_verify_txs(journal, meta, aligned_list, slice_proposed)
        )
        tx_cursor += n_tx

    # Consume any trailing zero-tx evidence envelopes (e.g., royalty_policy / use_receipt).
    while env_cursor < len(op_envelopes):
        env = op_envelopes[env_cursor]
        env_cursor += 1
        env_op_id = str(env["att"][0]["ctx"]["operation_id"]) if env["att"] else "aux"
        env_plan = verify_and_plan_envelope(
            env,
            operation_id=env_op_id,
            idempotency_key=env_op_id,
            genesis=genesis,
            journal=journal,
            meta=meta,
        )
        if env_plan.transactions:
            raise TranslationRejected(
                ReasonCode.PAYLOAD_DIGEST_MISMATCH,
                "unmatched envelope produced extra transactions",
            )

    if ordered_txs:
        raise AssertionError("unreachable")
    return applied_wire


def _apply_and_verify_txs(
    journal: Journal,
    meta: ReplicaMetadata,
    planned: Sequence[PlannedTx],
    proposed: Sequence[Mapping[str, Any]],
) -> list[dict[str, Any]]:
    if len(planned) != len(proposed):
        raise TranslationRejected(
            ReasonCode.PAYLOAD_DIGEST_MISMATCH,
            f"expected {len(planned)} transactions, proposal carries {len(proposed)}",
        )
    out: list[dict[str, Any]] = []
    for item, prop in zip(planned, proposed, strict=True):
        if item.tx_header["op"] != prop["op"]:
            raise TranslationRejected(
                ReasonCode.PAYLOAD_DIGEST_MISMATCH,
                f"tx op mismatch: expected {item.tx_header['op']}, got {prop['op']}",
            )
        if item.tx_header["payload_digest"] != prop["payload_digest"]:
            raise TranslationRejected(
                ReasonCode.PAYLOAD_DIGEST_MISMATCH,
                f"tx payload_digest mismatch for {prop['tx_id']}",
            )
        if item.tx_header["principal_id"] != prop["principal_id"]:
            raise TranslationRejected(
                ReasonCode.PRINCIPAL_MISMATCH,
                f"tx principal_id mismatch for {prop['tx_id']}",
            )
        try:
            result = journal.apply(item.tx_header, item.payload, item.supplement)
        except JournalError as exc:
            reason = exc.reason if exc.reason is not None else ReasonCode.EFFECT_UNKNOWN
            raise TranslationRejected(reason, str(exc)) from exc
        wire = build_wire_tx(item.tx_header, result)
        if dumps(wire) != dumps(dict(prop)):
            raise TranslationRejected(
                ReasonCode.PAYLOAD_DIGEST_MISMATCH,
                f"re-executed transaction {prop['tx_id']!r} differs from proposal",
            )
        meta.append_history_leaf(wire)
        out.append(wire)
    return out


def parse_digest_strict(value: str) -> str:
    """Validate an ``s512:`` digest string."""
    parse_digest_text(value)
    return value


__all__ = [
    "DEFAULT_RELEASE_RULE_DIGEST",
    "DEFAULT_SETTLE_RULE_DIGEST",
    "EnvelopePlan",
    "PinnedTermsRecord",
    "PlannedTx",
    "PolicyUpdatePlan",
    "ReplicaMetadata",
    "TranslationRejected",
    "VerifiedObservationRecord",
    "apply_policy_plan_metadata",
    "build_wire_tx",
    "clone_journal_in_memory",
    "derive_line_id",
    "genesis_operations",
    "open_threadsafe_journal",
    "plan_clock_advance",
    "reexecute_proposal_transactions",
    "verify_and_plan_envelope",
    "verify_and_plan_policy_update",
]

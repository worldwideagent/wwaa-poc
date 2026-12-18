"""Deterministic envelope verification, operation translation, and replica state.

Shared between the keyless sequencer and the three validators so every replica
executes the exact same deterministic state transition and arrives at identical
sub-state digests (``replica_substates``) and checkpoint roots.

Honesty note:
- This module implements a local, permissioned chain operated by one operator
  on one machine. The public WWAA v5.3 draft defines no native blockchain
  (p. 71) and labels checkpoints "issuer finality is not blockchain finality"
  (p. 464).
- Envelope verification uses ``wwaa_core.wwap.verify_envelope`` against
  block-attested account snapshots (spec p. 576; review U-09), never reading
  policy epochs or keys from inbound envelopes.
- Co-signed observations use ``wwaa_core.wwap.verify_cosigned`` (spec p. 497).
- Contract Amendment 2 (Ruling 11) is adopted in full: frozen journal
  supplement records (``ledger.supplement.*``), explicit ``default_action`` and
  ``claim_window_epochs`` on ``terms.holds[]``, 131,072-byte envelope payload
  cap, registered digest tags via ``wwaa_core.dst.tag_for``, commons accounts
  as bond beneficiaries, and ``account.policy_state.update_digest``.
- Remaining stand-ins awaiting Amendment 3 live in
  ``wwaa_services.ledger_node.sequencer._pending_contract``.

This module never imports ``wwaa_core.crypto_pq.secret``.
"""

from __future__ import annotations

import copy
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
from wwaa_core.demurrage_q64 import Account, value_at
from wwaa_core.dst import digest, digest_text, parse_digest_text, tag_for
from wwaa_core.errors import Decision, ReasonCode
from wwaa_core.types import SchemaError, record_digest, validate
from wwaa_core.types.ledger import LEDGER_PRINCIPAL
from wwaa_core.types.signing import SignPurpose
from wwaa_core.vouch.bond import BondTerms, scheduled_loss
from wwaa_core.vouch.holds import Hold, refund_on_breach
from wwaa_core.vouch.holds import release as vouch_release
from wwaa_core.wwap import (
    AccountSnapshot,
    MemoryNonceStore,
    NonceStore,
    verify_cosigned,
    verify_envelope,
)
from wwaa_ledger.apply import ApplyResult
from wwaa_ledger.checkpoint import canonical_leaf_bytes
from wwaa_ledger.evidence import verify_equivocation_evidence
from wwaa_ledger.journal import Journal, JournalError
from wwaa_ledger.quorum import SigningProfile
from wwaa_ledger.sql.effects import HoldDraft
from wwaa_ledger.state import substate_digests
from wwaa_ledger.txtypes import PAYLOAD_TYPE, LedgerOp, is_account_ref

from wwaa_services.bootstrap.genesis import Genesis
from wwaa_services.ledger_node.contract import ValidatorProposalRequest
from wwaa_services.ledger_node.sequencer._pending_contract import (
    resolve_hold_settle_slot,
    resolve_mandate_for_terms,
)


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
    subject_ref: str
    slot: str
    kind: str
    account_ids: tuple[str, str]
    signer_key_ids: tuple[str, str]
    envelope: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "cosigned_digest": self.cosigned_digest,
            "statement_digest": self.statement_digest,
            "subject_ref": self.subject_ref,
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
            subject_ref=str(data["subject_ref"]),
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
    consumed_observations: set[str] = field(default_factory=set)
    royalty_policies: dict[str, dict[str, Any]] = field(default_factory=dict)
    use_receipts: dict[str, dict[str, Any]] = field(default_factory=dict)
    used_utilization_events: set[str] = field(default_factory=set)
    registered_mandates: dict[str, dict[str, Any]] = field(default_factory=dict)
    signed_bodies: dict[str, dict[str, Any]] = field(default_factory=dict)
    equivocation_findings: set[tuple[str, str, str]] = field(default_factory=set)
    decision_holds: dict[str, str] = field(default_factory=dict)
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
            consumed_observations=set(self.consumed_observations),
            royalty_policies=copy.deepcopy(self.royalty_policies),
            use_receipts=copy.deepcopy(self.use_receipts),
            used_utilization_events=set(self.used_utilization_events),
            registered_mandates=copy.deepcopy(self.registered_mandates),
            signed_bodies=copy.deepcopy(self.signed_bodies),
            equivocation_findings=set(self.equivocation_findings),
            decision_holds=dict(self.decision_holds),
            nonces=set(self.nonces),
            history_leaves_hex=list(self.history_leaves_hex),
        )

    def state_digest(self) -> str:
        """Deterministic digest over all decision-relevant metadata (Ruling 12, findings 7/12/14).

        Bound into the checkpoint's ``registry`` compartment so sequencer and
        validators prove identical registration, key, mandate, nonce, and
        consumption state at every block.
        """
        doc = {
            "compartment": "registry",
            "account_keysets": self.account_keysets,
            "account_keys": self.account_keys,
            "delegate_bindings": self.delegate_bindings,
            "writer_fences": self.writer_fences,
            "pinned_terms": {k: v.to_dict() for k, v in sorted(self.pinned_terms.items())},
            "hold_terms": self.hold_terms,
            "verified_observations": {
                k: {
                    "cosigned_digest": v.cosigned_digest,
                    "statement_digest": v.statement_digest,
                    "subject_ref": v.subject_ref,
                    "slot": v.slot,
                    "kind": v.kind,
                    "account_ids": list(v.account_ids),
                    "signer_key_ids": list(v.signer_key_ids),
                }
                for k, v in sorted(self.verified_observations.items())
            },
            "consumed_observations": sorted(self.consumed_observations),
            "royalty_policies": self.royalty_policies,
            "use_receipts": self.use_receipts,
            "used_utilization_events": sorted(self.used_utilization_events),
            "registered_mandates": self.registered_mandates,
            "signed_bodies": self.signed_bodies,
            "equivocation_findings": sorted(
                [kid, d0, d1] for kid, d0, d1 in self.equivocation_findings
            ),
            "decision_holds": self.decision_holds,
            "nonces": sorted([kid, nonce] for kid, nonce in self.nonces),
        }
        return digest_text(digest(tag_for("ledger.substate.root"), dumps(doc)))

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
            "consumed_observations": sorted(self.consumed_observations),
            "royalty_policies": copy.deepcopy(self.royalty_policies),
            "use_receipts": copy.deepcopy(self.use_receipts),
            "used_utilization_events": sorted(self.used_utilization_events),
            "registered_mandates": copy.deepcopy(self.registered_mandates),
            "signed_bodies": copy.deepcopy(self.signed_bodies),
            "equivocation_findings": sorted(
                [kid, d0, d1] for kid, d0, d1 in self.equivocation_findings
            ),
            "decision_holds": dict(self.decision_holds),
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
            consumed_observations=set(data.get("consumed_observations", ())),
            royalty_policies=copy.deepcopy(dict(data["royalty_policies"])),
            use_receipts=copy.deepcopy(dict(data["use_receipts"])),
            used_utilization_events=set(data["used_utilization_events"]),
            registered_mandates=copy.deepcopy(dict(data.get("registered_mandates", {}))),
            signed_bodies=copy.deepcopy(dict(data.get("signed_bodies", {}))),
            equivocation_findings={
                (str(t[0]), str(t[1]), str(t[2]))
                for t in data.get("equivocation_findings", ())
            },
            decision_holds=dict(data.get("decision_holds", {})),
            nonces={(str(pair[0]), str(pair[1])) for pair in data["nonces"]},
            history_leaves_hex=[str(h) for h in data["history_leaves_hex"]],
        )


def replica_substates(journal: Journal, meta: ReplicaMetadata) -> dict[str, str]:
    """Return every journal sub-state digest plus the ``registry`` metadata digest."""
    roots = substate_digests(journal)
    roots["registry"] = meta.state_digest()
    return roots


def open_threadsafe_journal(
    path: str | Path = ":memory:",
    *,
    ledger_principal: str | None = None,
) -> Journal:
    """Open a ``Journal`` with ``check_same_thread=False`` (safe on existing databases)."""
    return Journal.open(path, check_same_thread=False, ledger_principal=ledger_principal)


def clone_journal_in_memory(source: Journal) -> Journal:
    """Create a fast, isolated in-memory clone of ``source`` via SQLite backup."""
    staged = open_threadsafe_journal(":memory:", ledger_principal=source.ledger_principal)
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
    tag = digest(tag_for("ledger.transaction"), raw.encode("utf-8"))[:16].hex()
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


def genesis_operations(genesis: Genesis, meta: ReplicaMetadata) -> list[PlannedTx]:
    """Build the deterministic height-zero transaction list from ``genesis``.

    Applies ``genesis.initial_ledger_ops`` (``ISSUE_FIXTURE`` then ``BOND_POST``)
    followed by deterministic ``0 -> initial_policy_epoch`` ``POLICY_UPDATE``
    rows so ``wwaa_ledger.handlers.policy`` matches genesis policy epoch 1.
    Under Amendment 2, bond default beneficiaries may be commons accounts
    directly (no claimant shim) and ``account.policy_state`` carries
    ``update_digest``.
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
            raw_claimant = str(bond_terms["claimant"])
            claimant_ref = raw_claimant if is_account_ref(raw_claimant) else f"spendable:{raw_claimant}"
            supplement = validate(
                "ledger.supplement.bond_post",
                {
                    "schema": "wwaa-poc/ledger.supplement.bond_post/1",
                    "claimant_account": claimant_ref,
                    "loss_unit": str(bond_terms["base_amount"]),
                    "cap_amount": str(bond_terms["cap_amount"]),
                    "response_window_epochs": str(bond_terms["response_window_epochs"]),
                },
            )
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
        if acct_id in meta.account_policy_states:
            ps_with_digest = dict(meta.account_policy_states[acct_id])
            ps_with_digest["update_digest"] = upd_digest
            meta.account_policy_states[acct_id] = validate("account.policy_state", ps_with_digest)
        payload = validate(
            PAYLOAD_TYPE[LedgerOp.POLICY_UPDATE],
            {
                "schema": f"wwaa-poc/{PAYLOAD_TYPE[LedgerOp.POLICY_UPDATE]}/1",
                "policy_update_digest": upd_digest,
            },
        )
        p_digest = digest_text(record_digest(PAYLOAD_TYPE[LedgerOp.POLICY_UPDATE], payload))
        pol_supp = validate(
            "ledger.supplement.policy_update",
            {
                "schema": "wwaa-poc/ledger.supplement.policy_update/1",
                "policy_update": gen_update,
                "checkpoint_digest": genesis.ledger.genesis_checkpoint_digest,
            },
        )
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
                supplement=pol_supp,
            )
        )
    return planned


def _plan_due_hold_default(
    hold_row: HoldDraft,
    *,
    epoch: int,
    genesis: Genesis,
    meta: ReplicaMetadata,
    tx_id: str | None = None,
    idem_key: str | None = None,
) -> PlannedTx:
    """Build the deterministic ledger-principal time-limit default tx for ``hold_row``."""
    pinned = meta.pinned_terms.get(hold_row.term_cid)
    if pinned is None:
        raise TranslationRejected(
            ReasonCode.TERMS_NOT_PINNED,
            f"pinned terms missing for due hold {hold_row.hold_id!r}",
        )
    ledger_id = LEDGER_PRINCIPAL
    derived_id = derive_line_id(f"time-limit-{epoch}", hold_row.hold_id)
    final_tx_id = tx_id or derived_id
    final_idem = idem_key or derived_id

    if hold_row.default_action == "settle":
        exhausted = hold_row.principal - hold_row.frozen_slice
        basis = digest_text(
            digest(
                tag_for("ledger.payload.hold_settle"),
                f"time-limit:{hold_row.hold_id}:{epoch}".encode("ascii"),
            )
        )
        settle_payload = validate(
            PAYLOAD_TYPE[LedgerOp.HOLD_SETTLE],
            {
                "schema": f"wwaa-poc/{PAYLOAD_TYPE[LedgerOp.HOLD_SETTLE]}/1",
                "asset_id": hold_row.asset_id,
                "exponent": genesis.ledger.exponent,
                "hold_id": hold_row.hold_id,
                "hold_account": hold_row.hold_account,
                "payee_account": f"spendable:{pinned.payee_id}",
                "amount": format_amount(exhausted),
                "basis_digest": basis,
            },
        )
        p_digest = digest_text(record_digest(PAYLOAD_TYPE[LedgerOp.HOLD_SETTLE], settle_payload))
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
            if policy is not None and receipt is not None:
                util_id = str(receipt["utilization_event_digest"])
                if util_id not in meta.used_utilization_events:
                    meta.used_utilization_events.add(util_id)
                    supplement = validate(
                        "ledger.supplement.hold_settle",
                        {
                            "schema": "wwaa-poc/ledger.supplement.hold_settle/1",
                            "fee": str(dep["fee"]),
                            "weights": _build_royalty_weights(policy),
                        },
                    )
        return PlannedTx(
            tx_header={
                "schema": "wwaa-poc/ledger.transaction/1",
                "tx_id": final_tx_id,
                "op": LedgerOp.HOLD_SETTLE.value,
                "idem_key": final_idem,
                "principal_id": ledger_id,
                "payload_digest": p_digest,
                "reversal_of": None,
                "decision_ref": None,
                "postings": [],
            },
            payload=settle_payload,
            supplement=supplement,
        )

    # default_action == "release"
    computed = vouch_release(_as_vouch_hold(hold_row), epoch)
    basis = digest_text(
        digest(
            tag_for("ledger.payload.hold_release"),
            f"time-limit:{hold_row.hold_id}:{epoch}".encode("ascii"),
        )
    )
    rel_payload = validate(
        PAYLOAD_TYPE[LedgerOp.HOLD_RELEASE],
        {
            "schema": f"wwaa-poc/{PAYLOAD_TYPE[LedgerOp.HOLD_RELEASE]}/1",
            "asset_id": hold_row.asset_id,
            "exponent": genesis.ledger.exponent,
            "hold_id": hold_row.hold_id,
            "hold_account": hold_row.hold_account,
            "payer_account": hold_row.payer_account,
            "amount": format_amount(computed.payer_amount),
            "basis_digest": basis,
        },
    )
    p_digest = digest_text(record_digest(PAYLOAD_TYPE[LedgerOp.HOLD_RELEASE], rel_payload))
    return PlannedTx(
        tx_header={
            "schema": "wwaa-poc/ledger.transaction/1",
            "tx_id": final_tx_id,
            "op": LedgerOp.HOLD_RELEASE.value,
            "idem_key": final_idem,
            "principal_id": ledger_id,
            "payload_digest": p_digest,
            "reversal_of": None,
            "decision_ref": None,
            "postings": [],
        },
        payload=rel_payload,
        supplement=None,
    )


def _plan_due_bond_slash(
    bond_row: Any,
    *,
    epoch: int,
    genesis: Genesis,
    tx_id: str | None = None,
    idem_key: str | None = None,
) -> PlannedTx:
    """Build the deterministic ledger-principal ``BOND_SLASH`` after response window elapses."""
    assert bond_row.freeze_decision is not None
    findings = bond_row.slashed_findings + 1
    claim = min(scheduled_loss(BondTerms(bond_row.loss_unit), findings), bond_row.cap_amount)
    slash_payload = validate(
        PAYLOAD_TYPE[LedgerOp.BOND_SLASH],
        {
            "schema": f"wwaa-poc/{PAYLOAD_TYPE[LedgerOp.BOND_SLASH]}/1",
            "asset_id": genesis.ledger.asset_id,
            "exponent": genesis.ledger.exponent,
            "frozen_account": bond_row.frozen_account,
            "payee_account": bond_row.claimant_account,
            "amount": format_amount(claim),
            "decision_digest": bond_row.freeze_decision,
        },
    )
    p_digest = digest_text(record_digest(PAYLOAD_TYPE[LedgerOp.BOND_SLASH], slash_payload))
    derived_id = derive_line_id(
        f"bond-slash-{epoch}-{findings}",
        bond_row.bond_account.split(":", 1)[1],
    )
    return PlannedTx(
        tx_header={
            "schema": "wwaa-poc/ledger.transaction/1",
            "tx_id": tx_id or derived_id,
            "op": LedgerOp.BOND_SLASH.value,
            "idem_key": idem_key or derived_id,
            "principal_id": LEDGER_PRINCIPAL,
            "payload_digest": p_digest,
            "reversal_of": None,
            "decision_ref": bond_row.freeze_decision,
            "postings": [],
        },
        payload=slash_payload,
        supplement=None,
    )


def plan_and_apply_clock_advance(
    journal: Journal,
    meta: ReplicaMetadata,
    *,
    hours: int,
    idempotency_key: str,
    genesis: Genesis,
) -> tuple[list[PlannedTx], list[dict[str, Any]], list[dict[str, Any]]]:
    """Execute ``hours`` clock ticks on ``journal`` and ``meta``, running pinned time-limit defaults.

    Ruling 12 (findings 9 and 13): whenever the clock reaches a hold's pinned
    ``limit_epoch``, the ledger executes the hold's pinned ``default_action``
    (``settle`` or ``release``) as a ledger-principal transaction in the same
    block before advancing further, and executes ``BOND_SLASH`` for any frozen
    bond whose response window has elapsed.
    """
    if type(hours) is not int or hours < 1:
        raise TranslationRejected(ReasonCode.UNTYPED_PROPOSAL, "hours must be a positive integer")

    from wwaa_core.merkle import hash_leaf

    planned_all: list[PlannedTx] = []
    wire_all: list[dict[str, Any]] = []
    jrows_all: list[dict[str, Any]] = []

    def _run_one(ptx: PlannedTx) -> None:
        res = journal.apply(ptx.tx_header, ptx.payload, ptx.supplement)
        if res.replayed:
            raise TranslationRejected(ReasonCode.EFFECT_UNKNOWN, f"unexpected replay for {ptx.tx_header['tx_id']}")
        wire = build_wire_tx(ptx.tx_header, res)
        leaf_idx = meta.append_history_leaf(wire)
        tx_dig = digest_text(record_digest("ledger.transaction", wire))
        l_hash = digest_text(hash_leaf(canonical_leaf_bytes(wire)))
        planned_all.append(ptx)
        wire_all.append(wire)
        jrows_all.append(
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

    def _close_due_at_current_epoch() -> None:
        cur_ep = journal.clock()
        for due_hold in journal.due_holds():
            if due_hold.frozen_slice == 0:
                _run_one(_plan_due_hold_default(due_hold, epoch=cur_ep, genesis=genesis, meta=meta))
            elif due_hold.default_action == "settle" and due_hold.frozen_slice < due_hold.principal:
                _run_one(_plan_due_hold_default(due_hold, epoch=cur_ep, genesis=genesis, meta=meta))
        for bond in journal.bonds():
            if (
                bond.freeze_decision is not None
                and bond.freeze_epoch is not None
                and bond.frozen_booked > 0
                and cur_ep >= bond.freeze_epoch + bond.response_window
            ):
                _run_one(_plan_due_bond_slash(bond, epoch=cur_ep, genesis=genesis))

    for _step in range(hours):
        _close_due_at_current_epoch()
        src = journal.clock()
        dst = src + 1
        clk_payload = validate(
            PAYLOAD_TYPE[LedgerOp.CLOCK_ADVANCE],
            {
                "schema": f"wwaa-poc/{PAYLOAD_TYPE[LedgerOp.CLOCK_ADVANCE]}/1",
                "from_epoch": format_index(src),
                "to_epoch": format_index(dst),
            },
        )
        p_digest = digest_text(record_digest(PAYLOAD_TYPE[LedgerOp.CLOCK_ADVANCE], clk_payload))
        tx_id = derive_line_id(f"clock-{idempotency_key}", f"{src}-{dst}")
        _run_one(
            PlannedTx(
                tx_header={
                    "schema": "wwaa-poc/ledger.transaction/1",
                    "tx_id": tx_id,
                    "op": LedgerOp.CLOCK_ADVANCE.value,
                    "idem_key": tx_id,
                    "principal_id": LEDGER_PRINCIPAL,
                    "payload_digest": p_digest,
                    "reversal_of": None,
                    "decision_ref": None,
                    "postings": [],
                },
                payload=clk_payload,
                supplement=None,
            )
        )
        _close_due_at_current_epoch()

    return planned_all, wire_all, jrows_all


def plan_clock_advance(
    journal: Journal,
    *,
    hours: int,
    idempotency_key: str,
    principal_id: str = "ledger-sequencer",
) -> list[PlannedTx]:
    """Plan ``hours`` bare ``CLOCK_ADVANCE`` transactions (helper kept for compatibility)."""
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

    # Call wwaa_core.wwap.verify_cosigned with the updated WWAP signature.
    effective_verifier = check_audience if check_audience is not None else genesis.ledger.issuer
    effective_epoch = ledger_epoch if ledger_epoch is not None else 0
    nstore: NonceStore = meta.nonce_store() if check_nonces else MemoryNonceStore()
    report = verify_cosigned(
        cosigned,
        slot=obs_slot,
        expected_key_ids=(signer_keys[0], signer_keys[1]),
        keys=attested_keys,
        ledger_epoch=effective_epoch,
        verifier_id=effective_verifier,
        nonce_store=nstore,
    )
    if not report.ok:
        raise TranslationRejected(
            _reason_from_border(report.reason_code),
            f"co-signed observation verification failed: {report.reason_code}",
        )

    cosigned_digest = digest_text(record_digest("obs.cosigned", cosigned))
    statement_digest = digest_text(record_digest("obs.statement", statement))
    return VerifiedObservationRecord(
        cosigned_digest=cosigned_digest,
        statement_digest=statement_digest,
        subject_ref=str(statement["subject_ref"]),
        slot=obs_slot,
        kind=kind_slot,
        account_ids=(signer_accounts[0], signer_accounts[1]),
        signer_key_ids=(signer_keys[0], signer_keys[1]),
        envelope=copy.deepcopy(dict(carrier_envelope)),
    )


def _verify_mandate_registration(
    env: Mapping[str, Any],
    *,
    genesis: Genesis,
    journal: Journal,
    meta: ReplicaMetadata,
) -> dict[str, Any]:
    """Verify a cold-root-signed ``auth.mandate`` registration envelope (Ruling 12, finding 20)."""
    att = env["att"]
    if len(att) != 1:
        raise TranslationRejected(
            ReasonCode.EVIDENCE_SIGNATURE_INVALID,
            "mandate registration envelope must carry exactly one cold-root signature",
        )
    sig_block = att[0]
    ctx = sig_block["ctx"]
    mandate = validate("auth.mandate", dict(env["payload"]))
    account_id = str(mandate["principal_id"])

    ps = meta.account_policy_states.get(account_id)
    ks = meta.account_keysets.get(account_id)
    acct_keys = meta.account_keys.get(account_id)
    if ps is None or ks is None or acct_keys is None:
        raise TranslationRejected(ReasonCode.PRINCIPAL_MISMATCH, f"unknown principal {account_id!r}")

    cold_kid = str(ks["cold_root_key_id"])
    if sig_block["key_id"] != cold_kid:
        raise TranslationRejected(
            ReasonCode.POLICY_UPDATE_NOT_COLD_ROOT,
            "root mandate registration must be signed by the account's cold root key",
        )
    cold_key_rec = acct_keys.get(cold_kid)
    if cold_key_rec is None:
        raise TranslationRejected(ReasonCode.KEY_NOT_IN_KEYSET, "cold root key record missing")

    if ctx["purpose"] != SignPurpose.ROOT_MANDATE.value:
        raise TranslationRejected(
            ReasonCode.GRANT_RESTRICTED,
            "root mandate registration must use purpose ROOT_MANDATE",
        )
    if ctx["account_id"] != account_id:
        raise TranslationRejected(ReasonCode.PRINCIPAL_MISMATCH, "mandate signed context account mismatch")
    if ctx["execution_domain_digest"] != genesis.ledger.execution_domain_digest:
        raise TranslationRejected(
            ReasonCode.EVIDENCE_SIGNATURE_INVALID,
            "mandate execution_domain_digest mismatch",
        )
    if ctx["audience"] != genesis.ledger.issuer:
        raise TranslationRejected(ReasonCode.RECIPIENT_NOT_ALLOWED, "mandate registration audience mismatch")
    if parse_index(ctx["policy_epoch"]) != parse_index(ps["policy_epoch"]):
        raise TranslationRejected(
            ReasonCode.POLICY_EPOCH_SUPERSEDED,
            "mandate signed under stale policy epoch",
        )
    epoch = journal.clock()
    win = ctx["validity_and_fence"]
    if epoch < parse_index(win["not_before"]):
        raise TranslationRejected(ReasonCode.NOT_YET_VALID, "mandate registration not yet valid")
    if epoch > parse_index(win["expires_at"]) or epoch > parse_index(mandate["expires_at"]):
        raise TranslationRejected(ReasonCode.MANDATE_EXPIRED, "mandate has expired")
    if mandate["policy_digest"] != ps["active_policy_root"]:
        raise TranslationRejected(
            ReasonCode.POLICY_EPOCH_SUPERSEDED,
            "mandate policy_digest does not match current active_policy_root",
        )
    if mandate["attenuation"]["issuer_key_id"] != cold_kid:
        raise TranslationRejected(
            ReasonCode.POLICY_UPDATE_NOT_COLD_ROOT,
            "mandate attenuation issuer_key_id must equal enrolled cold_root_key_id",
        )

    body_digest = digest_text(record_digest("auth.mandate", mandate))
    if ctx["payload_digest"] != body_digest:
        raise TranslationRejected(ReasonCode.PAYLOAD_DIGEST_MISMATCH, "mandate payload_digest mismatch")

    suite_id = str(cold_key_rec["suite_id"])
    if sig_block["alg"] != suite_id or ctx["suite_id"] != suite_id:
        raise TranslationRejected(ReasonCode.EVIDENCE_SIGNATURE_INVALID, "mandate suite mismatch")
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
            "mandate cold-root signature verification failed",
        )
    if not meta.nonce_store().remember(cold_kid, str(ctx["nonce"])):
        raise TranslationRejected(ReasonCode.NONCE_REPLAY, "mandate registration nonce replayed")
    return mandate


def _plan_dispute_disposition(
    env: Mapping[str, Any],
    *,
    operation_id: str,
    idempotency_key: str,
    genesis: Genesis,
    journal: Journal,
    meta: ReplicaMetadata,
) -> EnvelopePlan:
    """Verify a bilateral two-signature ``dispute.disposition`` and plan ``HOLD_DISPOSE``."""
    blocks = env["att"]
    if len(blocks) != 2:
        raise TranslationRejected(
            ReasonCode.COSIGN_MISSING,
            "dispute.disposition requires signatures from both parties to the hold",
        )
    payload = validate("dispute.disposition", dict(env["payload"]))
    hold_id = str(payload["hold_id"])
    hold_row = journal.hold(hold_id)
    if hold_row is None or hold_row.status != "open":
        raise TranslationRejected(ReasonCode.TERMS_NOT_PINNED, f"hold {hold_id!r} is not open")
    if hold_row.frozen_slice == 0 or hold_row.frozen_account is None:
        raise TranslationRejected(
            ReasonCode.TERMS_NOT_PINNED,
            f"hold {hold_id!r} has no frozen slice to dispose",
        )
    pinned = meta.pinned_terms.get(hold_row.term_cid)
    if pinned is None:
        raise TranslationRejected(ReasonCode.TERMS_NOT_PINNED, f"pinned terms missing for {hold_id!r}")
    if payload["term_cid"] != hold_row.term_cid:
        raise TranslationRejected(ReasonCode.TERMS_NOT_PINNED, "disposition term_cid does not match hold")
    if parse_amount(payload["held_amount"]) != hold_row.frozen_slice:
        raise TranslationRejected(
            ReasonCode.UNTYPED_PROPOSAL,
            "disposition held_amount does not match frozen slice",
        )
    if parse_amount(payload["case_cost"]) != 0:
        raise TranslationRejected(
            ReasonCode.UNTYPED_PROPOSAL,
            "case_cost must be zero for bilateral hold disposition",
        )

    disp_digest = digest_text(record_digest("dispute.disposition", payload))
    epoch = journal.clock()
    signer_accounts: list[str] = []
    signer_keys: list[str] = []

    for block in blocks:
        ctx = block["ctx"]
        acct_id = str(ctx["account_id"])
        kid = str(block["key_id"])
        if ctx["execution_domain_digest"] != genesis.ledger.execution_domain_digest:
            raise TranslationRejected(ReasonCode.EVIDENCE_SIGNATURE_INVALID, "disposition domain mismatch")
        if ctx["audience"] != genesis.ledger.issuer:
            raise TranslationRejected(ReasonCode.RECIPIENT_NOT_ALLOWED, "disposition audience mismatch")
        if ctx["purpose"] != SignPurpose.WWAP_ENVELOPE.value:
            raise TranslationRejected(ReasonCode.GRANT_RESTRICTED, "disposition purpose mismatch")
        if ctx["payload_digest"] != disp_digest:
            raise TranslationRejected(ReasonCode.PAYLOAD_DIGEST_MISMATCH, "disposition payload digest mismatch")
        win = ctx["validity_and_fence"]
        if epoch < parse_index(win["not_before"]):
            raise TranslationRejected(ReasonCode.NOT_YET_VALID, "disposition signature not yet valid")
        if epoch > parse_index(win["expires_at"]):
            raise TranslationRejected(ReasonCode.VALIDITY_EXPIRED, "disposition signature expired")
        ks = meta.account_keysets.get(acct_id)
        ps = meta.account_policy_states.get(acct_id)
        acct_keys = meta.account_keys.get(acct_id)
        if ks is None or ps is None or acct_keys is None:
            raise TranslationRejected(ReasonCode.PRINCIPAL_MISMATCH, f"unknown disposition signer {acct_id!r}")
        if parse_index(ctx["policy_epoch"]) != parse_index(ps["policy_epoch"]):
            raise TranslationRejected(ReasonCode.POLICY_EPOCH_SUPERSEDED, "disposition stale policy epoch")
        active_fence = meta.writer_fences.get(acct_id)
        if active_fence is not None and win["writer_fence"] != active_fence:
            raise TranslationRejected(ReasonCode.WRITER_FENCED, "disposition writer_fence mismatch")
        if kid not in ks["delegate_key_ids"] or kid not in acct_keys:
            raise TranslationRejected(ReasonCode.KEY_NOT_IN_KEYSET, "disposition key not in keyset")
        key_rec = acct_keys[kid]
        suite_id = str(key_rec["suite_id"])
        if block["alg"] != suite_id or ctx["suite_id"] != suite_id:
            raise TranslationRejected(ReasonCode.EVIDENCE_SIGNATURE_INVALID, "disposition suite mismatch")
        spec = SIG_SUITES.get(suite_id)
        if spec is None:
            raise TranslationRejected(ReasonCode.EVIDENCE_SIGNATURE_INVALID, "unsupported suite")
        pk_bytes = parse_hex(key_rec["public_key"])
        sig_bytes = parse_hex(block["sig"])
        if len(pk_bytes) != spec.public_key_len or len(sig_bytes) != spec.signature_len:
            raise TranslationRejected(ReasonCode.EVIDENCE_SIGNATURE_INVALID, "invalid key/signature length")
        if not pq_verify(suite_id, pk_bytes, dumps(ctx), sig_bytes):
            raise TranslationRejected(ReasonCode.EVIDENCE_SIGNATURE_INVALID, "disposition signature invalid")
        signer_accounts.append(acct_id)
        signer_keys.append(kid)

    if signer_keys[0] == signer_keys[1] or signer_accounts[0] == signer_accounts[1]:
        raise TranslationRejected(ReasonCode.COSIGN_SAME_KEY, "disposition requires two distinct parties")
    if set(signer_accounts) != {pinned.payer_id, pinned.payee_id}:
        raise TranslationRejected(
            ReasonCode.PRINCIPAL_MISMATCH,
            "disposition must be signed by both the pinned payer and payee",
        )
    nstore = meta.nonce_store()
    for block in blocks:
        if not nstore.remember(str(block["key_id"]), str(block["ctx"]["nonce"])):
            raise TranslationRejected(ReasonCode.NONCE_REPLAY, "disposition signature nonce replayed")

    payer_principal = parse_amount(payload["release_amount"])
    payee_principal = 0
    for award in payload["awards"]:
        award_payee = str(award["payee_account_id"])
        award_amt = parse_amount(award["amount"])
        if award_payee in (pinned.payer_id, hold_row.payer_account):
            payer_principal += award_amt
        elif award_payee in (pinned.payee_id, f"spendable:{pinned.payee_id}"):
            payee_principal += award_amt
        else:
            raise TranslationRejected(
                ReasonCode.RECIPIENT_NOT_ALLOWED,
                f"disposition award recipient {award_payee!r} is neither payer nor payee",
            )
    if payer_principal + payee_principal != hold_row.frozen_slice:
        raise TranslationRejected(
            ReasonCode.UNTYPED_PROPOSAL,
            "disposition awards do not conserve frozen_slice",
        )

    disp_payload = validate(
        PAYLOAD_TYPE[LedgerOp.HOLD_DISPOSE],
        {
            "schema": f"wwaa-poc/{PAYLOAD_TYPE[LedgerOp.HOLD_DISPOSE]}/1",
            "asset_id": payload["asset_id"],
            "exponent": payload["exponent"],
            "hold_id": hold_id,
            "disposition_digest": disp_digest,
            "frozen_account": hold_row.frozen_account,
            "amount": format_amount(hold_row.frozen_slice),
        },
    )
    supp_raw: dict[str, Any] = {
        "schema": "wwaa-poc/ledger.supplement.hold_dispose/1",
        "payer_principal": format_amount(payer_principal),
        "payee_principal": format_amount(payee_principal),
    }
    if payee_principal > 0:
        supp_raw["payee_account"] = f"spendable:{pinned.payee_id}"
    supp = validate("ledger.supplement.hold_dispose", supp_raw)
    p_digest = digest_text(record_digest(PAYLOAD_TYPE[LedgerOp.HOLD_DISPOSE], disp_payload))
    tx_id = derive_line_id(operation_id, hold_id)
    return EnvelopePlan(
        transactions=(
            PlannedTx(
                tx_header={
                    "schema": "wwaa-poc/ledger.transaction/1",
                    "tx_id": tx_id,
                    "op": LedgerOp.HOLD_DISPOSE.value,
                    "idem_key": derive_line_id(idempotency_key, hold_id),
                    "principal_id": LEDGER_PRINCIPAL,
                    "payload_digest": p_digest,
                    "reversal_of": None,
                    "decision_ref": None,
                    "postings": [],
                },
                payload=disp_payload,
                supplement=supp,
            ),
        ),
        term_cid=pinned.term_cid,
        hold_ids=(hold_id,),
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
    try:
        pre_env = validate("wwap.envelope", dict(envelope))
    except (SchemaError, CanonicalError, ValueError) as exc:
        raise TranslationRejected(ReasonCode.UNTYPED_PROPOSAL, str(exc)) from exc

    # Special multi-signature / cold-root envelope kinds checked before single-delegate border check.
    if pre_env["type"] == "auth.mandate":
        mandate = _verify_mandate_registration(pre_env, genesis=genesis, journal=journal, meta=meta)
        meta.registered_mandates[str(mandate["mandate_id"])] = copy.deepcopy(mandate)
        return EnvelopePlan(transactions=())

    if pre_env["type"] == "dispute.disposition":
        return _plan_dispute_disposition(
            pre_env,
            operation_id=operation_id,
            idempotency_key=idempotency_key,
            genesis=genesis,
            journal=journal,
            meta=meta,
        )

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
        meta.signed_bodies[obs_rec.statement_digest] = copy.deepcopy(pre_env["payload"])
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
        # Ruling 12 (finding 20): enforce registered mandate & ledger budget cap when present.
        ps = meta.account_policy_states[signer_id]
        budget_auth_id, budget_cap, m_err, m_detail = resolve_mandate_for_terms(
            signer_id=signer_id,
            ctx=ctx,
            payee_id=payee_id,
            asset_id=str(payload["asset_id"]),
            ledger_epoch=journal.clock(),
            active_policy_root=str(ps["active_policy_root"]),
            registered_mandates=meta.registered_mandates,
        )
        if m_err is not None:
            raise TranslationRejected(m_err, m_detail or "mandate check failed")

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
            # Amendment 2: default_action is an explicit optional field (defaults to "release").
            default_action = str(line.get("default_action", "release"))
            supp_raw: dict[str, Any] = {
                "schema": "wwaa-poc/ledger.supplement.hold_open/1",
                "bond_account": bond_account,
                "default_action": default_action,
            }
            if budget_auth_id is not None and budget_cap is not None:
                budget_digest = digest_text(
                    digest(tag_for("ledger.apply-body"), budget_auth_id.encode("utf-8"))
                )
                journal.register_budget(budget_digest, str(payload["asset_id"]), parse_amount(budget_cap))
                supp_raw["budget_authority_id"] = budget_digest
            hold_supp = validate("ledger.supplement.hold_open", supp_raw)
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
                    supplement=hold_supp,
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

    # 2. Observation registration (co-signed obs.cosigned OR single-signed obs.statement body).
    if env_type == "obs.cosigned":
        obs_rec = _verify_cosigned_observation(
            payload,
            validated_env,
            genesis=genesis,
            meta=meta,
            check_audience=genesis.ledger.issuer,
            ledger_epoch=journal.clock(),
            check_nonces=True,
        )
        meta.verified_observations[obs_rec.cosigned_digest] = obs_rec
        meta.verified_observations[obs_rec.statement_digest] = obs_rec
        meta.signed_bodies[obs_rec.statement_digest] = copy.deepcopy(payload["statement"])
        return EnvelopePlan(transactions=())

    if env_type == "obs.statement":
        stmt_digest = digest_text(record_digest("obs.statement", payload))
        meta.signed_bodies[stmt_digest] = copy.deepcopy(payload)
        return EnvelopePlan(transactions=())

    if env_type == "ledger.checkpoint":
        cp_digest = digest_text(record_digest("ledger.checkpoint", payload))
        meta.signed_bodies[cp_digest] = copy.deepcopy(payload)
        return EnvelopePlan(transactions=())

    # 3. Royalty policy & rights use-receipt registration (Act 2; travels in block).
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

    # 6. Equivocation evidence -> ledger-principal DECISION_RECORD + BOND_FREEZE.
    if env_type == "equivocation.evidence":
        return _plan_equivocation_evidence(
            payload,
            operation_id=operation_id,
            idempotency_key=idempotency_key,
            genesis=genesis,
            journal=journal,
            meta=meta,
        )

    # 7. Closed allow-list for direct ledger payloads (Ruling 12, findings 1 and 2).
    if env_type == PAYLOAD_TYPE[LedgerOp.BOND_RELEASE]:
        expected_bond = f"bond_free:{signer_id}"
        expected_payee = f"spendable:{signer_id}"
        if payload["bond_account"] != expected_bond:
            raise TranslationRejected(
                ReasonCode.PRINCIPAL_MISMATCH,
                f"signer {signer_id!r} may only release its own bond {expected_bond!r}",
            )
        if payload["payee_account"] != expected_payee:
            raise TranslationRejected(
                ReasonCode.PRINCIPAL_MISMATCH,
                f"bond release payee must be signer's spendable account {expected_payee!r}",
            )
        bond_row = journal.bond(expected_bond)
        if bond_row is None:
            raise TranslationRejected(ReasonCode.TERMS_NOT_PINNED, f"bond {expected_bond!r} is not posted")
        if bond_row.freeze_decision is not None or bond_row.frozen_booked > 0:
            raise TranslationRejected(
                ReasonCode.GRANT_RESTRICTED,
                "cannot release bond cover while frozen",
            )
        if any(h.status == "open" and h.bond_account == expected_bond for h in journal.holds()):
            raise TranslationRejected(
                ReasonCode.GRANT_RESTRICTED,
                "cannot release bond cover while an open hold names it",
            )
        p_digest = digest_text(record_digest(env_type, payload))
        tx_id = derive_line_id(operation_id, LedgerOp.BOND_RELEASE.value.lower())
        return EnvelopePlan(
            transactions=(
                PlannedTx(
                    tx_header={
                        "schema": "wwaa-poc/ledger.transaction/1",
                        "tx_id": tx_id,
                        "op": LedgerOp.BOND_RELEASE.value,
                        "idem_key": derive_line_id(idempotency_key, LedgerOp.BOND_RELEASE.value.lower()),
                        "principal_id": signer_id,
                        "payload_digest": p_digest,
                        "reversal_of": None,
                        "decision_ref": None,
                        "postings": [],
                    },
                    payload=copy.deepcopy(payload),
                    supplement=None,
                ),
            )
        )

    if env_type == PAYLOAD_TYPE[LedgerOp.DEMURRAGE_SWEEP]:
        expected_source = f"spendable:{signer_id}"
        if payload["source_account"] != expected_source:
            raise TranslationRejected(
                ReasonCode.PRINCIPAL_MISMATCH,
                f"signer {signer_id!r} may only sweep its own spendable account {expected_source!r}",
            )
        if payload["collector_account"] != "commons:collector":
            raise TranslationRejected(
                ReasonCode.RECIPIENT_NOT_ALLOWED,
                "demurrage sweep collector must be commons:collector",
            )
        p_digest = digest_text(record_digest(env_type, payload))
        tx_id = derive_line_id(operation_id, LedgerOp.DEMURRAGE_SWEEP.value.lower())
        return EnvelopePlan(
            transactions=(
                PlannedTx(
                    tx_header={
                        "schema": "wwaa-poc/ledger.transaction/1",
                        "tx_id": tx_id,
                        "op": LedgerOp.DEMURRAGE_SWEEP.value,
                        "idem_key": derive_line_id(idempotency_key, LedgerOp.DEMURRAGE_SWEEP.value.lower()),
                        "principal_id": signer_id,
                        "payload_digest": p_digest,
                        "reversal_of": None,
                        "decision_ref": None,
                        "postings": [],
                    },
                    payload=copy.deepcopy(payload),
                    supplement=None,
                ),
            )
        )

    # Explicitly refuse ledger-only direct payloads (bond freeze/unfreeze/slash, decisions, etc.).
    if env_type in (
        PAYLOAD_TYPE[LedgerOp.BOND_UNFREEZE],
        PAYLOAD_TYPE[LedgerOp.BOND_SLASH],
        PAYLOAD_TYPE[LedgerOp.BOND_FREEZE],
        PAYLOAD_TYPE[LedgerOp.BOND_POST],
        PAYLOAD_TYPE[LedgerOp.DECISION_RECORD],
        PAYLOAD_TYPE[LedgerOp.ISSUE_FIXTURE],
    ):
        raise TranslationRejected(
            ReasonCode.GRANT_RESTRICTED,
            f"ledger payload {env_type!r} is produced by the ledger and never accepted from an account",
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
    hold_line = next(
        (line for line in pinned.terms.get("holds", []) if str(line["hold_id"]) == hold_id),
        None,
    )
    if hold_line is None:
        raise TranslationRejected(
            ReasonCode.TERMS_NOT_PINNED,
            f"hold {hold_id!r} not found in pinned terms",
        )

    if inst_op == LedgerOp.HOLD_SETTLE.value:
        # Ruling 9 & Ruling 12 (finding 3): only the pinned payee may instruct settlement,
        # and only with a co-signed observation bound to this hold's term_cid and settle_slot,
        # verified at the current ledger epoch, and consumed at most once.
        if signer_id != pinned.payee_id:
            raise TranslationRejected(
                ReasonCode.PRINCIPAL_MISMATCH,
                f"only pinned payee {pinned.payee_id!r} may instruct HOLD_SETTLE",
            )
        expected_slot = resolve_hold_settle_slot(pinned.terms, hold_line)
        if expected_slot is None:
            raise TranslationRejected(
                ReasonCode.SLOT_MISMATCH,
                f"hold {hold_id!r} has no settle_slot and cannot be settled by an observation",
            )
        obs = meta.verified_observations.get(basis_digest)
        if obs is None:
            raise TranslationRejected(
                ReasonCode.COSIGN_MISSING,
                "HOLD_SETTLE requires a verified co-signed observation matching basis_digest",
            )
        if (
            obs.cosigned_digest in meta.consumed_observations
            or obs.statement_digest in meta.consumed_observations
        ):
            raise TranslationRejected(
                ReasonCode.NONCE_REPLAY,
                "co-signed observation has already been consumed to settle a hold",
            )
        if obs.subject_ref != hold_row.term_cid:
            raise TranslationRejected(
                ReasonCode.SLOT_MISMATCH,
                "co-signed observation subject_ref does not match hold term_cid",
            )
        if obs.slot != expected_slot:
            raise TranslationRejected(
                ReasonCode.SLOT_MISMATCH,
                f"observation slot {obs.slot!r} does not match hold settle_slot {expected_slot!r}",
            )
        if set(obs.account_ids) != {pinned.payer_id, pinned.payee_id}:
            raise TranslationRejected(
                ReasonCode.COSIGN_MISSING,
                "co-signed observation must be signed by both pinned payer and payee",
            )
        # Re-verify co-signed observation against current block-attested keys and current epoch.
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
            obs_payload,
            obs.envelope,
            genesis=genesis,
            meta=meta,
            check_audience=genesis.ledger.issuer,
            ledger_epoch=journal.clock(),
            check_nonces=False,
        )
        meta.consumed_observations.add(obs.cosigned_digest)
        meta.consumed_observations.add(obs.statement_digest)

        # Optional Act 2 rights fee split (frozen ledger.supplement.hold_settle).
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
            supplement = validate(
                "ledger.supplement.hold_settle",
                {
                    "schema": "wwaa-poc/ledger.supplement.hold_settle/1",
                    "fee": str(dep["fee"]),
                    "weights": _build_royalty_weights(policy),
                },
            )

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
            term_cid=pinned.term_cid,
            hold_ids=(hold_id,),
        )

    if inst_op == LedgerOp.HOLD_RELEASE.value:
        # Ruling 9 & Ruling 12 (finding 13):
        # - Payee may release at any time (when no slice is frozen).
        # - Payer may release once the line's pinned claim_window_epochs has passed
        #   with no frozen slice, OR at limit_epoch when default_action == "release".
        epoch = journal.clock()
        raw_cw = hold_line.get("claim_window_epochs")
        claim_window_passed = (
            raw_cw is not None and epoch >= hold_row.opened_epoch + parse_index(raw_cw)
        )
        if signer_id == pinned.payee_id:
            pass
        elif signer_id == pinned.payer_id:
            if hold_row.frozen_slice > 0:
                raise TranslationRejected(
                    ReasonCode.GRANT_RESTRICTED,
                    f"hold {hold_id!r} has a frozen slice and cannot be released by payer",
                )
            if not (
                claim_window_passed
                or (epoch >= hold_row.limit_epoch and hold_row.default_action == "release")
            ):
                if raw_cw is not None or hold_row.default_action == "release":
                    raise TranslationRejected(
                        ReasonCode.NOT_YET_VALID,
                        f"payer cannot release hold {hold_id!r} before claim window / limit at epoch {epoch}",
                    )
                raise TranslationRejected(
                    ReasonCode.PRINCIPAL_MISMATCH,
                    f"account {signer_id!r} is not authorized to release hold {hold_id!r} at epoch {epoch}",
                )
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
        # Ruling 12 (findings 8 and 10): only on payee's own signature, OR payer citing
        # a recorded decision that explicitly names this hold. Unrelated decisions authorise nothing.
        decision_names_hold = (
            signer_id == pinned.payer_id and meta.decision_holds.get(basis_digest) == hold_id
        )
        if signer_id != pinned.payee_id and not decision_names_hold:
            raise TranslationRejected(
                ReasonCode.PRINCIPAL_MISMATCH,
                "HOLD_REFUND_BREACH requires payee signature or a decision record naming this hold",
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
    if str(payload["term_cid"]) != hold_row.term_cid:
        raise TranslationRejected(
            ReasonCode.TERMS_NOT_PINNED,
            "dispute freeze term_cid does not match hold",
        )
    if str(payload["claimant_authority_id"]) != signer_id:
        raise TranslationRejected(
            ReasonCode.PRINCIPAL_MISMATCH,
            "dispute freeze claimant_authority_id must match signer",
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
    operation_id: str,
    idempotency_key: str,
    genesis: Genesis,
    journal: Journal,
    meta: ReplicaMetadata,
) -> EnvelopePlan:
    """Verify equivocation evidence WITH both signed bodies and deduplicate findings (Ruling 12, finding 11)."""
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

    d1 = str(payload["first_body_digest"])
    d2 = str(payload["second_body_digest"])
    first_body = meta.signed_bodies.get(d1)
    second_body = meta.signed_bodies.get(d2)
    if first_body is None or second_body is None:
        raise TranslationRejected(
            ReasonCode.NOT_MECHANICAL,
            "equivocation evidence requires both signed bodies to be registered first",
        )

    ev_result = verify_equivocation_evidence(
        payload,
        key_rec,
        first_body=first_body,
        second_body=second_body,
        allow_test_profile=(genesis.validators.signing_profile is SigningProfile.TEST_128F),
    )
    if not ev_result.is_equivocation:
        raise TranslationRejected(ev_result.reason_code, ev_result.detail)

    d_lo, d_hi = sorted((d1, d2))
    finding_key = (key_id, d_lo, d_hi)
    if finding_key in meta.equivocation_findings:
        raise TranslationRejected(
            ReasonCode.COORDINATE_ALREADY_SIGNED,
            "equivocation finding already recorded for this key and body pair",
        )
    meta.equivocation_findings.add(finding_key)

    bond_account = f"bond_free:{owner_id}"
    bond = journal.bond(bond_account)
    if bond is None:
        raise TranslationRejected(ReasonCode.TERMS_NOT_PINNED, f"no bond found for {owner_id!r}")

    ev_digest = digest_text(record_digest("equivocation.evidence", payload))
    decision_rec = validate(
        "decision.record",
        {
            "schema": "wwaa-poc/decision.record/1",
            "asset_id": genesis.ledger.asset_id,
            "exponent": genesis.ledger.exponent,
            "duty": "ONE_STATEMENT_PER_COORDINATE",
            "evidence_digest": ev_digest,
            "finding": "EQUIVOCATION_PROVEN",
            "subject_authority_id": owner_id,
            "authority_id": genesis.ledger.issuer,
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
    live_free = value_at(Account(bond.free_booked, bond.free_ref), journal.clock())
    next_findings = bond.slashed_findings + 1
    scheduled = min(scheduled_loss(BondTerms(bond.loss_unit), next_findings), bond.cap_amount)
    freeze_amt = min(scheduled, live_free)
    if freeze_amt <= 0:
        raise TranslationRejected(ReasonCode.EFFECT_UNKNOWN, "bond has no live free cover to freeze")
    freeze_payload = validate(
        PAYLOAD_TYPE[LedgerOp.BOND_FREEZE],
        {
            "schema": f"wwaa-poc/{PAYLOAD_TYPE[LedgerOp.BOND_FREEZE]}/1",
            "asset_id": genesis.ledger.asset_id,
            "exponent": genesis.ledger.exponent,
            "bond_account": bond.bond_account,
            "frozen_account": bond.frozen_account,
            "amount": format_amount(freeze_amt),
            "decision_digest": dec_digest,
        },
    )
    frz_p_digest = digest_text(record_digest(PAYLOAD_TYPE[LedgerOp.BOND_FREEZE], freeze_payload))

    ledger_id = LEDGER_PRINCIPAL
    return EnvelopePlan(
        transactions=(
            PlannedTx(
                tx_header={
                    "schema": "wwaa-poc/ledger.transaction/1",
                    "tx_id": derive_line_id(operation_id, "decision"),
                    "op": LedgerOp.DECISION_RECORD.value,
                    "idem_key": derive_line_id(idempotency_key, "decision"),
                    "principal_id": ledger_id,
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
                    "principal_id": ledger_id,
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
    if ctx["audience"] != genesis.ledger.issuer:
        raise TranslationRejected(
            ReasonCode.RECIPIENT_NOT_ALLOWED,
            "policy update audience mismatch",
        )
    epoch = journal.clock()
    win = ctx["validity_and_fence"]
    if epoch < parse_index(win["not_before"]):
        raise TranslationRejected(ReasonCode.NOT_YET_VALID, "policy update not yet valid")
    if epoch > parse_index(win["expires_at"]):
        raise TranslationRejected(ReasonCode.VALIDITY_EXPIRED, "policy update signature expired")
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
        # client.rebind (Ruling 12, finding 19): changes ONLY delegate key and writer_fence;
        # refuse any unsigned caller new_keyset and always construct the keyset inside the ledger.
        if new_keyset is not None:
            raise TranslationRejected(
                ReasonCode.POLICY_UPDATE_NOT_COLD_ROOT,
                "client.rebind does not accept an unsigned caller new_keyset",
            )
        new_del_kid = str(validated_body["new_delegate_key_id"])
        if new_del_kid not in merged_keys:
            if new_del_kid in runtime_keys:
                merged_keys[new_del_kid] = runtime_keys[new_del_kid]
            else:
                raise TranslationRejected(
                    ReasonCode.KEY_NOT_IN_KEYSET,
                    f"rebind new_delegate_key_id {new_del_kid} not found in new_keys or genesis",
                )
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
                tag_for("client.rebind"),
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
            "update_digest": j_upd_digest,
        },
    )
    pol_supp = validate(
        "ledger.supplement.policy_update",
        {
            "schema": "wwaa-poc/ledger.supplement.policy_update/1",
            "policy_update": journal_policy_body,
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
            supplement=pol_supp,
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
    registration and verify that ``proposal.transactions`` and all sub-state
    digests match byte for byte.

    Enforces Ruling 12:
    - Auxiliary unsigned ``key``/``keyset`` envelopes bind strictly to the
      immediately following policy carrier envelope (finding 15).
    - Registration envelopes (observations, royalty policies, use receipts,
      mandates, signed bodies) execute in exact block order and mutate ``meta``
      covered by the ``registry`` compartment digest (findings 7, 12, 14).
    - Ledger-principal time-limit hold defaults and elapsed bond slashes are
      independently derived from ``journal.due_holds()`` and due frozen bonds
      at ``journal.clock()`` (findings 9, 13).
    """
    seq = parse_index(proposal.body["sequence"])
    if seq == 0:
        planned = genesis_operations(genesis, meta)
        return _apply_and_verify_txs(journal, meta, planned, proposal.transactions)

    validated_envs = [validate("wwap.envelope", dict(raw_env)) for raw_env in proposal.envelopes]
    proposed_txs = proposal.transactions
    tx_cursor = 0
    env_cursor = 0
    applied_wire: list[dict[str, Any]] = []
    pending_aux_keys: dict[str, dict[str, Any]] = {}
    pending_aux_keysets: dict[str, dict[str, Any]] = {}
    ledger_id = LEDGER_PRINCIPAL

    while tx_cursor < len(proposed_txs):
        ptx = proposed_txs[tx_cursor]
        op = LedgerOp(ptx["op"])

        # 1. Clock tick (ledger-principal).
        if op is LedgerOp.CLOCK_ADVANCE:
            if ptx["principal_id"] != ledger_id:
                raise TranslationRejected(
                    ReasonCode.PRINCIPAL_MISMATCH,
                    "CLOCK_ADVANCE must carry the ledger principal",
                )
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
                    "principal_id": ledger_id,
                    "payload_digest": p_digest,
                    "reversal_of": ptx["reversal_of"],
                    "decision_ref": ptx["decision_ref"],
                    "postings": [],
                },
                payload=payload,
                supplement=None,
            )
            applied_wire.extend(_apply_and_verify_txs(journal, meta, [planned_one], [ptx]))
            tx_cursor += 1
            continue

        # 2. Automatic ledger-principal time-limit hold default (Ruling 12, findings 9/13).
        if ptx["principal_id"] == ledger_id and op in (LedgerOp.HOLD_SETTLE, LedgerOp.HOLD_RELEASE):
            cur_epoch = journal.clock()
            matched_default: PlannedTx | None = None
            for due_hold in journal.due_holds():
                if due_hold.frozen_slice != 0 and not (
                    due_hold.default_action == "settle" and due_hold.frozen_slice < due_hold.principal
                ):
                    continue
                if (op is LedgerOp.HOLD_SETTLE and due_hold.default_action != "settle") or (
                    op is LedgerOp.HOLD_RELEASE and due_hold.default_action != "release"
                ):
                    continue
                candidate = _plan_due_hold_default(
                    due_hold,
                    epoch=cur_epoch,
                    genesis=genesis,
                    meta=meta.clone(),
                    tx_id=ptx["tx_id"],
                    idem_key=ptx["idem_key"],
                )
                if candidate.tx_header["payload_digest"] == ptx["payload_digest"]:
                    # Re-run against live meta so utilization events are marked identically.
                    matched_default = _plan_due_hold_default(
                        due_hold,
                        epoch=cur_epoch,
                        genesis=genesis,
                        meta=meta,
                        tx_id=ptx["tx_id"],
                        idem_key=ptx["idem_key"],
                    )
                    break
            if matched_default is None:
                raise TranslationRejected(
                    ReasonCode.PAYLOAD_DIGEST_MISMATCH,
                    f"ledger-principal {op.value} {ptx['tx_id']!r} does not match any due hold at epoch {cur_epoch}",
                )
            applied_wire.extend(_apply_and_verify_txs(journal, meta, [matched_default], [ptx]))
            tx_cursor += 1
            continue

        # 3. Automatic ledger-principal bond slash after response window elapses.
        if ptx["principal_id"] == ledger_id and op is LedgerOp.BOND_SLASH:
            cur_epoch = journal.clock()
            matched_slash: PlannedTx | None = None
            for bond in journal.bonds():
                if (
                    bond.freeze_decision is None
                    or bond.freeze_epoch is None
                    or bond.frozen_booked <= 0
                    or cur_epoch < bond.freeze_epoch + bond.response_window
                ):
                    continue
                candidate = _plan_due_bond_slash(
                    bond,
                    epoch=cur_epoch,
                    genesis=genesis,
                    tx_id=ptx["tx_id"],
                    idem_key=ptx["idem_key"],
                )
                if candidate.tx_header["payload_digest"] == ptx["payload_digest"]:
                    matched_slash = candidate
                    break
            if matched_slash is None:
                raise TranslationRejected(
                    ReasonCode.PAYLOAD_DIGEST_MISMATCH,
                    f"ledger-principal BOND_SLASH {ptx['tx_id']!r} does not match any due frozen bond",
                )
            applied_wire.extend(_apply_and_verify_txs(journal, meta, [matched_slash], [ptx]))
            tx_cursor += 1
            continue

        # 4. Envelope-backed transaction (consuming any preceding aux/registration envelopes).
        advanced = False
        while env_cursor < len(validated_envs):
            env = validated_envs[env_cursor]
            env_cursor += 1
            etype = env["type"]

            if etype == "key" and not env["att"]:
                kid = digest_text(record_digest("key", env["payload"]))
                pending_aux_keys[kid] = dict(env["payload"])
                continue
            if etype == "keyset" and not env["att"]:
                kcommit = digest_text(record_digest("keyset", env["payload"]))
                pending_aux_keysets[kcommit] = dict(env["payload"])
                continue

            if etype in ("auth.policy_update", "client.rebind"):
                if len(env["att"]) != 1:
                    raise TranslationRejected(
                        ReasonCode.EVIDENCE_SIGNATURE_INVALID,
                        "policy update envelope must have one cold-root signature",
                    )
                scoped_keys = dict(pending_aux_keys)
                scoped_keysets = dict(pending_aux_keysets)
                pending_aux_keys.clear()
                pending_aux_keysets.clear()
                target_ks = (
                    scoped_keysets.get(env["payload"].get("keyset_commitment", ""))
                    if etype == "auth.policy_update"
                    else None
                )
                if etype == "client.rebind" and scoped_keysets:
                    raise TranslationRejected(
                        ReasonCode.POLICY_UPDATE_NOT_COLD_ROOT,
                        "client.rebind proposal must not carry an unsigned keyset envelope",
                    )
                plan = verify_and_plan_policy_update(
                    record_type=etype,
                    body=env["payload"],
                    signature=env["att"][0],
                    new_keyset=target_ks,
                    new_keys=scoped_keys,
                    idempotency_key=ptx["idem_key"],
                    genesis=genesis,
                    journal=journal,
                    meta=meta,
                    checkpoint_anchor=checkpoint_anchor,
                )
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
                advanced = True
                break

            if pending_aux_keys or pending_aux_keysets:
                raise TranslationRejected(
                    ReasonCode.UNTYPED_PROPOSAL,
                    "stray unsigned key/keyset envelope not followed by a policy update",
                )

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
                # Co-batched registration envelope executed before a transaction; keep scanning.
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
            applied_wire.extend(_apply_and_verify_txs(journal, meta, aligned_list, slice_proposed))
            tx_cursor += n_tx
            advanced = True
            break

        if not advanced:
            raise TranslationRejected(
                ReasonCode.UNTYPED_PROPOSAL,
                f"proposal transaction {ptx['tx_id']!r} has no backing signed envelope",
            )

    # Consume any trailing registration envelopes (including registration-only blocks).
    if pending_aux_keys or pending_aux_keysets:
        raise TranslationRejected(
            ReasonCode.UNTYPED_PROPOSAL,
            "trailing unsigned key/keyset envelope without policy update",
        )
    while env_cursor < len(validated_envs):
        env = validated_envs[env_cursor]
        env_cursor += 1
        env_op_id = str(env["att"][0]["ctx"]["operation_id"]) if env["att"] else "reg"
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
        if result.replayed:
            raise TranslationRejected(
                ReasonCode.NONCE_REPLAY,
                f"duplicate/replayed transaction {prop['tx_id']!r} inside block proposal",
            )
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
    "plan_and_apply_clock_advance",
    "plan_clock_advance",
    "reexecute_proposal_transactions",
    "replica_substates",
    "verify_and_plan_envelope",
    "verify_and_plan_policy_update",
]

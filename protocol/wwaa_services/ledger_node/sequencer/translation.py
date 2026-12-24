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
- Contract Amendments 2 through 6 (Rulings 11, 14, 16, 18) are adopted in full:
  frozen journal supplement records (``ledger.supplement.*``), explicit
  ``default_action``, ``claim_window_epochs``, and ``settle_slot`` on
  ``terms.holds[]``, ``signed.context.mandate_digest``,
  ``auth.mandate.delegate_key_id``, ``LEDGER_PRINCIPAL``, inline equivocation
  bodies, and ``OPERATION_ID_MISMATCH``. All prior stand-ins have been deleted.

This module never imports ``wwaa_core.crypto_pq.secret``.
"""

from __future__ import annotations

import copy
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from wwaa_core.actions import ActionKind
from wwaa_core.canonical import (
    CanonicalError,
    dumps,
    format_amount,
    format_index,
    parse_amount,
    parse_hex,
    parse_index,
)
from wwaa_core.crypto_pq import SIG_SUITES, SUITE_SLH_DSA_128F
from wwaa_core.crypto_pq.public import verify as pq_verify
from wwaa_core.demurrage_q64 import Account, value_at
from wwaa_core.dst import digest, digest_text, parse_digest_text, tag_for
from wwaa_core.errors import Decision, ReasonCode
from wwaa_core.types import SchemaError, record_digest, validate
from wwaa_core.types.ledger import LEDGER_PRINCIPAL
from wwaa_core.types.signing import SignPurpose
from wwaa_core.vouch.bond import BondTerms, scheduled_loss
from wwaa_core.vouch.holds import (
    MAX_FUNDED_EPOCHS,
    Hold,
    carry_buffer,
    refund_on_breach,
    release_around_slice,
)
from wwaa_core.vouch.holds import release as vouch_release
from wwaa_core.vouch.royalty import PolicyWeight, RoyaltyPolicy
from wwaa_core.wwap import (
    AccountSnapshot,
    MemoryNonceStore,
    NonceStore,
    unsigned_envelope,
    verify_cosigned,
    verify_envelope,
)
from wwaa_ledger.apply import ApplyResult
from wwaa_ledger.checkpoint import canonical_leaf_bytes
from wwaa_ledger.evidence import checkpoint_coordinate, verify_equivocation_evidence
from wwaa_ledger.handlers.books import kind_of
from wwaa_ledger.handlers.policy import unresolved_effects_digest
from wwaa_ledger.journal import Journal, JournalError
from wwaa_ledger.quorum import SigningProfile
from wwaa_ledger.sql.effects import HoldDraft
from wwaa_ledger.state import substate_digests
from wwaa_ledger.txtypes import PAYLOAD_TYPE, LedgerOp, is_account_ref

from wwaa_services.bootstrap.genesis import Genesis
from wwaa_services.ledger_node.contract import ValidatorProposalRequest

LEDGER_DERIVED_ID_PREFIX = "sys:"
CALLER_DERIVED_ID_PREFIX = "op:"


class TranslationRejected(Exception):
    """Deterministic domain or verification refusal with a frozen ``ReasonCode``."""

    def __init__(
        self,
        reason: ReasonCode,
        detail: str,
        *,
        authenticated: bool = False,
    ) -> None:
        self.reason = reason
        self.detail = detail
        self.authenticated = authenticated
        super().__init__(detail)


class TranslationIndeterminate(Exception):
    """Non-final indeterminate verification outcome (e.g. stale watermark / future policy epoch)."""

    def __init__(self, reason: ReasonCode, detail: str) -> None:
        self.reason = reason
        self.detail = detail
        super().__init__(detail)


def validate_caller_operation_id(operation_id: str) -> None:
    """Refuse caller operation ids inside the reserved ledger-derived namespace (Ruling 18 R2)."""
    if operation_id.lower().startswith(LEDGER_DERIVED_ID_PREFIX):
        raise TranslationRejected(
            ReasonCode.GRANT_RESTRICTED,
            f"caller operation_id {operation_id!r} uses reserved prefix {LEDGER_DERIVED_ID_PREFIX!r}",
            authenticated=False,
        )


def derive_system_tx_id(kind: str, *parts: str) -> str:
    """Derive a collision-free ledger-derived tx id in the reserved ``sys:`` namespace (R2)."""
    raw = digest(
        tag_for("ledger.transaction"),
        dumps({"kind": kind, "parts": list(parts)}),
    ).hex()
    clean_kind = "".join(ch if ch.isalnum() or ch in "._-" else "-" for ch in kind.lower())
    return f"{LEDGER_DERIVED_ID_PREFIX}{clean_kind}:{raw[:32]}"


def derive_caller_tx_id(
    account_scope: str,
    kind: str,
    caller_op_id: str,
    *parts: str,
) -> str:
    """Derive a collision-free ledger-owned tx id / idem key in the ``op:`` namespace (Ruling 20).

    Scoped to ``account_scope`` and derived strictly from signed envelope fields
    so callers can never collide with ``sys:`` ledger-derived ids and validators
    independently re-derive every identifier without copying from the proposal.
    """
    raw = digest(
        tag_for("ledger.transaction"),
        dumps(
            {
                "ns": "caller",
                "account_scope": account_scope,
                "kind": kind,
                "caller_op_id": caller_op_id,
                "parts": list(parts),
            }
        ),
    ).hex()
    clean_kind = "".join(ch if ch.isalnum() or ch in "._-" else "-" for ch in kind.lower())
    return f"{CALLER_DERIVED_ID_PREFIX}{clean_kind}:{raw[:32]}"


def derive_op_store_key(account_scope: str, operation_id: str) -> str:
    """Derive an account-scoped storage key for ``SequencerStore.operations`` (Ruling 20 S14)."""
    raw = digest(
        tag_for("ledger.transaction"),
        dumps({"ns": "op_store", "account_scope": account_scope, "operation_id": operation_id}),
    ).hex()
    return f"opk:{raw[:48]}"


def derive_idem_store_key(account_scope: str, idempotency_key: str) -> str:
    """Derive an account-scoped storage key for HTTP ``Idempotency-Key`` (Ruling 20 S14)."""
    raw = digest(
        tag_for("ledger.transaction"),
        dumps(
            {
                "ns": "idem_store",
                "account_scope": account_scope,
                "idempotency_key": idempotency_key,
            }
        ),
    ).hex()
    return f"idk:{raw[:48]}"


def _evidence_item_parts(item: Any) -> tuple[str, Any]:
    """Return ``(record_type, body)`` from a ``LedgerEvidenceItem`` or mapping."""
    if isinstance(item, Mapping):
        return str(item.get("record_type", "")), item.get("body")
    return str(getattr(item, "record_type", "")), getattr(item, "body", None)


def _extract_cosigned_from_evidence(evidence: Sequence[Any]) -> dict[str, Any]:
    """Extract and validate one co-signed observation from ``LedgerOpRequest.evidence`` (CR-LEDGER-02)."""
    if not evidence:
        raise TranslationRejected(
            ReasonCode.COSIGN_MISSING,
            "unsigned HOLD_SETTLE requires co-signed observation evidence",
            authenticated=False,
        )
    if len(evidence) != 1:
        raise TranslationRejected(
            ReasonCode.UNTYPED_PROPOSAL,
            "unsigned HOLD_SETTLE accepts exactly one co-signed observation evidence item",
            authenticated=False,
        )
    record_type, body = _evidence_item_parts(evidence[0])
    if not isinstance(body, Mapping):
        raise TranslationRejected(
            ReasonCode.UNTYPED_PROPOSAL,
            "evidence item body must be a JSON object",
            authenticated=False,
        )
    try:
        if record_type == "obs.cosigned":
            return validate("obs.cosigned", dict(body))
        if record_type == "wwap.envelope":
            ev_env = validate("wwap.envelope", dict(body))
            if ev_env["type"] == "obs.cosigned":
                return validate("obs.cosigned", dict(ev_env["payload"]))
            if ev_env["type"] == "obs.statement" and len(ev_env["att"]) == 2:
                return validate(
                    "obs.cosigned",
                    {
                        "schema": "wwaa-poc/obs.cosigned/1",
                        "statement": ev_env["payload"],
                        "att": ev_env["att"],
                    },
                )
    except (SchemaError, CanonicalError, ValueError) as exc:
        raise TranslationRejected(
            ReasonCode.UNTYPED_PROPOSAL,
            f"invalid observation evidence: {exc}",
            authenticated=False,
        ) from exc
    raise TranslationRejected(
        ReasonCode.COSIGN_MISSING,
        f"evidence item of type {record_type!r} is not a co-signed observation",
        authenticated=False,
    )


def _obs_blocks_from_envelope(obs_env: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    """Extract the two signature blocks from a stored observation carrier envelope."""
    etype = obs_env.get("type")
    if etype == "obs.statement":
        att = obs_env.get("att")
        return list(att) if isinstance(att, list) else []
    if etype == "obs.cosigned":
        payload = obs_env.get("payload")
        if isinstance(payload, Mapping) and isinstance(payload.get("att"), list):
            return list(payload["att"])
    return []


def extract_envelope_scope(
    envelope: Mapping[str, Any],
    *,
    evidence: Sequence[Any] = (),
) -> tuple[str, str | None]:
    """Return ``(account_scope, record_digest_key_seed)`` for an inbound envelope (Ruling 20 S7/S14).

    - Single-signer envelopes scope to ``acct:<account_id>``.
    - Cold-root-signed ``auth.mandate`` scopes to ``acct:<principal_id>`` with
      record-digest seed ``mandate:<principal_id>:<mandate_digest>`` so
      re-registration is idempotent by record digest scoped to that account.
    - Multi-signature ``obs.statement`` (2 signatures) scopes to
      ``multi:obs.statement:<sorted_pair>`` with record-digest seed ``obs.statement:<stmt_digest>``.
    - Bilateral ``dispute.disposition`` (2 signatures) scopes to the sorted signer pair.
    - Unsigned ``vouch.instruction`` ``HOLD_SETTLE`` with co-signed observation
      ``evidence`` (Ruling 19 / CR-LEDGER-02) scopes to ``evidence:hold_settle:<sorted_pair>``.
    - Malformed / unsigned envelopes without valid evidence return ``("unauthenticated", None)``.
    """
    if not isinstance(envelope, Mapping):
        return "unauthenticated", None
    raw_type = envelope.get("type")
    raw_payload = envelope.get("payload")
    raw_att = envelope.get("att")
    if not isinstance(raw_type, str) or not isinstance(raw_att, list):
        return "unauthenticated", None

    if (
        raw_type == "vouch.instruction"
        and not raw_att
        and isinstance(raw_payload, Mapping)
        and raw_payload.get("op") == LedgerOp.HOLD_SETTLE.value
        and len(evidence) == 1
    ):
        rec_type, ev_body = _evidence_item_parts(evidence[0])
        ev_att: Any = None
        ev_stmt: Any = None
        if rec_type == "obs.cosigned" and isinstance(ev_body, Mapping):
            ev_att = ev_body.get("att")
            ev_stmt = ev_body.get("statement")
        elif rec_type == "wwap.envelope" and isinstance(ev_body, Mapping):
            if ev_body.get("type") == "obs.cosigned" and isinstance(ev_body.get("payload"), Mapping):
                ev_att = ev_body["payload"].get("att")
                ev_stmt = ev_body["payload"].get("statement")
            elif ev_body.get("type") == "obs.statement":
                ev_att = ev_body.get("att")
                ev_stmt = ev_body.get("payload")
        if isinstance(ev_att, list) and len(ev_att) == 2:
            ev_accts: list[str] = []
            for blk in ev_att:
                if isinstance(blk, Mapping) and isinstance(blk.get("ctx"), Mapping):
                    acct = blk["ctx"].get("account_id")
                    if isinstance(acct, str) and acct:
                        ev_accts.append(acct)
            if len(ev_accts) == 2 and ev_accts[0] != ev_accts[1]:
                ev_scope = f"evidence:hold_settle:{','.join(sorted(ev_accts))}"
                hold_id_val = raw_payload.get("hold_id")
                if isinstance(hold_id_val, str) and hold_id_val and isinstance(ev_stmt, Mapping):
                    try:
                        s_val = validate("obs.statement", dict(ev_stmt))
                        s_dig = digest_text(record_digest("obs.statement", s_val))
                        return ev_scope, f"evidence:hold_settle:{hold_id_val}:{s_dig}"
                    except (SchemaError, CanonicalError, ValueError):
                        return ev_scope, None
                return ev_scope, None
        return "unauthenticated", None

    if not raw_att:
        return "unauthenticated", None

    if raw_type == "auth.mandate" and isinstance(raw_payload, Mapping):
        principal = raw_payload.get("principal_id")
        if isinstance(principal, str) and principal:
            try:
                validated = validate("auth.mandate", dict(raw_payload))
                m_dig = digest_text(record_digest("auth.mandate", validated))
                return f"acct:{principal}", f"mandate:{principal}:{m_dig}"
            except (SchemaError, CanonicalError, ValueError):
                return f"acct:{principal}", None
        return "unauthenticated", None

    if raw_type == "obs.statement" and len(raw_att) == 2 and isinstance(raw_payload, Mapping):
        accts: list[str] = []
        for blk in raw_att:
            if isinstance(blk, Mapping) and isinstance(blk.get("ctx"), Mapping):
                acct = blk["ctx"].get("account_id")
                if isinstance(acct, str) and acct:
                    accts.append(acct)
        if len(accts) != 2:
            return "unauthenticated", None
        pair_scope = f"multi:obs.statement:{','.join(sorted(accts))}"
        try:
            validated = validate("obs.statement", dict(raw_payload))
            s_dig = digest_text(record_digest("obs.statement", validated))
            return pair_scope, f"obs.statement:{s_dig}"
        except (SchemaError, CanonicalError, ValueError):
            return pair_scope, None

    if raw_type == "dispute.disposition" and len(raw_att) == 2:
        accts: list[str] = []
        for blk in raw_att:
            if isinstance(blk, Mapping) and isinstance(blk.get("ctx"), Mapping):
                acct = blk["ctx"].get("account_id")
                if isinstance(acct, str) and acct:
                    accts.append(acct)
        if len(accts) == 2:
            return f"bilateral:{','.join(sorted(accts))}", None
        return "unauthenticated", None

    if len(raw_att) == 1:
        blk = raw_att[0]
        if isinstance(blk, Mapping) and isinstance(blk.get("ctx"), Mapping):
            acct = blk["ctx"].get("account_id")
            if isinstance(acct, str) and acct:
                return f"acct:{acct}", None
    return "unauthenticated", None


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
    rights_records: dict[str, dict[str, Any]] = field(default_factory=dict)
    use_receipts: dict[str, dict[str, Any]] = field(default_factory=dict)
    used_utilization_events: set[str] = field(default_factory=set)
    rights_fee_charged_holds: set[str] = field(default_factory=set)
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
            rights_records=copy.deepcopy(self.rights_records),
            use_receipts=copy.deepcopy(self.use_receipts),
            used_utilization_events=set(self.used_utilization_events),
            rights_fee_charged_holds=set(self.rights_fee_charged_holds),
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
            "account_policy_states": self.account_policy_states,
            "account_keysets": self.account_keysets,
            "account_keys": self.account_keys,
            "delegate_bindings": self.delegate_bindings,
            "writer_fences": self.writer_fences,
            "last_external_update": self.last_external_update,
            "genesis_update_digests": self.genesis_update_digests,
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
            "rights_fee_charged_holds": sorted(self.rights_fee_charged_holds),
            "registered_mandates": self.registered_mandates,
            "signed_bodies": self.signed_bodies,
            "equivocation_findings": sorted(
                [kid, d0, d1] for kid, d0, d1 in self.equivocation_findings
            ),
            "decision_holds": self.decision_holds,
            "nonces": sorted([kid, nonce] for kid, nonce in self.nonces),
        }
        # Preserve the existing checkpoint preimage until the first publication.
        if self.rights_records:
            doc["rights_records"] = self.rights_records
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
            "rights_records": copy.deepcopy(self.rights_records),
            "use_receipts": copy.deepcopy(self.use_receipts),
            "used_utilization_events": sorted(self.used_utilization_events),
            "rights_fee_charged_holds": sorted(self.rights_fee_charged_holds),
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
            rights_records=copy.deepcopy(dict(data.get("rights_records", {}))),
            use_receipts=copy.deepcopy(dict(data["use_receipts"])),
            used_utilization_events=set(data["used_utilization_events"]),
            rights_fee_charged_holds=set(data.get("rights_fee_charged_holds", ())),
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


def _hold_line_for(pinned: PinnedTermsRecord, hold_id: str) -> dict[str, Any]:
    """Return the ``terms.holds[]`` entry for ``hold_id``."""
    for line in pinned.terms.get("holds", []):
        if str(line["hold_id"]) == hold_id:
            return line
    raise TranslationRejected(
        ReasonCode.TERMS_NOT_PINNED,
        f"hold {hold_id!r} not found in pinned terms",
    )


def _find_unused_rights_split(
    pinned: PinnedTermsRecord,
    meta: ReplicaMetadata,
    *,
    consume: bool,
    measurements_digest: str | None = None,
) -> tuple[bool, dict[str, Any] | None]:
    """Resolve rights dependency split in canonical receipt-digest order (R3/R10).

    Returns ``(rights_ok, supplement)``:
    - When ``terms.rights_dependencies`` is empty: ``(True, None)``.
    - When a rights dependency exists and a registered ``royalty_policy`` plus an
      unused matching ``rights.use_receipt`` exist (smallest receipt digest first):
      marks the utilization event used (if ``consume``) and returns ``(True, supplement)``.
    - Otherwise returns ``(False, None)``.
    """
    rights_deps = pinned.terms.get("rights_dependencies", [])
    if not rights_deps:
        return True, None
    if len(rights_deps) > 1:
        return False, None
    dep = rights_deps[0]
    rpol_digest = str(dep["royalty_policy_digest"])
    bom_digest = str(dep["bom_revision_digest"])
    policy = meta.royalty_policies.get(rpol_digest)
    if (policy is None or policy["license_digest"] != dep["license_digest"]
            or policy["bom_revision_digest"] != bom_digest or dep["payer_account_id"] != pinned.payer_id):
        return False, None
    # R3: scan receipts in deterministic digest order, skipping already-consumed events.
    for rec_digest, receipt in sorted(meta.use_receipts.items()):
        if (
            receipt["royalty_policy_digest"] == rpol_digest
            and receipt["bom_revision_digest"] == bom_digest
        ):
            util_id = str(receipt["utilization_event_digest"])
            if "asset_id" in policy:
                # Only this exact use, not another customer's unused receipt
                # for the same procedure, can satisfy the observation.
                event = meta.rights_records.get(util_id, {}).get("body")
                if not event or event["schema"] != "wwaa-poc/rights.utilization_event/1":
                    continue
                result = meta.rights_records.get(event["result_digest"], {}).get("body")
                if not result or result["schema"] != "wwaa-poc/completion.attestation/1":
                    continue
                if (event["actor_authority_id"] != pinned.payee_id
                        or result["predicate_digest"] != pinned.terms["completion_predicate_digest"]
                        or result["inputs_digest"] != pinned.term_cid):
                    continue
                # An automatic default lacks an observation. Explicit settlement
                # additionally requires both parties to name this use receipt.
                if measurements_digest is not None and measurements_digest != rec_digest:
                    continue
            if util_id not in meta.used_utilization_events:
                if consume:
                    meta.used_utilization_events.add(util_id)
                supp = validate(
                    "ledger.supplement.hold_settle",
                    {
                        "schema": "wwaa-poc/ledger.supplement.hold_settle/1",
                        "fee": str(dep["fee"]),
                        "weights": _build_royalty_weights(policy),
                    },
                )
                return True, supp
    return False, None


def _plan_due_hold_default(
    hold_row: HoldDraft,
    *,
    epoch: int,
    genesis: Genesis,
    meta: ReplicaMetadata,
    tx_id: str | None = None,
    idem_key: str | None = None,
) -> PlannedTx:
    """Build the deterministic ledger-principal time-limit default tx for ``hold_row`` (R1/R2/R10).

    Handles both unfrozen holds (``frozen_slice == 0``) and the undisputed
    remainder of a partial-slice hold (``0 < frozen_slice < principal``).
    For a rights-dependent ``settle`` default with no unused use receipt,
    executes as ``release`` instead of failing or silently skipping the fee (R10).
    """
    pinned = meta.pinned_terms.get(hold_row.term_cid)
    if pinned is None:
        raise TranslationRejected(
            ReasonCode.TERMS_NOT_PINNED,
            f"pinned terms missing for due hold {hold_row.hold_id!r}",
        )
    ledger_id = LEDGER_PRINCIPAL
    exhausted = hold_row.principal - hold_row.frozen_slice

    if hold_row.default_action == "settle" and exhausted > 0:
        rights_ok, supplement = _find_unused_rights_split(pinned, meta, consume=False)
        fee_fits = supplement is None or parse_amount(supplement["fee"]) <= exhausted
        if rights_ok and fee_fits:
            # Consume receipt now that we are committing to settle, and record fee charged per hold (S3).
            _, supplement = _find_unused_rights_split(pinned, meta, consume=True)
            if supplement is not None:
                meta.rights_fee_charged_holds.add(hold_row.hold_id)
            derived_id = derive_system_tx_id("time-limit-settle", hold_row.hold_id, str(epoch))
            final_tx_id = tx_id or derived_id
            final_idem = idem_key or derived_id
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

    # default_action == "release" OR R10 rights fallback to release.
    release = release_around_slice if hold_row.frozen_slice else vouch_release
    payer_return = release(_as_vouch_hold(hold_row), epoch).payer_amount
    derived_id = derive_system_tx_id("time-limit-release", hold_row.hold_id, str(epoch))
    final_tx_id = tx_id or derived_id
    final_idem = idem_key or derived_id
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
            "amount": format_amount(payer_return),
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


def _plan_due_slice_default(
    hold_row: HoldDraft,
    *,
    epoch: int,
    genesis: Genesis,
    meta: ReplicaMetadata,
    tx_id: str | None = None,
    idem_key: str | None = None,
) -> PlannedTx:
    """Build the ledger-principal default tx for a frozen-only slice at ``slice_limit`` (R1/R2/R10)."""
    assert hold_row.frozen_slice > 0 and hold_row.principal == hold_row.frozen_slice
    assert hold_row.frozen_account is not None
    pinned = meta.pinned_terms.get(hold_row.term_cid)
    if pinned is None:
        raise TranslationRejected(
            ReasonCode.TERMS_NOT_PINNED,
            f"pinned terms missing for due frozen slice {hold_row.hold_id!r}",
        )
    ledger_id = LEDGER_PRINCIPAL

    if hold_row.default_action == "settle":
        # Ruling 20 (S3): a rights fee is charged at most once per hold line; if the line's
        # fee was already charged on an earlier remainder settle, dispose the slice to the payee
        # without consuming a second receipt or charging a second fee.
        fee_already_charged = hold_row.hold_id in meta.rights_fee_charged_holds
        if fee_already_charged:
            rights_ok, supplement = True, None
        else:
            rights_ok, supplement = _find_unused_rights_split(pinned, meta, consume=False)
        if rights_ok and supplement is not None:
            _, supplement = _find_unused_rights_split(pinned, meta, consume=True)
            assert supplement is not None
            # The remainder can have been released without its fee, for lack of a receipt, before
            # one arrived. The slice then bears the fee, but never more than its own principal.
            if parse_amount(supplement["fee"]) > hold_row.frozen_slice:
                supplement = validate(
                    "ledger.supplement.hold_settle",
                    {
                        "schema": "wwaa-poc/ledger.supplement.hold_settle/1",
                        "fee": format_amount(hold_row.frozen_slice),
                        "weights": supplement["weights"],
                    },
                )
            meta.rights_fee_charged_holds.add(hold_row.hold_id)
            derived_id = derive_system_tx_id("slice-limit-settle", hold_row.hold_id, str(epoch))
            final_tx_id = tx_id or derived_id
            final_idem = idem_key or derived_id
            basis = digest_text(
                digest(
                    tag_for("ledger.payload.hold_settle"),
                    f"slice-limit:{hold_row.hold_id}:{epoch}".encode("ascii"),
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
                    "amount": format_amount(hold_row.frozen_slice),
                    "basis_digest": basis,
                },
            )
            p_digest = digest_text(record_digest(PAYLOAD_TYPE[LedgerOp.HOLD_SETTLE], settle_payload))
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
        elif rights_ok and supplement is None:
            # Settle default with no rights dependency -> dispose full frozen slice to payee.
            derived_id = derive_system_tx_id("slice-limit-dispose-settle", hold_row.hold_id, str(epoch))
            final_tx_id = tx_id or derived_id
            final_idem = idem_key or derived_id
            disp_digest = digest_text(
                digest(
                    tag_for("ledger.payload.hold_dispose"),
                    f"slice-limit-settle:{hold_row.hold_id}:{epoch}".encode("ascii"),
                )
            )
            disp_payload = validate(
                PAYLOAD_TYPE[LedgerOp.HOLD_DISPOSE],
                {
                    "schema": f"wwaa-poc/{PAYLOAD_TYPE[LedgerOp.HOLD_DISPOSE]}/1",
                    "asset_id": hold_row.asset_id,
                    "exponent": genesis.ledger.exponent,
                    "hold_id": hold_row.hold_id,
                    "disposition_digest": disp_digest,
                    "frozen_account": hold_row.frozen_account,
                    "amount": format_amount(hold_row.frozen_slice),
                },
            )
            supp = validate(
                "ledger.supplement.hold_dispose",
                {
                    "schema": "wwaa-poc/ledger.supplement.hold_dispose/1",
                    "payer_principal": "0",
                    "payee_principal": format_amount(hold_row.frozen_slice),
                    "payee_account": f"spendable:{pinned.payee_id}",
                },
            )
            p_digest = digest_text(record_digest(PAYLOAD_TYPE[LedgerOp.HOLD_DISPOSE], disp_payload))
            return PlannedTx(
                tx_header={
                    "schema": "wwaa-poc/ledger.transaction/1",
                    "tx_id": final_tx_id,
                    "op": LedgerOp.HOLD_DISPOSE.value,
                    "idem_key": final_idem,
                    "principal_id": ledger_id,
                    "payload_digest": p_digest,
                    "reversal_of": None,
                    "decision_ref": None,
                    "postings": [],
                },
                payload=disp_payload,
                supplement=supp,
            )

    # default_action == "release" OR R10 rights fallback -> dispose full frozen slice to payer.
    derived_id = derive_system_tx_id("slice-limit-dispose-release", hold_row.hold_id, str(epoch))
    final_tx_id = tx_id or derived_id
    final_idem = idem_key or derived_id
    disp_digest = digest_text(
        digest(
            tag_for("ledger.payload.hold_dispose"),
            f"slice-limit-release:{hold_row.hold_id}:{epoch}".encode("ascii"),
        )
    )
    disp_payload = validate(
        PAYLOAD_TYPE[LedgerOp.HOLD_DISPOSE],
        {
            "schema": f"wwaa-poc/{PAYLOAD_TYPE[LedgerOp.HOLD_DISPOSE]}/1",
            "asset_id": hold_row.asset_id,
            "exponent": genesis.ledger.exponent,
            "hold_id": hold_row.hold_id,
            "disposition_digest": disp_digest,
            "frozen_account": hold_row.frozen_account,
            "amount": format_amount(hold_row.frozen_slice),
        },
    )
    supp = validate(
        "ledger.supplement.hold_dispose",
        {
            "schema": "wwaa-poc/ledger.supplement.hold_dispose/1",
            "payer_principal": format_amount(hold_row.frozen_slice),
            "payee_principal": "0",
        },
    )
    p_digest = digest_text(record_digest(PAYLOAD_TYPE[LedgerOp.HOLD_DISPOSE], disp_payload))
    return PlannedTx(
        tx_header={
            "schema": "wwaa-poc/ledger.transaction/1",
            "tx_id": final_tx_id,
            "op": LedgerOp.HOLD_DISPOSE.value,
            "idem_key": final_idem,
            "principal_id": ledger_id,
            "payload_digest": p_digest,
            "reversal_of": None,
            "decision_ref": None,
            "postings": [],
        },
        payload=disp_payload,
        supplement=supp,
    )


def _scheduled_bond_claim(bond: Any) -> int:
    """Use the same capped quadratic claim for the finding and later forfeiture."""
    return min(scheduled_loss(BondTerms(bond.loss_unit), bond.slashed_findings + 1), bond.cap_amount)


def _plan_due_bond_slash(
    bond_row: Any,
    *,
    epoch: int,
    genesis: Genesis,
    tx_id: str | None = None,
    idem_key: str | None = None,
) -> PlannedTx:
    """Build the deterministic ledger-principal ``BOND_SLASH`` after response window elapses (R2)."""
    assert bond_row.freeze_decision is not None
    findings = bond_row.slashed_findings + 1
    claim = _scheduled_bond_claim(bond_row)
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
    derived_id = derive_system_tx_id(
        "bond-slash",
        bond_row.bond_account,
        str(epoch),
        str(findings),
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


def _step_due_at_current_epoch(
    journal: Journal,
    meta: ReplicaMetadata,
    *,
    genesis: Genesis,
    apply_fn: Any,
) -> None:
    """Execute all due hold defaults, due frozen slices, and due bond slashes at ``journal.clock()``.

    Shared by BOTH the sequencer (``plan_and_apply_clock_advance``) and every
    validator (``reexecute_proposal_transactions``) so both derive the exact
    same sequence of transactions in canonical order (R1, R3, R9, R10).
    """
    cur_ep = journal.clock()
    # journal.holds() is ordered by hold_id (canonical order, R3).
    for hold in journal.holds():
        if hold.status != "open":
            continue
        # 1. At or past limit_epoch: close unfrozen hold OR undisputed remainder around slice.
        if hold.limit_epoch <= cur_ep:
            if hold.frozen_slice == 0 or hold.frozen_slice < hold.principal:
                ptx = _plan_due_hold_default(hold, epoch=cur_ep, genesis=genesis, meta=meta)
                apply_fn(ptx)
        # 2. Re-read hold (may now be frozen-only after step 1); check slice_limit.
        latest = journal.hold(hold.hold_id)
        if (
            latest is not None
            and latest.status == "open"
            and latest.frozen_slice > 0
            and latest.principal == latest.frozen_slice
        ):
            if latest.term_cid in meta.pinned_terms and cur_ep >= latest.funded_epoch:
                ptx_slice = _plan_due_slice_default(
                    latest, epoch=cur_ep, genesis=genesis, meta=meta
                )
                apply_fn(ptx_slice)

    # journal.bonds() is ordered by bond_account (canonical order, R3).
    for bond in journal.bonds():
        if (
            bond.freeze_decision is not None
            and bond.freeze_epoch is not None
            and bond.frozen_booked > 0
            and cur_ep >= bond.freeze_epoch + bond.response_window
        ):
            apply_fn(_plan_due_bond_slash(bond, epoch=cur_ep, genesis=genesis))


def plan_and_apply_clock_advance(
    journal: Journal,
    meta: ReplicaMetadata,
    *,
    hours: int,
    idempotency_key: str,
    genesis: Genesis,
) -> tuple[list[PlannedTx], list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    """Execute ``hours`` clock ticks on ``journal`` and ``meta``, running pinned defaults.

    Returns ``(planned_txs, wire_txs, journal_rows, clock_marker_envelopes)``.
    Each 1-hour tick produces an unsigned ``ledger.payload.clock_advance``
    marker envelope placed at exact arrival position in ``proposal.envelopes``
    so validators execute registrations, operations, and clock advances in one
    single canonical block order (Ruling 18 R1/R2/R3/R9/R10).
    """
    if type(hours) is not int or hours < 1:
        raise TranslationRejected(ReasonCode.UNTYPED_PROPOSAL, "hours must be a positive integer")

    from wwaa_core.merkle import hash_leaf

    planned_all: list[PlannedTx] = []
    wire_all: list[dict[str, Any]] = []
    jrows_all: list[dict[str, Any]] = []
    clock_envs: list[dict[str, Any]] = []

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

    for _step in range(hours):
        _step_due_at_current_epoch(journal, meta, genesis=genesis, apply_fn=_run_one)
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
        tx_id = derive_system_tx_id("clock", str(src), str(dst))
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
        clock_envs.append(
            validate(
                "wwap.envelope",
                {
                    "schema": "wwaa-poc/wwap.envelope/1",
                    "v": 1,
                    "type": PAYLOAD_TYPE[LedgerOp.CLOCK_ADVANCE],
                    "payload": clk_payload,
                    "att": [],
                },
            )
        )
        _step_due_at_current_epoch(journal, meta, genesis=genesis, apply_fn=_run_one)

    return planned_all, wire_all, jrows_all, clock_envs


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
        reference=row.reference,
        lien=Account(row.lien_booked, row.lien_ref),
        opened_epoch=row.opened_epoch,
        limit_epoch=row.limit_epoch,
        funded_epoch=row.funded_epoch,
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
    operation_id: str | None = None,
    genesis: Genesis,
    journal: Journal,
    meta: ReplicaMetadata,
    record_nonce: bool = True,
) -> tuple[dict[str, Any], dict[str, Any], str]:
    """Verify one inbound ``wwap.envelope`` against block-attested state (TP8 / R2 / Part A.5)."""
    if operation_id is not None:
        validate_caller_operation_id(operation_id)
    try:
        validated_env = validate("wwap.envelope", dict(envelope))
    except (SchemaError, CanonicalError, ValueError) as exc:
        raise TranslationRejected(ReasonCode.UNTYPED_PROPOSAL, str(exc), authenticated=False) from exc

    att = validated_env["att"]
    if len(att) != 1:
        raise TranslationRejected(
            ReasonCode.EVIDENCE_SIGNATURE_INVALID,
            "ledger operation envelope must carry exactly one signature block",
            authenticated=False,
        )
    ctx = att[0]["ctx"]
    signed_op_id = str(ctx["operation_id"])
    validate_caller_operation_id(signed_op_id)
    if operation_id is not None and signed_op_id != operation_id:
        raise TranslationRejected(
            ReasonCode.OPERATION_ID_MISMATCH,
            f"wrapper operation_id {operation_id!r} does not match signed context operation_id {signed_op_id!r}",
            authenticated=False,
        )
    account_id = str(ctx["account_id"])
    if ctx["execution_domain_digest"] != genesis.ledger.execution_domain_digest:
        raise TranslationRejected(
            ReasonCode.EVIDENCE_SIGNATURE_INVALID,
            "envelope execution_domain_digest does not match genesis",
            authenticated=False,
        )
    snapshot = meta.envelope_snapshot(account_id)
    if snapshot is None:
        raise TranslationRejected(
            ReasonCode.PRINCIPAL_MISMATCH,
            f"unknown or unattested account {account_id!r}",
            authenticated=False,
        )
    active_fence = meta.writer_fences.get(account_id)
    fenced = active_fence is not None and ctx["validity_and_fence"]["writer_fence"] != active_fence

    # Check the attested epoch and delegate before the writer fence (Act 4 RT3).
    # A fenced envelope may never consume a nonce, even with a valid signature.
    border = verify_envelope(
        validated_env,
        snapshot=snapshot,
        audience=genesis.ledger.issuer,
        ledger_epoch=journal.clock(),
        nonce_store=meta.nonce_store() if record_nonce and not fenced else MemoryNonceStore(),
    )
    if border.decision is Decision.INDETERMINATE:
        raise TranslationIndeterminate(
            _reason_from_border(border.reason_code),
            f"envelope verification indeterminate: {border.reason_code}",
        )
    if border.decision is not Decision.ALLOW or border.envelope is None:
        raise TranslationRejected(
            _reason_from_border(border.reason_code),
            f"envelope rejected by border check: {border.reason_code}",
            authenticated=False,
        )
    if fenced:
        raise TranslationRejected(
            ReasonCode.WRITER_FENCED,
            "envelope writer_fence does not match active writer fence",
            authenticated=False,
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
    """Verify both signatures on ``obs.cosigned`` strictly against block-attested state (Ruling 19).

    All Ruling 19 preconditions (reserved prefix, pinned terms exist, slot is
    declared on those terms, audience is the genesis ledger issuer, validity
    window, policy epoch, per-block writer fence, keyset membership, and exact
    pinned payer + payee signers) and both SLH-DSA signatures are verified
    BEFORE any nonce is recorded in ``meta.nonces``. Re-registering an already
    verified pair for the same statement digest and parties is idempotent.
    """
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

    # S1/R2: check reserved prefix on every block first so hostile sys: ids never halt.
    for block in blocks:
        validate_caller_operation_id(str(block["ctx"]["operation_id"]))

    statement = cosigned["statement"]
    subject_ref = str(statement["subject_ref"])
    obs_slot = str(statement.get("observation_slot") or statement["kind"])
    kind_slot = str(statement["kind"])

    # Ruling 19 guard (1a): pinned terms must exist BEFORE any nonce is recorded.
    pinned = meta.pinned_terms.get(subject_ref)
    if pinned is None:
        raise TranslationRejected(
            ReasonCode.TERMS_NOT_PINNED,
            f"observation subject_ref {subject_ref!r} does not name pinned terms",
        )

    # Ruling 19 guard (1b): observation slot must be declared on the pinned terms.
    declared_slots = tuple(str(s) for s in pinned.terms.get("observation_slots", ()))
    if obs_slot not in declared_slots:
        raise TranslationRejected(
            ReasonCode.SLOT_MISMATCH,
            f"observation slot {obs_slot!r} is not declared on pinned terms {subject_ref!r}",
        )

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
        win = ctx["validity_and_fence"]
        if ledger_epoch is not None:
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
        ctx_ep = parse_index(ctx["policy_epoch"])
        snap_ep = parse_index(ps["policy_epoch"])
        if ctx_ep > snap_ep:
            raise TranslationIndeterminate(
                ReasonCode.STATUS_WATERMARK_STALE,
                f"co-signer {acct_id!r} signed under future policy epoch {ctx_ep} > {snap_ep}",
            )
        if ctx_ep < snap_ep:
            raise TranslationRejected(
                ReasonCode.POLICY_EPOCH_SUPERSEDED,
                f"co-signer {acct_id!r} signed under stale policy epoch",
            )
        # Ruling 19: check writer fence per block, as the disposition path does.
        active_fence = meta.writer_fences.get(acct_id)
        if active_fence is not None and win["writer_fence"] != active_fence:
            raise TranslationRejected(
                ReasonCode.WRITER_FENCED,
                f"co-signer {acct_id!r} writer_fence does not match active writer fence",
            )
        if ctx["keyset_commitment"] != ps["keyset_commitment"]:
            raise TranslationRejected(ReasonCode.KEY_NOT_IN_KEYSET, "co-signer keyset commitment mismatch")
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

    # Ruling 19 guard (1c): the two signers must be exactly the pinned payer and payee.
    if set(signer_accounts) != {pinned.payer_id, pinned.payee_id}:
        raise TranslationRejected(
            ReasonCode.PRINCIPAL_MISMATCH,
            f"co-signers {sorted(signer_accounts)!r} must be pinned payer and payee "
            f"{sorted([pinned.payer_id, pinned.payee_id])!r}",
        )

    # Cryptographically verify BOTH blocks with an ephemeral NonceStore first so no nonce is
    # ever recorded in meta.nonces on any verification failure.
    effective_verifier = check_audience if check_audience is not None else genesis.ledger.issuer
    effective_epoch = ledger_epoch if ledger_epoch is not None else 0
    report = verify_cosigned(
        cosigned,
        slot=obs_slot,
        expected_key_ids=(signer_keys[0], signer_keys[1]),
        keys=attested_keys,
        ledger_epoch=effective_epoch,
        verifier_id=effective_verifier,
        nonce_store=MemoryNonceStore(),
        declared_slots=declared_slots,
    )
    if not report.ok:
        raise TranslationRejected(
            _reason_from_border(report.reason_code),
            f"co-signed observation verification failed: {report.reason_code}",
        )

    cosigned_digest = digest_text(record_digest("obs.cosigned", cosigned))
    statement_digest = digest_text(record_digest("obs.statement", statement))

    # Ruling 19: record nonces atomically ONLY after every guard and both signatures succeed.
    # Re-registering or settling with an already-registered pair for the same statement digest
    # and the same two parties is idempotent (never NONCE_REPLAY).
    if check_nonces:
        existing_obs = meta.verified_observations.get(statement_digest)
        already_registered_same_pair = (
            existing_obs is not None
            and set(existing_obs.account_ids) == set(signer_accounts)
        )
        incoming_nonces = [
            (str(blk["key_id"]), str(blk["ctx"]["nonce"])) for blk in blocks
        ]
        if already_registered_same_pair and existing_obs is not None:
            registered_nonces = {
                (str(b["key_id"]), str(b["ctx"]["nonce"]))
                for b in _obs_blocks_from_envelope(existing_obs.envelope)
                if isinstance(b, Mapping) and isinstance(b.get("ctx"), Mapping)
            }
            for pair in incoming_nonces:
                if pair not in registered_nonces and pair in meta.nonces:
                    raise TranslationRejected(
                        ReasonCode.NONCE_REPLAY,
                        "co-signature nonce already used on another operation",
                    )
            for pair in incoming_nonces:
                meta.nonces.add(pair)
        else:
            for pair in incoming_nonces:
                if pair in meta.nonces:
                    raise TranslationRejected(
                        ReasonCode.NONCE_REPLAY,
                        "co-signature nonce replay",
                    )
            for pair in incoming_nonces:
                meta.nonces.add(pair)

    return VerifiedObservationRecord(
        cosigned_digest=cosigned_digest,
        statement_digest=statement_digest,
        subject_ref=subject_ref,
        slot=obs_slot,
        kind=kind_slot,
        account_ids=(signer_accounts[0], signer_accounts[1]),
        signer_key_ids=(signer_keys[0], signer_keys[1]),
        envelope=copy.deepcopy(dict(carrier_envelope)),
    )


def _verify_mandate_registration(
    env: Mapping[str, Any],
    *,
    operation_id: str | None = None,
    genesis: Genesis,
    journal: Journal,
    meta: ReplicaMetadata,
) -> tuple[dict[str, Any], str]:
    """Verify a cold-root-signed ``auth.mandate`` registration envelope (R4/R5/Ruling 16).

    Returns ``(validated_mandate, mandate_digest)``.
    """
    if operation_id is not None:
        validate_caller_operation_id(operation_id)
    att = env["att"]
    if len(att) != 1:
        raise TranslationRejected(
            ReasonCode.EVIDENCE_SIGNATURE_INVALID,
            "mandate registration envelope must carry exactly one cold-root signature",
            authenticated=False,
        )
    sig_block = att[0]
    ctx = sig_block["ctx"]
    signed_op_id = str(ctx["operation_id"])
    validate_caller_operation_id(signed_op_id)
    mandate = validate("auth.mandate", dict(env["payload"]))
    account_id = str(mandate["principal_id"])

    ps = meta.account_policy_states.get(account_id)
    ks = meta.account_keysets.get(account_id)
    acct_keys = meta.account_keys.get(account_id)
    if ps is None or ks is None or acct_keys is None:
        raise TranslationRejected(
            ReasonCode.PRINCIPAL_MISMATCH,
            f"unknown principal {account_id!r}",
            authenticated=False,
        )

    cold_kid = str(ks["cold_root_key_id"])
    if sig_block["key_id"] != cold_kid:
        raise TranslationRejected(
            ReasonCode.POLICY_UPDATE_NOT_COLD_ROOT,
            "root mandate registration must be signed by the account's cold root key",
            authenticated=False,
        )
    cold_key_rec = acct_keys.get(cold_kid)
    if cold_key_rec is None:
        raise TranslationRejected(
            ReasonCode.KEY_NOT_IN_KEYSET,
            "cold root key record missing",
            authenticated=False,
        )

    if ctx["purpose"] != SignPurpose.ROOT_MANDATE.value:
        raise TranslationRejected(
            ReasonCode.GRANT_RESTRICTED,
            "root mandate registration must use purpose ROOT_MANDATE",
            authenticated=False,
        )
    if ctx["account_id"] != account_id:
        raise TranslationRejected(
            ReasonCode.PRINCIPAL_MISMATCH,
            "mandate signed context account mismatch",
            authenticated=False,
        )
    if ctx["execution_domain_digest"] != genesis.ledger.execution_domain_digest:
        raise TranslationRejected(
            ReasonCode.EVIDENCE_SIGNATURE_INVALID,
            "mandate execution_domain_digest mismatch",
            authenticated=False,
        )
    # Ruling 21 (T10): signed context audience must equal mandate["audience"] as the
    # builder sets it; the ledger issuer is NOT an accepted audience.
    mandate_audience = str(mandate["audience"])
    if mandate_audience == genesis.ledger.issuer or ctx["audience"] != mandate_audience:
        raise TranslationRejected(
            ReasonCode.RECIPIENT_NOT_ALLOWED,
            "mandate registration audience must equal mandate.audience and must not be the ledger issuer",
            authenticated=False,
        )
    ctx_epoch = parse_index(ctx["policy_epoch"])
    snap_epoch = parse_index(ps["policy_epoch"])
    if ctx_epoch > snap_epoch:
        raise TranslationIndeterminate(
            ReasonCode.STATUS_WATERMARK_STALE,
            "mandate signed under future policy epoch",
        )
    if ctx_epoch < snap_epoch:
        raise TranslationRejected(
            ReasonCode.POLICY_EPOCH_SUPERSEDED,
            "mandate signed under stale policy epoch",
            authenticated=False,
        )
    if ctx["keyset_commitment"] != ps["keyset_commitment"]:
        raise TranslationRejected(ReasonCode.KEY_NOT_IN_KEYSET, "mandate keyset commitment mismatch")
    epoch = journal.clock()
    win = ctx["validity_and_fence"]
    active_fence = meta.writer_fences.get(account_id)
    if active_fence is not None and win["writer_fence"] != active_fence:
        raise TranslationRejected(ReasonCode.WRITER_FENCED, "mandate writer_fence mismatch")
    if epoch < parse_index(win["not_before"]):
        raise TranslationRejected(
            ReasonCode.NOT_YET_VALID,
            "mandate registration not yet valid",
            authenticated=False,
        )
    if epoch > parse_index(win["expires_at"]) or epoch > parse_index(mandate["expires_at"]):
        raise TranslationRejected(
            ReasonCode.MANDATE_EXPIRED,
            "mandate has expired",
            authenticated=False,
        )
    if mandate["policy_digest"] != ps["active_policy_root"]:
        raise TranslationRejected(
            ReasonCode.POLICY_EPOCH_SUPERSEDED,
            "mandate policy_digest does not match current active_policy_root",
            authenticated=False,
        )
    if mandate["attenuation"]["issuer_key_id"] != cold_kid:
        raise TranslationRejected(
            ReasonCode.POLICY_UPDATE_NOT_COLD_ROOT,
            "mandate attenuation issuer_key_id must equal enrolled cold_root_key_id",
            authenticated=False,
        )

    body_digest = digest_text(record_digest("auth.mandate", mandate))
    if ctx["payload_digest"] != body_digest:
        raise TranslationRejected(
            ReasonCode.PAYLOAD_DIGEST_MISMATCH,
            "mandate payload_digest mismatch",
            authenticated=False,
        )

    suite_id = str(cold_key_rec["suite_id"])
    if sig_block["alg"] != suite_id or ctx["suite_id"] != suite_id:
        raise TranslationRejected(
            ReasonCode.EVIDENCE_SIGNATURE_INVALID,
            "mandate suite mismatch",
            authenticated=False,
        )
    spec = SIG_SUITES.get(suite_id)
    if spec is None:
        raise TranslationRejected(
            ReasonCode.EVIDENCE_SIGNATURE_INVALID,
            "unsupported suite",
            authenticated=False,
        )
    pk_bytes = parse_hex(cold_key_rec["public_key"])
    sig_bytes = parse_hex(sig_block["sig"])
    if len(pk_bytes) != spec.public_key_len or len(sig_bytes) != spec.signature_len:
        raise TranslationRejected(
            ReasonCode.EVIDENCE_SIGNATURE_INVALID,
            "invalid key/signature length",
            authenticated=False,
        )
    if not pq_verify(suite_id, pk_bytes, dumps(ctx), sig_bytes):
        raise TranslationRejected(
            ReasonCode.EVIDENCE_SIGNATURE_INVALID,
            "mandate cold-root signature verification failed",
            authenticated=False,
        )
    # Amendment 6 / Ruling 16: mandate must bind to an enrolled delegate key id.
    delegate_key_id = mandate.get("delegate_key_id")
    if (
        not isinstance(delegate_key_id, str)
        or not delegate_key_id
        or delegate_key_id not in ks["delegate_key_ids"]
        or delegate_key_id not in acct_keys
    ):
        raise TranslationRejected(
            ReasonCode.KEY_NOT_IN_KEYSET,
            "auth.mandate must name an enrolled delegate_key_id for its principal",
            authenticated=True,
        )
    # Ruling 20 (S7): mandate registration is idempotent by record digest scoped to principal_id.
    if _mandate_storage_key(account_id, body_digest) in meta.registered_mandates:
        return mandate, body_digest
    if not meta.nonce_store().remember(cold_kid, str(ctx["nonce"])):
        raise TranslationRejected(
            ReasonCode.NONCE_REPLAY,
            "mandate registration nonce replayed",
            authenticated=True,
        )
    return mandate, body_digest


def _plan_dispute_disposition(
    env: Mapping[str, Any],
    *,
    operation_id: str | None,
    idempotency_key: str,
    genesis: Genesis,
    journal: Journal,
    meta: ReplicaMetadata,
) -> EnvelopePlan:
    """Verify a bilateral two-signature ``dispute.disposition`` and plan ``HOLD_DISPOSE`` (R8/TP8/S6/S15)."""
    del idempotency_key
    if operation_id is not None:
        validate_caller_operation_id(operation_id)
    blocks = env["att"]
    if len(blocks) != 2:
        raise TranslationRejected(
            ReasonCode.COSIGN_MISSING,
            "dispute.disposition requires signatures from both parties to the hold",
            authenticated=False,
        )
    for block in blocks:
        validate_caller_operation_id(str(block["ctx"]["operation_id"]))
    # Each participant independently signs its own proposal id over the same disposition.
    if operation_id is not None and blocks[-1]["ctx"]["operation_id"] != operation_id:
        raise TranslationRejected(
            ReasonCode.OPERATION_ID_MISMATCH,
            "final disposition signature operation_id does not match wrapper",
            authenticated=False,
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
    if derive_line_id("slice", str(payload["case_id"])) != hold_row.slice_id:
        raise TranslationRejected(ReasonCode.UNTYPED_PROPOSAL, "disposition does not identify the frozen case")
    if {payload["claimant_authority_id"], payload["respondent_authority_id"]} != {
        pinned.payer_id, pinned.payee_id
    }:
        raise TranslationRejected(ReasonCode.PRINCIPAL_MISMATCH, "disposition parties differ from the hold")
    if any(payload[field] != pinned.terms[field] for field in ("asset_id", "exponent")):
        raise TranslationRejected(ReasonCode.UNTYPED_PROPOSAL, "disposition asset differs from the hold")
    if parse_amount(payload["case_cost"]) != 0:
        raise TranslationRejected(
            ReasonCode.UNTYPED_PROPOSAL,
            "case_cost must be zero for bilateral hold disposition",
        )
    if payload.get("fault_authority_id", pinned.payee_id) != pinned.payee_id:
        raise TranslationRejected(
            ReasonCode.PRINCIPAL_MISMATCH, "a disposition can only name a fault of the hold's payee"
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
        ctx_ep = parse_index(ctx["policy_epoch"])
        snap_ep = parse_index(ps["policy_epoch"])
        if ctx_ep > snap_ep:
            raise TranslationIndeterminate(ReasonCode.STATUS_WATERMARK_STALE, "disposition future policy epoch")
        if ctx_ep < snap_ep:
            raise TranslationRejected(ReasonCode.POLICY_EPOCH_SUPERSEDED, "disposition stale policy epoch")
        active_fence = meta.writer_fences.get(acct_id)
        if active_fence is not None and win["writer_fence"] != active_fence:
            raise TranslationRejected(ReasonCode.WRITER_FENCED, "disposition writer_fence mismatch")
        if ctx["keyset_commitment"] != ps["keyset_commitment"]:
            raise TranslationRejected(ReasonCode.KEY_NOT_IN_KEYSET, "disposition keyset commitment mismatch")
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
        raise TranslationRejected(
            ReasonCode.COSIGN_SAME_KEY,
            "disposition requires two distinct parties",
            authenticated=True,
        )
    if set(signer_accounts) != {pinned.payer_id, pinned.payee_id}:
        raise TranslationRejected(
            ReasonCode.PRINCIPAL_MISMATCH,
            "disposition must be signed by both the pinned payer and payee",
            authenticated=True,
        )
    nstore = meta.nonce_store()
    for block in blocks:
        if not nstore.remember(str(block["key_id"]), str(block["ctx"]["nonce"])):
            raise TranslationRejected(
                ReasonCode.NONCE_REPLAY,
                "disposition signature nonce replayed",
                authenticated=True,
            )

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
                authenticated=True,
            )
    if payer_principal + payee_principal != hold_row.frozen_slice:
        raise TranslationRejected(
            ReasonCode.UNTYPED_PROPOSAL,
            "disposition awards do not conserve frozen_slice",
            authenticated=True,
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
    if "fault_authority_id" in payload:
        supp_raw["fault_bond_account"] = hold_row.bond_account
        supp_raw["max_fault_cost"] = payload["max_fault_cost"]
    supp = validate("ledger.supplement.hold_dispose", supp_raw)
    p_digest = digest_text(record_digest(PAYLOAD_TYPE[LedgerOp.HOLD_DISPOSE], disp_payload))
    # Ruling 20 (S6/S15): derive bilateral disposition tx_id and idem_key strictly in op:
    # namespace from signed record digest + hold_id (never from HTTP Idempotency-Key).
    tx_id = derive_caller_tx_id("bilateral", "hold_dispose", disp_digest, hold_id)
    return EnvelopePlan(
        transactions=(
            PlannedTx(
                tx_header={
                    "schema": "wwaa-poc/ledger.transaction/1",
                    "tx_id": tx_id,
                    "op": LedgerOp.HOLD_DISPOSE.value,
                    "idem_key": tx_id,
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


def _validate_royalty_policy_weights(policy: Mapping[str, Any]) -> None:
    """Validate royalty policy weights and leaf account kinds at registration (Ruling 18 R7)."""
    weights = _build_royalty_weights(policy)

    def _to_pw(items: list[dict[str, Any]]) -> tuple[PolicyWeight, ...]:
        out: list[PolicyWeight] = []
        for item in items:
            ben = str(item["beneficiary"])
            children = _to_pw(item["children"]) if "children" in item else ()
            if not children and ben != "commons:reserve" and kind_of(ben) != "spendable":
                raise TranslationRejected(
                    ReasonCode.UNTYPED_PROPOSAL,
                    f"royalty policy leaf {ben!r} must be a spendable account or commons:reserve",
                    authenticated=True,
                )
            out.append(PolicyWeight(ben, int(item["weight"]), children))
        return tuple(out)

    try:
        RoyaltyPolicy(_to_pw(weights))
    except ValueError as exc:
        raise TranslationRejected(
            ReasonCode.UNTYPED_PROPOSAL,
            f"invalid royalty policy weights: {exc}",
            authenticated=True,
        ) from exc


def _consultation_fee(
    genesis: Genesis,
    policy: Mapping[str, Any],
    signer_id: str,
    licence: Mapping[str, Any],
    grant: Mapping[str, Any],
) -> str:
    """Resolve the tariff from the upstream payees' signed genesis acceptances."""
    if (policy.get("asset_id") != genesis.ledger.asset_id or policy.get("exponent") != genesis.ledger.exponent
            or not any(
                proc.procedure_digest == licence["resource_digest"]
                and proc.bom_revision_digest == policy["bom_revision_digest"]
                for proc in genesis.seeded_procedures_for_account(signer_id)
            )):
        raise TranslationRejected(ReasonCode.PAYLOAD_DIGEST_MISMATCH, "incorrect licence, BOM or asset")
    # One leg per leaf and at most one extra collector leg.
    if len(policy["fee_split"]) + len(policy["pool_split"]) > 64:
        raise TranslationRejected(ReasonCode.GRANT_RESTRICTED, "allocation would exceed the leg limit")

    def weights(rows: Sequence[Mapping[str, Any]]) -> list[tuple[str, int]]:
        # Order resolves largest-remainder ties. Display labels have no effect.
        return [(row["payee_account_id"], row["basis_points"]) for row in rows]

    payees = {row["payee_account_id"] for row in policy["pool_split"]}
    acceptances: dict[tuple[str, str], set[str]] = {}
    for acceptance in genesis.initial_acceptances:
        ref = acceptance.royalty_policy_ref
        if (acceptance.signed and ref["publisher_account_id"] == signer_id
                and ref["pool_account_id"] == policy["pool_account_id"]
                and ref["cascade"] == policy["cascade"]
                and weights(ref["fee_split"]) == weights(policy["fee_split"])
                and weights(ref["pool_split"]) == weights(policy["pool_split"])
                and set(ref["granted_actions"]) == set(grant["allowed_actions"])
                and set(ref["denied_rights"]) == set(grant["denied_actions"])):
            key = (ref["policy_id"], ref["fee_amount"])
            acceptances.setdefault(key, set()).add(acceptance.account_id)
    fees = {fee for (_, fee), accounts in acceptances.items() if payees <= accounts}
    if len(fees) != 1:
        raise TranslationRejected(ReasonCode.GRANT_RESTRICTED, "no unique accepted royalty tariff")
    return fees.pop()


def _register_rights_record(
    env_type: str,
    payload: Mapping[str, Any],
    signer_id: str,
    signing_key_id: str,
    genesis: Genesis,
    meta: ReplicaMetadata,
) -> None:
    """Admit a signed zero-posting record on every replica (rulings 12 and 14).

    Each reference resolves by its typed record digest *and* the publisher's
    delegate key. The digest alone names the body, not who signed it.
    """
    record_id = digest_text(record_digest(env_type, dict(payload)))
    identity = {"type": env_type, "key_id": signing_key_id, "account_id": signer_id}
    stored = meta.rights_records.get(record_id)
    if stored and stored["key_id"] != signing_key_id:
        raise TranslationRejected(ReasonCode.PRINCIPAL_MISMATCH, "cannot change a registered publisher")

    def resolve(kind: str, ref: str) -> dict[str, Any]:
        prior = meta.rights_records.get(ref)
        if not prior or prior["type"] != kind:
            raise TranslationRejected(ReasonCode.ROYALTY_NO_UTILIZATION_EVENT, f"missing signed {kind}")
        if prior["key_id"] != signing_key_id:
            raise TranslationRejected(ReasonCode.PRINCIPAL_MISMATCH, "incorrect publisher signing key")
        return prior["body"]

    if env_type == "rights.grant":
        if not any(p.procedure_digest == payload["resource_digest"]
                   for p in genesis.seeded_procedures_for_account(signer_id)):
            raise TranslationRejected(ReasonCode.PRINCIPAL_MISMATCH, "grant is not for the publisher's procedure")
        if (not payload["consult_only"] or payload["allowed_actions"] != [ActionKind.CONSULT_EXECUTE.value]
                or ActionKind.CONSULT_EXECUTE.value in payload["denied_actions"]
                or payload["requires_consented_quote"] or payload["consented_quote_digest"] is not None):
            raise TranslationRejected(ReasonCode.GRANT_RESTRICTED, "expected a consultation-only grant")
    elif env_type == "rights.license":
        if payload["issuer_authority_id"] != signer_id:
            raise TranslationRejected(ReasonCode.PRINCIPAL_MISMATCH, "incorrect licence issuer")
        grant = resolve("rights.grant", payload["grant_digest"])
        if not payload["consult_only"] or payload["resource_digest"] != grant["resource_digest"]:
            raise TranslationRejected(ReasonCode.GRANT_RESTRICTED, "licence does not match grant")
    elif env_type == "royalty_policy":
        _validate_royalty_policy_weights(payload)
        # Original unscoped policies remain valid for independent fee lines.
        # Omitting the asset cannot downgrade a seeded module, pool or licence.
        licensed = (
            "asset_id" in payload or payload["license_digest"] in meta.rights_records
            or any(a.royalty_policy_ref["pool_account_id"] == payload["pool_account_id"]
                   for a in genesis.initial_acceptances)
            or any(p.bom_revision_digest == payload["bom_revision_digest"]
                   for a in genesis.accounts.values() for p in a.seeded_procedures)
        )
        fee = None
        if licensed:
            licence = resolve("rights.license", payload["license_digest"])
            grant = resolve("rights.grant", licence["grant_digest"])
            fee = _consultation_fee(genesis, payload, signer_id, licence, grant)
        meta.royalty_policies[record_id] = copy.deepcopy(dict(payload))
        meta.rights_records[record_id] = {**identity, "fee": fee}
        return
    elif env_type == "completion.attestation":
        if payload["authority_id"] != signer_id or not any(
            proc.procedure_digest == payload["procedure_digest"]
            for proc in genesis.seeded_procedures_for_account(signer_id)
        ):
            raise TranslationRejected(ReasonCode.PRINCIPAL_MISMATCH, "incorrect evaluation authority")
        if payload["result"] != "SATISFIED":
            raise TranslationRejected(ReasonCode.GRANT_RESTRICTED, "a failed evaluation cannot earn a fee")
        pinned = meta.pinned_terms.get(payload["inputs_digest"])
        if (pinned is None or not pinned.terms["rights_dependencies"]
                or pinned.terms["completion_predicate_digest"] != payload["predicate_digest"]):
            raise TranslationRejected(ReasonCode.TERM_CID_MISMATCH, "evaluation does not match pinned terms")
        dep = pinned.terms["rights_dependencies"][0]
        licence = resolve("rights.license", dep["license_digest"])
        if licence["resource_digest"] != payload["procedure_digest"]:
            raise TranslationRejected(ReasonCode.PAYLOAD_DIGEST_MISMATCH, "incorrect licensed procedure")
    elif env_type == "rights.utilization_event":
        licence = resolve("rights.license", payload["license_digest"])
        result = resolve("completion.attestation", payload["result_digest"])
        if (payload["grant_digest"] != licence["grant_digest"]
                or payload["resource_digest"] != licence["resource_digest"]
                or payload["resource_digest"] != result["procedure_digest"]):
            raise TranslationRejected(ReasonCode.PAYLOAD_DIGEST_MISMATCH, "event and licensed result differ")
        if payload["action_kind"] != ActionKind.CONSULT_EXECUTE.value or payload["quantity"] != "1":
            raise TranslationRejected(ReasonCode.GRANT_RESTRICTED, "expected one licensed consultation")
        if any(r["type"] == env_type and r["body"]["event_id"] == payload["event_id"]
               for r in meta.rights_records.values()):
            raise TranslationRejected(ReasonCode.NONCE_REPLAY, "utilization event already registered")
        pinned = meta.pinned_terms[result["inputs_digest"]]
        if (pinned.payee_id != payload["actor_authority_id"]
                or pinned.terms["rights_dependencies"][0]["license_digest"] != payload["license_digest"]):
            raise TranslationRejected(ReasonCode.TERM_CID_MISMATCH, "event does not match hold terms")
    elif env_type == "rights.use_receipt":
        policy_id = payload["royalty_policy_digest"]
        policy = meta.royalty_policies.get(policy_id)
        authority = meta.rights_records.get(policy_id)
        if policy is None or authority is None:
            raise TranslationRejected(ReasonCode.ROYALTY_NO_UTILIZATION_EVENT, "missing registered policy")
        if authority["key_id"] != signing_key_id:
            raise TranslationRejected(ReasonCode.PRINCIPAL_MISMATCH, "incorrect receipt signer")
        if policy["bom_revision_digest"] != payload["bom_revision_digest"] or payload["quantity"] != "1":
            raise TranslationRejected(ReasonCode.PAYLOAD_DIGEST_MISMATCH, "incorrect receipt BOM or quantity")
        event_digest = payload["utilization_event_digest"]
        if "asset_id" in policy or event_digest in meta.rights_records:
            event = resolve("rights.utilization_event", event_digest)
            if (policy["license_digest"] != event["license_digest"]
                    or payload["usage_policy_digest"] != event["grant_digest"]
                    or payload["result_digest"] != event["result_digest"]):
                raise TranslationRejected(ReasonCode.PAYLOAD_DIGEST_MISMATCH, "receipt does not match event")
            result = resolve("completion.attestation", payload["result_digest"])
            pinned = meta.pinned_terms[result["inputs_digest"]]
            if pinned.terms["rights_dependencies"][0]["royalty_policy_digest"] != policy_id:
                raise TranslationRejected(ReasonCode.TERM_CID_MISMATCH, "receipt does not match hold policy")
        if any(r["utilization_event_digest"] == event_digest for r in meta.use_receipts.values()):
            raise TranslationRejected(ReasonCode.NONCE_REPLAY, "utilization event already receipted")
        meta.use_receipts[record_id] = copy.deepcopy(dict(payload))
        meta.rights_records[record_id] = identity
        return
    else:
        raise TranslationRejected(ReasonCode.UNTYPED_PROPOSAL, "unsupported rights record")

    meta.rights_records[record_id] = {**identity, "body": copy.deepcopy(dict(payload))}


def _mandate_storage_key(account_id: str, mandate_digest: str) -> str:
    """Account-scoped storage key for registered mandates (Ruling 18 R4)."""
    return f"{account_id}:{mandate_digest}"


def _budget_mandate_digest(
    meta: ReplicaMetadata, journal: Journal, account_id: str, mandate_digest: str,
) -> str:
    """Keep the original account-scoped budget when a writer reissues its mandate.

    A new key requires a new mandate and digest. A signed continuation of the
    same budget authority still spends from the original row, including amounts
    locked in earlier holds. Never select a budget by an unscoped label.
    """
    if meta.writer_fences.get(account_id) is None:
        return mandate_digest
    current = meta.registered_mandates[_mandate_storage_key(account_id, mandate_digest)]
    anchors: list[tuple[int, str]] = []
    for registered in meta.registered_mandates.values():
        if (registered["principal_id"] != account_id
                or registered["budget_authority_id"] != current["budget_authority_id"]):
            continue
        candidate = digest_text(record_digest("auth.mandate", registered))
        row = journal.budget_for(account_id, candidate)
        if row is not None:
            anchors.append((row.cap - row.in_flight - row.spent, candidate))
    if not anchors:
        return mandate_digest
    # If prior renewals left several rows, bind to the tightest remaining budget.
    return min(anchors)[1]


def _verify_mandate_for_terms(
    *,
    signer_id: str,
    signing_key_id: str,
    ctx: Mapping[str, Any],
    payee_id: str,
    asset_id: str,
    total_principal: int,
    ledger_epoch: int,
    meta: ReplicaMetadata,
) -> tuple[str, int]:
    """Verify the registered mandate named by ``ctx['mandate_digest']`` (R4/R5/Ruling 16).

    No hold ever opens without a registered mandate of its own account.
    Returns ``(mandate_digest, asset_cap)``.
    """
    mandate_digest = ctx.get("mandate_digest")
    if not isinstance(mandate_digest, str) or not mandate_digest:
        raise TranslationRejected(
            ReasonCode.ACTION_NOT_IN_MANDATE,
            "terms dispatch must name a registered mandate_digest in signed context",
            authenticated=True,
        )
    mandate = meta.registered_mandates.get(_mandate_storage_key(signer_id, mandate_digest))
    if mandate is None:
        raise TranslationRejected(
            ReasonCode.ACTION_NOT_IN_MANDATE,
            f"mandate {mandate_digest} is not registered for account {signer_id!r}",
            authenticated=True,
        )
    if str(mandate["principal_id"]) != signer_id:
        raise TranslationRejected(
            ReasonCode.PRINCIPAL_MISMATCH,
            "registered mandate principal does not match signer",
            authenticated=True,
        )
    ps = meta.account_policy_states[signer_id]
    ks = meta.account_keysets[signer_id]
    # Ruling 16: mandate binds to delegate_key_id; dies when key is rotated/rebound.
    m_delegate_kid = mandate.get("delegate_key_id")
    if (
        not isinstance(m_delegate_kid, str)
        or m_delegate_kid != signing_key_id
        or signing_key_id not in ks["delegate_key_ids"]
    ):
        raise TranslationRejected(
            ReasonCode.KEY_NOT_IN_KEYSET,
            "signing delegate key does not match mandate delegate_key_id",
            authenticated=True,
        )
    if str(mandate["policy_digest"]) != str(ps["active_policy_root"]):
        raise TranslationRejected(
            ReasonCode.POLICY_EPOCH_SUPERSEDED,
            "registered mandate policy_digest no longer matches active_policy_root",
            authenticated=True,
        )
    if ledger_epoch > parse_index(mandate["expires_at"]):
        raise TranslationRejected(
            ReasonCode.MANDATE_EXPIRED,
            "registered mandate has expired",
            authenticated=True,
        )
    if ActionKind.PAY_HOLD.value not in mandate["allowed_actions"]:
        raise TranslationRejected(
            ReasonCode.ACTION_NOT_IN_MANDATE,
            "registered mandate does not allow PAY_HOLD",
            authenticated=True,
        )
    if payee_id not in mandate["recipient_rules"]:
        raise TranslationRejected(
            ReasonCode.RECIPIENT_NOT_ALLOWED,
            f"payee {payee_id!r} is not permitted by registered mandate recipient_rules",
            authenticated=True,
        )
    asset_cap: int | None = None
    for lim in mandate.get("per_asset_limits", []):
        if str(lim["asset_id"]) == asset_id:
            asset_cap = parse_amount(lim["max_amount"])
            break
    if asset_cap is None:
        raise TranslationRejected(
            ReasonCode.BUDGET_EXCEEDED,
            f"registered mandate defines no per_asset_limit for {asset_id!r}",
            authenticated=True,
        )
    # Check optional per_action_limits when present.
    per_action = mandate.get("per_action_limits") or {}
    if isinstance(per_action, Mapping):
        pay_lim = per_action.get(ActionKind.PAY_HOLD.value)
        if isinstance(pay_lim, Mapping) and pay_lim.get("max_amount") is not None:
            if total_principal > parse_amount(pay_lim["max_amount"]):
                raise TranslationRejected(
                    ReasonCode.BUDGET_EXCEEDED,
                    "terms principal exceeds mandate per_action_limits for PAY_HOLD",
                    authenticated=True,
                )
    return mandate_digest, asset_cap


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
    use_receipt_digest: str | None = None


def _settled_use(
    pinned: PinnedTermsRecord,
    meta: ReplicaMetadata,
    supplement: Mapping[str, Any] | None,
    measurements_digest: str,
) -> str | None:
    if supplement is None:
        return None
    dep = pinned.terms["rights_dependencies"][0]
    policy = meta.royalty_policies[dep["royalty_policy_digest"]]
    return measurements_digest if "asset_id" in policy else None


def _plan_evidence_hold_settle(
    payload: Mapping[str, Any],
    *,
    cosigned_payload: Mapping[str, Any],
    genesis: Genesis,
    journal: Journal,
    meta: ReplicaMetadata,
) -> EnvelopePlan:
    """Settle a hold from an unsigned ``vouch.instruction`` + co-signed observation evidence (Ruling 19 / CR-LEDGER-02).

    Every hold, terms, slot, consumption, amount, timing, rights, audience,
    party, writer-fence, and signature check runs BEFORE any nonce is recorded
    in ``meta.nonces``. The settle transaction id is ledger-derived in ``sys:``.
    """
    try:
        inst = validate("vouch.instruction", dict(payload))
    except (SchemaError, CanonicalError, ValueError) as exc:
        raise TranslationRejected(ReasonCode.UNTYPED_PROPOSAL, str(exc), authenticated=False) from exc

    if str(inst["op"]) != LedgerOp.HOLD_SETTLE.value:
        raise TranslationRejected(
            ReasonCode.GRANT_RESTRICTED,
            "unsigned vouch.instruction with evidence is admitted only for HOLD_SETTLE",
            authenticated=False,
        )

    try:
        cosigned = validate("obs.cosigned", dict(cosigned_payload))
    except (SchemaError, CanonicalError, ValueError) as exc:
        raise TranslationRejected(ReasonCode.UNTYPED_PROPOSAL, str(exc), authenticated=False) from exc

    statement = cosigned["statement"]
    obs_slot = str(statement.get("observation_slot") or statement["kind"])
    subject_ref = str(statement["subject_ref"])
    cosigned_digest = digest_text(record_digest("obs.cosigned", cosigned))
    statement_digest = digest_text(record_digest("obs.statement", statement))
    basis_digest = str(inst["basis_digest"])
    if basis_digest not in (cosigned_digest, statement_digest):
        raise TranslationRejected(
            ReasonCode.PAYLOAD_DIGEST_MISMATCH,
            "HOLD_SETTLE basis_digest does not match submitted observation evidence",
            authenticated=False,
        )

    # Check hold, pinned terms, settle_slot, consumption, amount, timing, and rights BEFORE any nonce!
    hold_id = str(inst["hold_id"])
    hold_row = journal.hold(hold_id)
    if hold_row is None or hold_row.status != "open":
        raise TranslationRejected(
            ReasonCode.TERMS_NOT_PINNED,
            f"hold {hold_id!r} is not open",
            authenticated=False,
        )
    pinned = meta.pinned_terms.get(hold_row.term_cid)
    if pinned is None:
        raise TranslationRejected(
            ReasonCode.TERMS_NOT_PINNED,
            f"pinned terms missing for hold {hold_id!r}",
            authenticated=False,
        )
    hold_line = next(
        (line for line in pinned.terms.get("holds", []) if str(line["hold_id"]) == hold_id),
        None,
    )
    if hold_line is None:
        raise TranslationRejected(
            ReasonCode.TERMS_NOT_PINNED,
            f"hold {hold_id!r} not found in pinned terms",
            authenticated=False,
        )
    expected_asset_id = str(pinned.terms["asset_id"])
    expected_exponent = int(pinned.terms["exponent"])
    if (
        str(inst["asset_id"]) != expected_asset_id
        or str(inst["asset_id"]) != hold_row.asset_id
        or str(inst["asset_id"]) != genesis.ledger.asset_id
    ):
        raise TranslationRejected(
            ReasonCode.UNTYPED_PROPOSAL,
            f"settle asset_id {inst['asset_id']!r} does not match pinned/genesis asset {expected_asset_id!r}",
            authenticated=False,
        )
    if int(inst["exponent"]) != expected_exponent or int(inst["exponent"]) != genesis.ledger.exponent:
        raise TranslationRejected(
            ReasonCode.UNTYPED_PROPOSAL,
            f"settle exponent {inst['exponent']!r} does not match pinned/genesis exponent {expected_exponent!r}",
            authenticated=False,
        )
    if subject_ref != hold_row.term_cid:
        if subject_ref not in meta.pinned_terms:
            raise TranslationRejected(
                ReasonCode.TERMS_NOT_PINNED,
                f"observation subject_ref {subject_ref!r} does not name pinned terms",
                authenticated=False,
            )
        raise TranslationRejected(
            ReasonCode.SLOT_MISMATCH,
            "co-signed observation subject_ref does not match hold term_cid",
            authenticated=False,
        )
    expected_slot = hold_line.get("settle_slot")
    declared_slots = set(pinned.terms.get("observation_slots", []))
    if not isinstance(expected_slot, str) or expected_slot not in declared_slots:
        raise TranslationRejected(
            ReasonCode.SLOT_MISMATCH,
            f"hold {hold_id!r} has no settle_slot and cannot be settled by an observation",
            authenticated=False,
        )
    if obs_slot != expected_slot:
        raise TranslationRejected(
            ReasonCode.SLOT_MISMATCH,
            f"observation slot {obs_slot!r} does not match hold settle_slot {expected_slot!r}",
            authenticated=False,
        )

    # Evidence is not a ticket: the same evidence never settles twice (even reversed att order).
    if (
        cosigned_digest in meta.consumed_observations
        or statement_digest in meta.consumed_observations
    ):
        raise TranslationRejected(
            ReasonCode.NONCE_REPLAY,
            "co-signed observation has already been consumed to settle a hold",
            authenticated=False,
        )

    exhausted = hold_row.principal - hold_row.frozen_slice
    if exhausted <= 0:
        raise TranslationRejected(
            ReasonCode.GRANT_RESTRICTED,
            f"hold {hold_id!r} has no undisputed principal to settle",
            authenticated=False,
        )
    if parse_amount(inst["amount"]) != exhausted:
        raise TranslationRejected(
            ReasonCode.UNTYPED_PROPOSAL,
            f"settle amount {inst['amount']} does not match undisputed principal {exhausted}",
            authenticated=False,
        )
    cur_ep = journal.clock()
    if cur_ep > hold_row.limit_epoch:
        raise TranslationRejected(
            ReasonCode.VALIDITY_EXPIRED,
            f"hold {hold_id!r} is past its pinned time limit",
            authenticated=False,
        )
    if cur_ep == hold_row.limit_epoch and hold_row.frozen_slice == 0 and hold_row.default_action != "settle":
        raise TranslationRejected(
            ReasonCode.GRANT_RESTRICTED,
            f"at hold {hold_id!r} time limit only its pinned default runs",
            authenticated=False,
        )

    # Dry-run rights dependency check BEFORE recording any nonce.
    measurements_digest = statement["measurements_digest"]
    if hold_id not in meta.rights_fee_charged_holds:
        rights_ok, _ = _find_unused_rights_split(
            pinned, meta, consume=False, measurements_digest=measurements_digest
        )
        if not rights_ok:
            raise TranslationRejected(
                ReasonCode.ROYALTY_NO_UTILIZATION_EVENT,
                "rights dependency requires registered royalty_policy and an unused rights.use_receipt",
                authenticated=False,
            )

    evidence_env = unsigned_envelope("obs.cosigned", cosigned)
    obs_rec = _verify_cosigned_observation(
        cosigned,
        evidence_env,
        genesis=genesis,
        meta=meta,
        check_audience=genesis.ledger.issuer,
        ledger_epoch=cur_ep,
        check_nonces=True,
    )

    meta.verified_observations.setdefault(obs_rec.statement_digest, obs_rec)
    meta.verified_observations[obs_rec.cosigned_digest] = obs_rec
    meta.signed_bodies[obs_rec.statement_digest] = copy.deepcopy(statement)
    meta.consumed_observations.add(obs_rec.cosigned_digest)
    meta.consumed_observations.add(obs_rec.statement_digest)

    if hold_id in meta.rights_fee_charged_holds:
        supplement = None
    else:
        rights_ok, supplement = _find_unused_rights_split(
            pinned, meta, consume=True, measurements_digest=measurements_digest
        )
        if not rights_ok:  # pragma: no cover - verified by dry-run above
            raise TranslationRejected(
                ReasonCode.ROYALTY_NO_UTILIZATION_EVENT,
                "rights dependency requires registered royalty_policy and an unused rights.use_receipt",
                authenticated=False,
            )
        if supplement is not None:
            meta.rights_fee_charged_holds.add(hold_id)

    settle_payload = validate(
        PAYLOAD_TYPE[LedgerOp.HOLD_SETTLE],
        {
            "schema": f"wwaa-poc/{PAYLOAD_TYPE[LedgerOp.HOLD_SETTLE]}/1",
            "asset_id": inst["asset_id"],
            "exponent": inst["exponent"],
            "hold_id": hold_id,
            "hold_account": hold_row.hold_account,
            "payee_account": f"spendable:{pinned.payee_id}",
            "amount": inst["amount"],
            "basis_digest": basis_digest,
        },
    )
    p_digest = digest_text(record_digest(PAYLOAD_TYPE[LedgerOp.HOLD_SETTLE], settle_payload))
    tx_id = derive_system_tx_id("evidence-settle", hold_id, obs_rec.statement_digest)
    return EnvelopePlan(
        transactions=(
            PlannedTx(
                tx_header={
                    "schema": "wwaa-poc/ledger.transaction/1",
                    "tx_id": tx_id,
                    "op": LedgerOp.HOLD_SETTLE.value,
                    "idem_key": tx_id,
                    "principal_id": LEDGER_PRINCIPAL,
                    "payload_digest": p_digest,
                    "reversal_of": None,
                    "decision_ref": None,
                    "postings": [],
                },
                payload=settle_payload,
                supplement=supplement,
            ),
        ),
        extra_envelopes=(evidence_env,),
        term_cid=pinned.term_cid,
        hold_ids=(hold_id,),
        use_receipt_digest=_settled_use(pinned, meta, supplement, measurements_digest),
    )


def verify_and_plan_envelope(
    envelope: Mapping[str, Any],
    *,
    operation_id: str | None = None,
    idempotency_key: str = "",
    evidence: Sequence[Any] = (),
    genesis: Genesis,
    journal: Journal,
    meta: ReplicaMetadata,
) -> EnvelopePlan:
    """Verify one ``wwap.envelope`` (and optional evidence) and plan its ledger transactions.

    Mutates ``meta`` (e.g. nonces, pinned terms, verified observations) on
    success; callers must run this on a cloned ``ReplicaMetadata`` until a
    block reaches quorum finality.
    """
    if operation_id is not None:
        validate_caller_operation_id(operation_id)
    try:
        pre_env = validate("wwap.envelope", dict(envelope))
    except (SchemaError, CanonicalError, ValueError) as exc:
        raise TranslationRejected(ReasonCode.UNTYPED_PROPOSAL, str(exc), authenticated=False) from exc

    # Ruling 19 / CR-LEDGER-02: unsigned vouch.instruction HOLD_SETTLE backed by co-signed evidence.
    if pre_env["type"] == "vouch.instruction" and not pre_env["att"]:
        cosigned = _extract_cosigned_from_evidence(evidence)
        return _plan_evidence_hold_settle(
            pre_env["payload"],
            cosigned_payload=cosigned,
            genesis=genesis,
            journal=journal,
            meta=meta,
        )

    # Special multi-signature / cold-root envelope kinds checked before single-delegate border check.
    if pre_env["type"] == "auth.mandate":
        mandate, mandate_digest = _verify_mandate_registration(
            pre_env,
            operation_id=operation_id,
            genesis=genesis,
            journal=journal,
            meta=meta,
        )
        principal_id = str(mandate["principal_id"])
        meta.registered_mandates[_mandate_storage_key(principal_id, mandate_digest)] = copy.deepcopy(
            mandate
        )
        budget_digest = _budget_mandate_digest(meta, journal, principal_id, mandate_digest)
        for lim in mandate.get("per_asset_limits", []):
            journal.register_budget(
                principal_id,
                budget_digest,
                str(lim["asset_id"]),
                parse_amount(lim["max_amount"]),
            )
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
        meta.verified_observations.setdefault(obs_rec.statement_digest, obs_rec)
        meta.verified_observations[obs_rec.cosigned_digest] = obs_rec
        meta.signed_bodies[obs_rec.statement_digest] = copy.deepcopy(pre_env["payload"])
        return EnvelopePlan(transactions=())

    # Ruling 19 guard (2): registering a lone 1-sig obs.statement body (kept for equivocation
    # evidence) verifies the signature against block-attested state but records NO nonce.
    if pre_env["type"] == "obs.statement" and len(pre_env["att"]) == 1:
        validated_env, _ctx, _signer_id = _verify_inbound_wwap_envelope(
            pre_env,
            operation_id=operation_id,
            genesis=genesis,
            journal=journal,
            meta=meta,
            record_nonce=False,
        )
        stmt_digest = digest_text(record_digest("obs.statement", validated_env["payload"]))
        meta.signed_bodies[stmt_digest] = copy.deepcopy(validated_env["payload"])
        return EnvelopePlan(transactions=())

    validated_env, ctx, signer_id = _verify_inbound_wwap_envelope(
        pre_env,
        operation_id=operation_id,
        genesis=genesis,
        journal=journal,
        meta=meta,
    )
    signed_op_id = str(ctx["operation_id"])
    signing_key_id = str(validated_env["att"][0]["key_id"])
    env_type = str(validated_env["type"])
    payload = validated_env["payload"]

    try:
        return _dispatch_authenticated_envelope(
            validated_env=validated_env,
            env_type=env_type,
            payload=payload,
            ctx=ctx,
            signer_id=signer_id,
            signing_key_id=signing_key_id,
            operation_id=signed_op_id,
            idempotency_key=idempotency_key,
            genesis=genesis,
            journal=journal,
            meta=meta,
        )
    except TranslationRejected as exc:
        if not exc.authenticated:
            raise TranslationRejected(exc.reason, exc.detail, authenticated=True) from exc
        raise


def _dispatch_authenticated_envelope(
    *,
    validated_env: Mapping[str, Any],
    env_type: str,
    payload: Mapping[str, Any],
    ctx: Mapping[str, Any],
    signer_id: str,
    signing_key_id: str,
    operation_id: str,
    idempotency_key: str,
    genesis: Genesis,
    journal: Journal,
    meta: ReplicaMetadata,
) -> EnvelopePlan:
    """Translate an already-authenticated inbound ``wwap.envelope`` into planned transactions."""
    # 1. Payer opens all hold lines in pinned terms in one block (Ruling 9 / R4 / R5 / R7 / R11).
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
        # R11: validate declared settle_slot on every hold line against observation_slots.
        declared_slots = set(payload.get("observation_slots", []))
        for line in holds_list:
            slot_val = line.get("settle_slot")
            if slot_val is not None and str(slot_val) not in declared_slots:
                raise TranslationRejected(
                    ReasonCode.SLOT_MISMATCH,
                    f"hold line {line['hold_id']!r} settle_slot {slot_val!r} is not in terms.observation_slots",
                )
        # R7 / Ruling 20 (S13): at most one rights dependency per terms record (PoC limitation),
        # and refuse terms whose rights dependency fee exceeds any settle-eligible hold line.
        rights_deps = payload.get("rights_dependencies", [])
        if len(rights_deps) > 1:
            raise TranslationRejected(
                ReasonCode.GRANT_RESTRICTED,
                "terms may declare at most one rights dependency (PoC limitation, Ruling 20 S13)",
            )
        if rights_deps:
            total_dep_fee = sum(parse_amount(dep["fee"]) for dep in rights_deps)
            for line in holds_list:
                line_amt = parse_amount(line["amount"])
                line_default = str(line.get("default_action", "release"))
                line_settleable = line_default == "settle" or line.get("settle_slot") is not None
                if line_settleable and total_dep_fee == 0:
                    # A settlement cannot record a split of nothing. The default of this line would
                    # fail at its time limit and hold up the clock of every account.
                    raise TranslationRejected(
                        ReasonCode.GRANT_RESTRICTED,
                        f"the rights dependency of hold {line['hold_id']!r} names no fee",
                    )
                if line_settleable and total_dep_fee > line_amt:
                    raise TranslationRejected(
                        ReasonCode.FEE_LIMIT_EXCEEDED,
                        f"rights dependency fee {total_dep_fee} exceeds hold {line['hold_id']!r} amount {line_amt}",
                    )
        # R4/R5/Ruling 16: EVERY hold-opening dispatch requires a registered mandate of signer_id.
        total_principal = sum(parse_amount(line["amount"]) for line in holds_list)
        mandate_digest, asset_cap = _verify_mandate_for_terms(
            signer_id=signer_id,
            signing_key_id=signing_key_id,
            ctx=ctx,
            payee_id=payee_id,
            asset_id=str(payload["asset_id"]),
            total_principal=total_principal,
            ledger_epoch=journal.clock(),
            meta=meta,
        )
        if rights_deps:
            dep = rights_deps[0]
            policy_id = dep["royalty_policy_digest"]
            policy = meta.royalty_policies.get(policy_id)
            if dep["payer_account_id"] != signer_id:
                raise TranslationRejected(ReasonCode.PRINCIPAL_MISMATCH, "incorrect rights fee payer")
            if (policy is None or policy["license_digest"] != dep["license_digest"]
                    or policy["bom_revision_digest"] != dep["bom_revision_digest"]):
                raise TranslationRejected(ReasonCode.TERM_CID_MISMATCH, "terms do not pin the registered policy")
            if "asset_id" in policy and (
                policy["asset_id"] != payload["asset_id"] or policy["exponent"] != payload["exponent"]
                or meta.rights_records.get(policy_id, {}).get("fee") != dep["fee"]
            ):
                raise TranslationRejected(ReasonCode.TERM_CID_MISMATCH, "terms differ from accepted tariff")
            mandate = meta.registered_mandates[_mandate_storage_key(signer_id, mandate_digest)]
            fee_limits = [parse_amount(lim["max_amount"]) for lim in mandate["fee_limits"]
                          if lim["asset_id"] == payload["asset_id"]]
            fee_bearing = sum(line.get("default_action") == "settle" or line.get("settle_slot") is not None
                              for line in holds_list)
            total_fee = sum(parse_amount(f["amount"]) for f in payload["fees"]) + fee_bearing * total_dep_fee
            if len(fee_limits) != 1 or total_fee > fee_limits[0]:
                raise TranslationRejected(ReasonCode.FEE_LIMIT_EXCEEDED, "fees exceed the mandate fee limit")
        budget_digest = _budget_mandate_digest(meta, journal, signer_id, mandate_digest)
        journal.register_budget(signer_id, budget_digest, str(payload["asset_id"]), asset_cap)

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
            window = parse_index(line.get("claim_window_epochs", "0"))
            if parse_index(line["max_hold_epochs"]) + window > MAX_FUNDED_EPOCHS:
                raise TranslationRejected(
                    ReasonCode.UNTYPED_PROPOSAL,
                    f"time limit plus claim window of {hid!r} exceeds {MAX_FUNDED_EPOCHS} epochs",
                )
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
            default_action = str(line.get("default_action", "release"))
            supplement = {
                "schema": "wwaa-poc/ledger.supplement.hold_open/1",
                "bond_account": bond_account,
                "default_action": default_action,
                "budget_authority_id": budget_digest,
            }
            if window:
                supplement["claim_window_epochs"] = line["claim_window_epochs"]
            hold_supp = validate("ledger.supplement.hold_open", supplement)
            tx_id = derive_caller_tx_id(signer_id, "hold_open", operation_id, hid)
            planned.append(
                PlannedTx(
                    tx_header={
                        "schema": "wwaa-poc/ledger.transaction/1",
                        "tx_id": tx_id,
                        "op": LedgerOp.HOLD_OPEN.value,
                        "idem_key": tx_id,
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
            terms=copy.deepcopy(dict(payload)),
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
        meta.verified_observations.setdefault(obs_rec.statement_digest, obs_rec)
        meta.verified_observations[obs_rec.cosigned_digest] = obs_rec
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

    # 3. Catalogue and use records are zero-posting registrations in the block.
    if env_type in {
        "rights.grant", "rights.license", "royalty_policy",
        "completion.attestation", "rights.utilization_event", "rights.use_receipt",
    }:
        _register_rights_record(env_type, payload, signer_id, signing_key_id, genesis, meta)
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
        tx_id = derive_caller_tx_id(signer_id, "bond_release", operation_id)
        return EnvelopePlan(
            transactions=(
                PlannedTx(
                    tx_header={
                        "schema": "wwaa-poc/ledger.transaction/1",
                        "tx_id": tx_id,
                        "op": LedgerOp.BOND_RELEASE.value,
                        "idem_key": tx_id,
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
        tx_id = derive_caller_tx_id(signer_id, "demurrage_sweep", operation_id)
        return EnvelopePlan(
            transactions=(
                PlannedTx(
                    tx_header={
                        "schema": "wwaa-poc/ledger.transaction/1",
                        "tx_id": tx_id,
                        "op": LedgerOp.DEMURRAGE_SWEEP.value,
                        "idem_key": tx_id,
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
        expected_slot = hold_line.get("settle_slot")
        declared_slots = set(pinned.terms.get("observation_slots", []))
        if not isinstance(expected_slot, str) or expected_slot not in declared_slots:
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

        # Optional Act 2 rights fee split (frozen ledger.supplement.hold_settle, R3 canonical scan,
        # Ruling 20 S3: charged at most once per hold line).
        measurements_digest = obs_payload["statement"]["measurements_digest"]
        if hold_id in meta.rights_fee_charged_holds:
            rights_ok, supplement = True, None
        else:
            rights_ok, supplement = _find_unused_rights_split(
                pinned, meta, consume=True, measurements_digest=measurements_digest
            )
            if not rights_ok:
                raise TranslationRejected(
                    ReasonCode.ROYALTY_NO_UTILIZATION_EVENT,
                    "rights dependency requires registered royalty_policy and an unused rights.use_receipt",
                )
            if supplement is not None:
                meta.rights_fee_charged_holds.add(hold_id)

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
        tx_id = derive_caller_tx_id(signer_id, "hold_settle", operation_id, hold_id)
        return EnvelopePlan(
            transactions=(
                PlannedTx(
                    tx_header={
                        "schema": "wwaa-poc/ledger.transaction/1",
                        "tx_id": tx_id,
                        "op": LedgerOp.HOLD_SETTLE.value,
                        "idem_key": tx_id,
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
            use_receipt_digest=_settled_use(pinned, meta, supplement, measurements_digest),
        )

    if inst_op == LedgerOp.HOLD_RELEASE.value:
        # Ruling 23 (supersedes Ruling 9 & Ruling 12):
        # Before the hold's time limit, ONLY pinned.payee_id may release (when no slice
        # is frozen), whatever claim_window_epochs says. At limit_epoch the ledger itself
        # executes the pinned default during clock advance.
        epoch = journal.clock()
        if signer_id != pinned.payee_id:
            raise TranslationRejected(
                ReasonCode.PRINCIPAL_MISMATCH,
                f"account {signer_id!r} is not authorized to release hold {hold_id!r} at epoch {epoch}; "
                "only the payee may release before the time limit",
            )
        if hold_row.frozen_slice > 0:
            raise TranslationRejected(
                ReasonCode.GRANT_RESTRICTED,
                f"hold {hold_id!r} has a frozen slice and cannot be released",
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
        tx_id = derive_caller_tx_id(signer_id, "hold_release", operation_id, hold_id)
        return EnvelopePlan(
            transactions=(
                PlannedTx(
                    tx_header={
                        "schema": "wwaa-poc/ledger.transaction/1",
                        "tx_id": tx_id,
                        "op": LedgerOp.HOLD_RELEASE.value,
                        "idem_key": tx_id,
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
        tx_id = derive_caller_tx_id(signer_id, "hold_refund_breach", operation_id, hold_id)
        return EnvelopePlan(
            transactions=(
                PlannedTx(
                    tx_header={
                        "schema": "wwaa-poc/ledger.transaction/1",
                        "tx_id": tx_id,
                        "op": LedgerOp.HOLD_REFUND_BREACH.value,
                        "idem_key": tx_id,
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
    if {signer_id, payload["respondent_authority_id"]} != {pinned.payer_id, pinned.payee_id}:
        raise TranslationRejected(ReasonCode.PRINCIPAL_MISMATCH, "dispute respondent is not the counterparty")
    if any(payload[field] != pinned.terms[field] for field in ("asset_id", "exponent")):
        raise TranslationRejected(ReasonCode.UNTYPED_PROPOSAL, "dispute asset differs from the hold")
    if parse_index(payload["opened_at"]) > journal.clock():
        raise TranslationRejected(ReasonCode.NOT_YET_VALID, "dispute opening time is in the future")
    # Ruling 20 (S4): on a settleable line whose rights fee has not yet been charged, refuse a
    # partial freeze that would leave less than the line's pinned fee undisputed.
    hold_line = _hold_line_for(pinned, hold_id)
    rights_deps = pinned.terms.get("rights_dependencies", [])
    line_settleable = (
        str(hold_line.get("default_action", "release")) == "settle"
        or hold_line.get("settle_slot") is not None
    )
    if rights_deps and line_settleable and hold_id not in meta.rights_fee_charged_holds:
        held_amount = parse_amount(payload["held_amount"])
        pinned_fee = sum(parse_amount(dep["fee"]) for dep in rights_deps)
        undisputed = hold_row.principal - held_amount
        if 0 < undisputed < pinned_fee:
            raise TranslationRejected(
                ReasonCode.FEE_LIMIT_EXCEEDED,
                f"freeze leaves undisputed remainder {undisputed} below pinned rights fee {pinned_fee}",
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
    tx_id = derive_caller_tx_id(signer_id, "hold_freeze_slice", operation_id, slice_id)
    return EnvelopePlan(
        transactions=(
            PlannedTx(
                tx_header={
                    "schema": "wwaa-poc/ledger.transaction/1",
                    "tx_id": tx_id,
                    "op": LedgerOp.HOLD_FREEZE_SLICE.value,
                    "idem_key": tx_id,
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
    """Verify equivocation evidence WITH both signed bodies. One finding per owner and coordinate (Ruling 12)."""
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
    first_body = (
        payload.get("first_statement")
        or payload.get("first_checkpoint")
        or meta.signed_bodies.get(d1)
    )
    second_body = (
        payload.get("second_statement")
        or payload.get("second_checkpoint")
        or meta.signed_bodies.get(d2)
    )
    if first_body is None or second_body is None:
        raise TranslationRejected(
            ReasonCode.NOT_MECHANICAL,
            "equivocation evidence requires both signed bodies (inline or previously registered)",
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

    # The duty is one statement for each coordinate, and the bond pays the agreed loss for it once.
    # A third statement for the same coordinate makes two more pairs, but no new loss.
    # Role and kind of an observation are free labels, so they make no slot of their own.
    slot_type = str(payload.get("slot_type", "checkpoint"))
    if slot_type == "observation":
        at = (first_body["subject_ref"], first_body["observation_slot"])
    else:
        at = checkpoint_coordinate(first_body)
    finding_key = (owner_id, slot_type, digest_text(digest(tag_for("equivocation.evidence"), dumps(list(at)))))
    if finding_key in meta.equivocation_findings:
        raise TranslationRejected(
            ReasonCode.COORDINATE_ALREADY_SIGNED,
            "the bond has already answered for contradicting statements at this coordinate",
        )
    meta.equivocation_findings.add(finding_key)

    bond_account = f"bond_free:{owner_id}"
    bond = journal.bond(bond_account)
    if bond is None:
        raise TranslationRejected(ReasonCode.TERMS_NOT_PINNED, f"no bond found for {owner_id!r}")

    epoch = journal.clock()
    live_free = value_at(Account(bond.free_booked, bond.free_ref), epoch)
    scheduled = _scheduled_bond_claim(bond)
    # Frozen cover continues to decay until the automatic slash. Reserve just
    # enough to fund the finding at that epoch, never borrowing a hold's lien.
    reserve = scheduled + carry_buffer(scheduled, epoch, bond.response_window)
    freeze_amt = min(reserve, live_free)
    if freeze_amt <= 0:
        raise TranslationRejected(ReasonCode.EFFECT_UNKNOWN, "bond has no live free cover to freeze")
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
            "amount": format_amount(scheduled),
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
    dec_tx_id = derive_system_tx_id("decision", ev_digest)
    frz_tx_id = derive_system_tx_id("bond-freeze", ev_digest)
    return EnvelopePlan(
        transactions=(
            PlannedTx(
                tx_header={
                    "schema": "wwaa-poc/ledger.transaction/1",
                    "tx_id": dec_tx_id,
                    "op": LedgerOp.DECISION_RECORD.value,
                    "idem_key": dec_tx_id,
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
                    "tx_id": frz_tx_id,
                    "op": LedgerOp.BOND_FREEZE.value,
                    "idem_key": frz_tx_id,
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


def _labels_after_key_change(
    bindings: Mapping[str, list[str]], old: Mapping[str, Any], new: Mapping[str, Any]
) -> dict[str, list[str]]:
    """Let a label follow the working key it named. The label of any other withdrawn key goes.

    The owner console tells by these labels which node answers for an account.
    """
    working = list(old["delegate_key_ids"][:1])
    added = [kid for kid in new["delegate_key_ids"] if kid not in old["delegate_key_ids"]]
    labels: dict[str, list[str]] = {}
    for label, kids in bindings.items():
        kept = [kid for kid in kids if kid in new["delegate_key_ids"]]
        if kept:
            labels[label] = kept
        elif kids == working and len(added) == 1:
            labels[label] = added
    return labels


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
    if parse_index(ctx["policy_epoch"]) != current_epoch:
        raise TranslationRejected(ReasonCode.POLICY_EPOCH_CAS_CONFLICT, "cold signer policy epoch is stale")
    if ctx["keyset_commitment"] != cur_ps["keyset_commitment"]:
        raise TranslationRejected(ReasonCode.KEY_NOT_IN_KEYSET, "cold signer keyset commitment mismatch")
    if ctx["authority_id"] != account_id:
        raise TranslationRejected(ReasonCode.PRINCIPAL_MISMATCH, "cold signer authority mismatch")
    effects = validated_body.get("unresolved_effects_digest")
    effects_field = {}
    if effects is not None:
        if effects != unresolved_effects_digest(journal):
            raise TranslationRejected(
                ReasonCode.POLICY_EPOCH_CAS_CONFLICT,
                "unresolved holds have changed since the owner approved the update",
            )
        effects_field["unresolved_effects_digest"] = effects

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
        # A keyset names its policy epoch, so every new epoch needs one of its own. With the
        # keyset of the epoch before, no mandate of the account could be verified again.
        if new_keyset is None:
            raise TranslationRejected(
                ReasonCode.KEY_NOT_IN_KEYSET,
                "a new policy epoch needs a keyset of its own, and new_keyset was omitted",
            )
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
        if resolved_ks["policy_epoch"] != validated_body["policy_epoch"]:
            raise TranslationRejected(
                ReasonCode.KEY_NOT_IN_KEYSET,
                "new_keyset belongs to another policy epoch than the update",
            )
        # The owner's card shows the new working keys and nothing else of the keyset. A node or console
        # that was given a false present keyset would otherwise let the owner sign for other keys too.
        working = {"policy_epoch", "delegate_key_ids"}
        if any(resolved_ks[name] != cur_ks[name] for name in resolved_ks if name not in working):
            raise TranslationRejected(
                ReasonCode.KEY_NOT_IN_KEYSET,
                "a policy update may replace only the working keys of the keyset",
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
        updated_bindings = _labels_after_key_change(updated_bindings, cur_ks, resolved_ks)
        active_policy_root = str(validated_body["active_policy_root"])
    else:
        # Ruling 12: never take a keyset from the submitter. A delegate-only rebind
        # leaves the KEM and adjudicator unchanged. For a signed target KEM, all
        # three hot keys must come from the same standby runtime in genesis.
        if new_keyset is not None:
            raise TranslationRejected(
                ReasonCode.POLICY_UPDATE_NOT_COLD_ROOT,
                "client.rebind does not accept an unsigned caller new_keyset",
            )
        new_del_kid = str(validated_body["new_delegate_key_id"])
        updated_fence = str(validated_body["writer_fence"])
        target_kem = validated_body.get("target_kem_key_id")
        if (target_kem is not None or effects is not None or win["writer_fence"] is not None) and (
            win["writer_fence"] != updated_fence
        ):
            raise TranslationRejected(ReasonCode.WRITER_FENCED, "rebind context and body fences differ")
        if updated_fence == meta.writer_fences.get(account_id):
            raise TranslationRejected(ReasonCode.WRITER_FENCED, "rebind must install a new writer fence")
        if any(new_del_kid in enrolled for enrolled in meta.account_keys.values()):
            raise TranslationRejected(ReasonCode.KEY_NOT_IN_KEYSET, "rebind key is already enrolled")
        targets = [
            rt for rt in genesis.runtimes.values() if rt.is_standby and rt.delegate_key_id == new_del_kid
        ]
        standby = targets[0] if len(targets) == 1 else None
        if new_del_kid in runtime_keys and standby is None:
            raise TranslationRejected(ReasonCode.KEY_NOT_IN_KEYSET, "rebind requires a standby delegate")
        adjudicators = list(cur_ks["adjudicator_key_ids"])
        updated_bindings = {account_id: [new_del_kid], f"delegate-{account_id}": [new_del_kid]}
        if target_kem is not None:
            if standby is None or standby.kem_key.key_id != target_kem:
                raise TranslationRejected(
                    ReasonCode.KEY_NOT_IN_KEYSET, "rebind delegate and KEM must identify one standby runtime"
                )
            adjudicators = [standby.adjudicator_key.key_id]
            for binding in (standby.runtime_id, f"delegate-{standby.runtime_id}", standby.node_id):
                updated_bindings[binding] = [new_del_kid]
        if new_del_kid not in merged_keys:
            if new_del_kid in runtime_keys:
                merged_keys[new_del_kid] = runtime_keys[new_del_kid]
            else:
                raise TranslationRejected(
                    ReasonCode.KEY_NOT_IN_KEYSET,
                    f"rebind new_delegate_key_id {new_del_kid} not found in new_keys or genesis",
                )
        if merged_keys[new_del_kid]["suite_id"] != SUITE_SLH_DSA_128F:
            raise TranslationRejected(ReasonCode.KEY_NOT_IN_KEYSET, "rebind requires a delegate signing key")
        resolved_ks = validate(
            "keyset",
            {
                "schema": "wwaa-poc/keyset/1",
                "account_id": account_id,
                "policy_epoch": validated_body["policy_epoch"],
                "delegate_key_ids": [new_del_kid],
                "adjudicator_key_ids": adjudicators,
                "kem_key_id": target_kem or cur_ks["kem_key_id"],
                "cold_root_key_id": cold_kid,
            },
        )
        target_kset_commit = digest_text(record_digest("keyset", resolved_ks))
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
            **effects_field,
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
            **effects_field,
        },
    )
    tx_p_digest = digest_text(record_digest(PAYLOAD_TYPE[LedgerOp.POLICY_UPDATE], tx_payload))
    sig_op_id = str(ctx["operation_id"])
    validate_caller_operation_id(sig_op_id)
    tx_id = derive_caller_tx_id(account_id, "policy_update", sig_op_id, str(new_epoch), body_digest)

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
            **effects_field,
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
                "idem_key": tx_id,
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


def execute_verified_envelopes(
    *,
    genesis: Genesis,
    journal: Journal,
    meta: ReplicaMetadata,
    envelopes: Sequence[Mapping[str, Any]],
    proposed_txs: Sequence[Mapping[str, Any]],
    checkpoint_anchor: str,
) -> list[dict[str, Any]]:
    """Deterministically re-verify envelopes and re-execute transactions without copying ids.

    Shared by BOTH every validator (via ``reexecute_proposal_transactions``) and
    the sequencer's pre-batch check (Ruling 20: no caller input may halt the
    sequencer; validators independently re-derive every ``tx_id`` and
    ``idem_key`` and refuse any proposal whose identifiers differ).
    """
    validated_envs = [validate("wwap.envelope", dict(raw_env)) for raw_env in envelopes]
    tx_cursor = 0
    applied_wire: list[dict[str, Any]] = []
    pending_aux_keys: dict[str, dict[str, Any]] = {}
    pending_aux_keysets: dict[str, dict[str, Any]] = {}
    pending_aux_evidence: list[dict[str, Any]] = []
    ledger_id = LEDGER_PRINCIPAL

    def _consume_derived_tx(ptx: PlannedTx) -> None:
        nonlocal tx_cursor
        if tx_cursor >= len(proposed_txs):
            raise TranslationRejected(
                ReasonCode.PAYLOAD_DIGEST_MISMATCH,
                f"proposal missing ledger-derived transaction {ptx.tx_header['tx_id']!r}",
            )
        prop = proposed_txs[tx_cursor]
        applied_wire.extend(_apply_and_verify_txs(journal, meta, [ptx], [prop]))
        tx_cursor += 1

    for env in validated_envs:
        etype = str(env["type"])

        # Auxiliary unsigned key/keyset envelopes bind strictly to the next policy update.
        if etype == "key" and not env["att"]:
            if pending_aux_evidence:
                raise TranslationRejected(
                    ReasonCode.UNTYPED_PROPOSAL,
                    "stray unsigned obs.cosigned evidence envelope not followed by unsigned vouch.instruction",
                )
            kid = digest_text(record_digest("key", env["payload"]))
            pending_aux_keys[kid] = dict(env["payload"])
            continue
        if etype == "keyset" and not env["att"]:
            if pending_aux_evidence:
                raise TranslationRejected(
                    ReasonCode.UNTYPED_PROPOSAL,
                    "stray unsigned obs.cosigned evidence envelope not followed by unsigned vouch.instruction",
                )
            kcommit = digest_text(record_digest("keyset", env["payload"]))
            pending_aux_keysets[kcommit] = dict(env["payload"])
            continue

        # Auxiliary unsigned obs.cosigned evidence binds strictly to the next unsigned vouch.instruction.
        if etype == "obs.cosigned" and not env["att"]:
            if pending_aux_keys or pending_aux_keysets:
                raise TranslationRejected(
                    ReasonCode.UNTYPED_PROPOSAL,
                    "stray unsigned key/keyset envelope not followed by a policy update",
                )
            if pending_aux_evidence:
                raise TranslationRejected(
                    ReasonCode.UNTYPED_PROPOSAL,
                    "multiple consecutive unsigned obs.cosigned evidence envelopes",
                )
            pending_aux_evidence.append(dict(env["payload"]))
            continue

        if etype == "vouch.instruction" and not env["att"]:
            if pending_aux_keys or pending_aux_keysets:
                raise TranslationRejected(
                    ReasonCode.UNTYPED_PROPOSAL,
                    "stray unsigned key/keyset envelope not followed by a policy update",
                )
            if len(pending_aux_evidence) != 1:
                raise TranslationRejected(
                    ReasonCode.COSIGN_MISSING,
                    "unsigned vouch.instruction in block proposal requires preceding obs.cosigned evidence",
                )
            ev_cosigned = pending_aux_evidence.pop()
            env_plan = _plan_evidence_hold_settle(
                env["payload"],
                cosigned_payload=ev_cosigned,
                genesis=genesis,
                journal=journal,
                meta=meta,
            )
            n_tx = len(env_plan.transactions)
            slice_proposed = proposed_txs[tx_cursor : tx_cursor + n_tx]
            if len(slice_proposed) != n_tx:
                raise TranslationRejected(
                    ReasonCode.PAYLOAD_DIGEST_MISMATCH,
                    "proposal transaction count does not match evidence settlement expansion",
                )
            applied_wire.extend(
                _apply_and_verify_txs(journal, meta, env_plan.transactions, slice_proposed)
            )
            tx_cursor += n_tx
            continue

        if pending_aux_evidence:
            raise TranslationRejected(
                ReasonCode.UNTYPED_PROPOSAL,
                "stray unsigned obs.cosigned evidence envelope not followed by unsigned vouch.instruction",
            )

        if etype in ("auth.policy_update", "client.rebind"):
            if len(env["att"]) != 1:
                raise TranslationRejected(
                    ReasonCode.EVIDENCE_SIGNATURE_INVALID,
                    "policy update envelope must have one cold-root signature",
                )
            if tx_cursor >= len(proposed_txs):
                raise TranslationRejected(
                    ReasonCode.PAYLOAD_DIGEST_MISMATCH,
                    "proposal missing transaction for policy update envelope",
                )
            ptx = proposed_txs[tx_cursor]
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
                idempotency_key="",
                genesis=genesis,
                journal=journal,
                meta=meta,
                checkpoint_anchor=checkpoint_anchor,
            )
            # Ruling 20 (S15): NEVER copy tx_id/idem_key from proposal; compare re-derived plan.tx directly.
            applied_wire.extend(_apply_and_verify_txs(journal, meta, [plan.tx], [ptx]))
            apply_policy_plan_metadata(meta, plan)
            tx_cursor += 1
            continue

        if pending_aux_keys or pending_aux_keysets:
            raise TranslationRejected(
                ReasonCode.UNTYPED_PROPOSAL,
                "stray unsigned key/keyset envelope not followed by a policy update",
            )

        # Unsigned clock advance marker envelope (R9: exact arrival position in block).
        if etype == PAYLOAD_TYPE[LedgerOp.CLOCK_ADVANCE] and not env["att"]:
            _step_due_at_current_epoch(
                journal, meta, genesis=genesis, apply_fn=_consume_derived_tx
            )
            if tx_cursor >= len(proposed_txs):
                raise TranslationRejected(
                    ReasonCode.PAYLOAD_DIGEST_MISMATCH,
                    "proposal missing CLOCK_ADVANCE transaction for clock marker envelope",
                )
            ptx = proposed_txs[tx_cursor]
            if ptx["op"] != LedgerOp.CLOCK_ADVANCE.value:
                raise TranslationRejected(
                    ReasonCode.PAYLOAD_DIGEST_MISMATCH,
                    f"expected CLOCK_ADVANCE at tx {tx_cursor}, got {ptx['op']!r}",
                )
            if ptx["principal_id"] != ledger_id:
                raise TranslationRejected(
                    ReasonCode.PRINCIPAL_MISMATCH,
                    "CLOCK_ADVANCE must carry the ledger principal",
                )
            cur_epoch = journal.clock()
            expected_payload = validate(
                PAYLOAD_TYPE[LedgerOp.CLOCK_ADVANCE],
                {
                    "schema": f"wwaa-poc/{PAYLOAD_TYPE[LedgerOp.CLOCK_ADVANCE]}/1",
                    "from_epoch": format_index(cur_epoch),
                    "to_epoch": format_index(cur_epoch + 1),
                },
            )
            if dumps(dict(env["payload"])) != dumps(expected_payload):
                raise TranslationRejected(
                    ReasonCode.PAYLOAD_DIGEST_MISMATCH,
                    "clock marker envelope epoch does not match next logical epoch",
                )
            p_digest = digest_text(record_digest(PAYLOAD_TYPE[LedgerOp.CLOCK_ADVANCE], expected_payload))
            if p_digest != ptx["payload_digest"]:
                raise TranslationRejected(
                    ReasonCode.PAYLOAD_DIGEST_MISMATCH,
                    "CLOCK_ADVANCE payload digest does not match next logical epoch",
                )
            # Ruling 20 (S15): re-derive clock tx_id & idem_key from (cur_epoch, cur_epoch+1); never copy.
            expected_clk_id = derive_system_tx_id("clock", str(cur_epoch), str(cur_epoch + 1))
            planned_clk = PlannedTx(
                tx_header={
                    "schema": "wwaa-poc/ledger.transaction/1",
                    "tx_id": expected_clk_id,
                    "op": LedgerOp.CLOCK_ADVANCE.value,
                    "idem_key": expected_clk_id,
                    "principal_id": ledger_id,
                    "payload_digest": p_digest,
                    "reversal_of": None,
                    "decision_ref": None,
                    "postings": [],
                },
                payload=expected_payload,
                supplement=None,
            )
            applied_wire.extend(_apply_and_verify_txs(journal, meta, [planned_clk], [ptx]))
            tx_cursor += 1
            _step_due_at_current_epoch(
                journal, meta, genesis=genesis, apply_fn=_consume_derived_tx
            )
            continue

        # Signed caller envelope (registration or 1..N transactions).
        if not env["att"]:
            raise TranslationRejected(
                ReasonCode.EVIDENCE_SIGNATURE_INVALID,
                f"unsigned envelope of type {etype!r} is not permitted in block proposal",
            )
        # Ruling 20 (S1/S15): verify strictly from signed envelope contents (no wrapper op_id,
        # no proposal-copied tx_id or idem_key).
        env_plan = verify_and_plan_envelope(
            env,
            operation_id=None,
            idempotency_key="",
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
        applied_wire.extend(
            _apply_and_verify_txs(journal, meta, env_plan.transactions, slice_proposed)
        )
        tx_cursor += n_tx

    if pending_aux_keys or pending_aux_keysets or pending_aux_evidence:
        raise TranslationRejected(
            ReasonCode.UNTYPED_PROPOSAL,
            "trailing unsigned auxiliary envelope without its paired operation",
        )
    if tx_cursor != len(proposed_txs):
        raise TranslationRejected(
            ReasonCode.UNTYPED_PROPOSAL,
            f"proposal carries {len(proposed_txs) - tx_cursor} extra transaction(s) with no backing envelope",
        )

    return applied_wire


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
    """
    seq = parse_index(proposal.body["sequence"])
    if seq == 0:
        planned = genesis_operations(genesis, meta)
        return _apply_and_verify_txs(journal, meta, planned, proposal.transactions)
    return execute_verified_envelopes(
        genesis=genesis,
        journal=journal,
        meta=meta,
        envelopes=proposal.envelopes,
        proposed_txs=proposal.transactions,
        checkpoint_anchor=checkpoint_anchor,
    )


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
        if item.tx_header["tx_id"] != prop["tx_id"]:
            raise TranslationRejected(
                ReasonCode.PAYLOAD_DIGEST_MISMATCH,
                f"tx_id mismatch: expected {item.tx_header['tx_id']!r}, got {prop['tx_id']!r}",
            )
        if item.tx_header["idem_key"] != prop["idem_key"]:
            raise TranslationRejected(
                ReasonCode.PAYLOAD_DIGEST_MISMATCH,
                f"idem_key mismatch: expected {item.tx_header['idem_key']!r}, got {prop['idem_key']!r}",
            )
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
    "CALLER_DERIVED_ID_PREFIX",
    "LEDGER_DERIVED_ID_PREFIX",
    "EnvelopePlan",
    "PinnedTermsRecord",
    "PlannedTx",
    "PolicyUpdatePlan",
    "ReplicaMetadata",
    "TranslationIndeterminate",
    "TranslationRejected",
    "VerifiedObservationRecord",
    "apply_policy_plan_metadata",
    "build_wire_tx",
    "clone_journal_in_memory",
    "derive_caller_tx_id",
    "derive_idem_store_key",
    "derive_line_id",
    "derive_op_store_key",
    "derive_system_tx_id",
    "execute_verified_envelopes",
    "extract_envelope_scope",
    "genesis_operations",
    "open_threadsafe_journal",
    "plan_and_apply_clock_advance",
    "plan_clock_advance",
    "reexecute_proposal_transactions",
    "replica_substates",
    "validate_caller_operation_id",
    "verify_and_plan_envelope",
    "verify_and_plan_policy_update",
]

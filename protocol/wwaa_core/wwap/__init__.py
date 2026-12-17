"""WWAP exchange library: envelopes, pinned terms, operations, sealed delivery.

Pure functions the agent node calls at its border. This package never holds
a signing key and never imports ``wwaa_core.crypto_pq.secret``. Verification
uses ``wwaa_core.crypto_pq.public``. Sealed opening asks the caller for a
shared secret because decapsulation remains with the signer (plan; spec p.444).

What is specified, and what is not:
- Signed-context fields are the fourteen on spec p.443. The signature preimage
  is JCS of that object under the context string ``wwaa-poc/v1`` (plan;
  appendix B.1's other preimage lost, see CONTRACTS.md).
- ``term_cid`` is the object digest of the terms record (spec p.369).
- Operation stage names are the plan's frozen list. The transition table is a
  PoC reading of the workflow on spec p.431, not appendix B.6's other machines.
- The sealed-box KDF lives in ``crypto_pq.sealed``. The binding fed into it is
  this package's digest of the terms id, the operation id and the recipient
  key id (the brief). Review U-12's longer header is not reimplemented here.
"""

from wwaa_core.wwap._pending_contract import PendingReason
from wwaa_core.wwap.cosign import CosignReport, verify_cosigned
from wwaa_core.wwap.envelope import (
    AccountSnapshot,
    BorderResult,
    MemoryNonceStore,
    NonceStore,
    SigningMaterial,
    attach_signature,
    key_id_for,
    keyset_commitment_for,
    payload_digest_for,
    prepare_signed_context,
    signed_context_bytes,
    unsigned_envelope,
    verify_envelope,
)
from wwaa_core.wwap.messages import (
    acceptance,
    completion_attestation,
    discovery_offer,
    discovery_request,
    hold_instruction,
    hold_receipt,
    observation,
    quote,
    sealed_delivery,
)
from wwaa_core.wwap.operation import (
    TERMINAL_STAGES,
    TRANSITIONS,
    EffectConflict,
    EffectTable,
    IllegalTransition,
    Operation,
    OpEvent,
    ReconcileOutcome,
    ReconcileResult,
    apply_event,
    begin,
    operation_id_for_draft,
    reconcile,
)
from wwaa_core.wwap.sealed_delivery import DeliveryError, binding_for, open_sealed, seal_to_recipient
from wwaa_core.wwap.terms import PinnedTerms, acceptance_binds, pin, quote_binds

__all__ = [
    "TERMINAL_STAGES",
    "TRANSITIONS",
    "AccountSnapshot",
    "BorderResult",
    "CosignReport",
    "DeliveryError",
    "EffectConflict",
    "EffectTable",
    "IllegalTransition",
    "MemoryNonceStore",
    "NonceStore",
    "OpEvent",
    "Operation",
    "PendingReason",
    "PinnedTerms",
    "ReconcileOutcome",
    "ReconcileResult",
    "SigningMaterial",
    "acceptance",
    "acceptance_binds",
    "apply_event",
    "attach_signature",
    "begin",
    "binding_for",
    "completion_attestation",
    "discovery_offer",
    "discovery_request",
    "hold_instruction",
    "hold_receipt",
    "key_id_for",
    "keyset_commitment_for",
    "observation",
    "open_sealed",
    "operation_id_for_draft",
    "payload_digest_for",
    "pin",
    "prepare_signed_context",
    "quote",
    "quote_binds",
    "reconcile",
    "seal_to_recipient",
    "sealed_delivery",
    "signed_context_bytes",
    "unsigned_envelope",
    "verify_cosigned",
    "verify_envelope",
]

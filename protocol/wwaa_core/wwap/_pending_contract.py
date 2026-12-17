"""Reason codes this package needs that ``wwaa_core.errors.ReasonCode`` does not have.

CHANGE REQUEST WWAP-PAYLOAD-CAP: ``wwap.envelope.payload`` is opaque, and the
opaque validator defaults to 8192 bytes (``types/model.py``). An
``access.release`` record carries a FrodoKEM-640-SHAKE ciphertext of 9752
bytes, which is 19504 hex characters, so the canonical payload is about 20 KiB
before the AEAD ciphertext. The envelope's type list allows ``access.release``
and the record itself accepts the ciphertext, but the wrapper rejects it.
Requested change: set ``max_bytes=262144`` on that payload field (the signer
frame cap is 256 KiB). This package does not fork the record.

CHANGE REQUEST: add these spellings to the border reason registry. They are
DENY-class, except where a comment says otherwise. Until that lands, border
results carry the string values and dependent checks must not import them as
``ReasonCode`` members.

- ``NOT_YET_VALID``: the caller-supplied ledger epoch is before ``not_before``.
- ``VALIDITY_EXPIRED``: the ledger epoch is after ``expires_at``. ``MANDATE_EXPIRED``
  is a different event and is not reused here.
- ``NONCE_REPLAY``: the pair (signer key id, nonce) was already accepted.
  ``IDEMPOTENCY_KEY_REUSED`` is an API error, not a border decision.
  ``COORDINATE_ALREADY_SIGNED`` is an observation coordinate, not a nonce.
- ``PAYLOAD_DIGEST_MISMATCH``: the signed ``payload_digest`` is not the object
  digest of the envelope payload.
- ``COSIGN_MISSING``: a declared co-signer has no valid signature. The report
  names which key id is absent.
- ``COSIGN_SAME_KEY``: more than one accepted signature block verifies under
  one key id. Two parties are required (spec p.497).
- ``SLOT_MISMATCH``: the statement's ``kind`` is not the declared slot.

Separate request, not a reason code: ``obs.statement`` has no ``observation_slot``
field. This package treats ``kind`` (a namespaced label, the same grammar as
``terms.observation_slots``) as that slot.
"""

from __future__ import annotations

from enum import Enum


class PendingReason(Enum):
    """Border reasons that are not in the frozen ``ReasonCode`` registry."""

    NOT_YET_VALID = "NOT_YET_VALID"
    VALIDITY_EXPIRED = "VALIDITY_EXPIRED"
    NONCE_REPLAY = "NONCE_REPLAY"
    PAYLOAD_DIGEST_MISMATCH = "PAYLOAD_DIGEST_MISMATCH"
    COSIGN_MISSING = "COSIGN_MISSING"
    COSIGN_SAME_KEY = "COSIGN_SAME_KEY"
    SLOT_MISMATCH = "SLOT_MISMATCH"

"""Digest function, text form, and the single tag registry.

``H(tag, x) = SHAKE256(u8(len(tag)) || tag || x)`` with a 64-byte output.
The tag is ``wwaa-poc/v1/<type>`` (plan and review U-07). A trailing NUL and
the uppercase ``WWAA-POC`` prefix in the older notes are superseded.

The text form is ``s512:`` plus 128 lower-case hex characters. Field names
that carry this form end in ``_digest``, except ``term_cid`` and
``app_schema_cid``.

``object_digest`` hashes canonical JSON of a body that already excludes
signatures. Ids, ``term_cid`` and Merkle leaves use that body (review U-06:
signatures are randomised). Domain tags are not JSON objects; callers pass
their raw preimage to ``digest``.

Merkle (not executed here; frozen so later code does not invent a second
construction, spec pp.94 and 485, review U-11):

- leaf = SHAKE256(0x00 || JCS(leaf))
- node = SHAKE256(0x01 || left || right), odd node promoted, never duplicated
- root = H(``wwaa-poc/v1/merkle.root``, u64be(n) || tree), including n = 0

Key ids are ``object_digest("key", key record)``, not review U-07's raw
``suite_id || pk``. One preimage language (canonical JSON) keeps a key id
from colliding with a second encoding under the same tag. The NUL-separated
raw form lost.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Mapping
from typing import Any

from wwaa_core.canonical import dumps, loads_strict

DIGEST_BYTES = 64
TAG_PREFIX = "wwaa-poc/v1/"
SIGNING_CONTEXT = b"wwaa-poc/v1"
HASH_SUITE = "shake256-512"
MERKLE_LEAF_PREFIX = b"\x00"
MERKLE_NODE_PREFIX = b"\x01"

# Fixture asset. Demurrage constants live with the money package.
# display_label is the text a node appends when it formats an amount.
FIXTURE_ASSET_ID = "knc:fixture:wwaa-poc"
FIXTURE_ASSET_EXPONENT = 6
FIXTURE_ASSET_DISPLAY_LABEL = "KNC"

# Closed asset registry. format_display refuses an id that is not a key.
ASSETS: dict[str, dict[str, int | str]] = {
    FIXTURE_ASSET_ID: {
        "exponent": FIXTURE_ASSET_EXPONENT,
        "display_label": FIXTURE_ASSET_DISPLAY_LABEL,
    },
}

# Suite ids and the lengths review U-01/U-02 require. No liboqs import.
SUITES: dict[str, dict[str, int | str]] = {
    "slh-dsa-shake-128s": {
        "liboqs": "SLH_DSA_PURE_SHAKE_128S",
        "public_key_bytes": 32,
        "secret_key_bytes": 64,
        "signature_bytes": 7856,
    },
    "slh-dsa-shake-128f": {
        "liboqs": "SLH_DSA_PURE_SHAKE_128F",
        "public_key_bytes": 32,
        "secret_key_bytes": 64,
        "signature_bytes": 17088,
    },
    "frodokem-640-shake-salted": {
        "liboqs": "FrodoKEM-640-SHAKE",
        "public_key_bytes": 9616,
        "ciphertext_bytes": 9752,
        "shared_secret_bytes": 16,
    },
}
SIGNATURE_SUITES = ("slh-dsa-shake-128s", "slh-dsa-shake-128f")
AEAD_SUITE = "chacha20-poly1305"
AEAD_NONCE_BYTES = 12
AEAD_TAG_BYTES = 16

# One tag per record type. The set must equal the type registry.
RECORD_TYPES: tuple[str, ...] = (
    "access.release",
    "access.reseal_request",
    "access.revocation",
    "account.policy_state",
    "action_intent",
    "active_state.summary",
    "app_terms",
    "auth.child_mandate",
    "auth.mandate",
    "auth.policy_update",
    "authorization",
    "bond.terms",
    "bundle.manifest",
    "client.rebind",
    "cold.stats",
    "compartment.manifest",
    "commerce.acceptance",
    "commerce.quote",
    "completion.attestation",
    "decision.record",
    "dispatch.envelope",
    "dispute.case_intent",
    "dispute.disposition",
    "dispute.evidence",
    "draft_intent",
    "equivocation.evidence",
    "finalized.checkpoint",
    "gate.decision",
    "key",
    "keyset",
    "ledger.checkpoint",
    "ledger.payload.bond_freeze",
    "ledger.payload.bond_post",
    "ledger.payload.bond_release",
    "ledger.payload.bond_slash",
    "ledger.payload.bond_unfreeze",
    "ledger.payload.clock_advance",
    "ledger.payload.decision_record",
    "ledger.payload.demurrage_sweep",
    "ledger.payload.hold_dispose",
    "ledger.payload.hold_freeze_slice",
    "ledger.payload.hold_open",
    "ledger.payload.hold_refund_breach",
    "ledger.payload.hold_release",
    "ledger.payload.hold_settle",
    "ledger.payload.issue_fixture",
    "ledger.payload.policy_update",
    "ledger.posting",
    "ledger.supplement.bond_post",
    "ledger.supplement.bond_slash",
    "ledger.supplement.hold_dispose",
    "ledger.supplement.hold_open",
    "ledger.supplement.hold_settle",
    "ledger.supplement.policy_update",
    "ledger.transaction",
    "module.procedure",
    "obs.cosigned",
    "obs.statement",
    "rights.grant",
    "rights.license",
    "rights.terms",
    "rights.use_receipt",
    "rights.utilization_event",
    "route.advert",
    "route.interest",
    "royalty.allocation",
    "royalty_policy",
    "signature.block",
    "signed.context",
    "signer.request",
    "signer.response",
    "signer.stats",
    "spine.bom",
    "spine.memory_event",
    "spine.owner_approval",
    "spine.promotion_decision",
    "spine.revision",
    "terms",
    "token",
    "validator.signature",
    "validator_set",
    "verify.import_report",
    "verify.request",
    "verify.response",
    "vouch.instruction",
    "vouch.receipt",
    "wwap.envelope",
)

# Tags that are not JSON records. Callers hash a raw preimage with digest().
DOMAIN_TYPES: tuple[str, ...] = (
    "app_schema",
    "cold.approval_binding",
    "cold.approval_code",
    "execution_domain",
    "genesis",
    "genesis.acceptance",
    "genesis.checkpoint_anchor",
    "genesis.policy_root",
    "ledger.apply-body",
    "ledger.substate.balances",
    "ledger.substate.bonds",
    "ledger.substate.budgets",
    "ledger.substate.holds",
    "ledger.substate.log",
    "ledger.substate.policy",
    "ledger.substate.root",
    "merkle.root",
    "sealed.kdf",
    "signer.audit",
    "spine.payload",
)

TAGS: dict[str, str] = {name: TAG_PREFIX + name for name in RECORD_TYPES}
DOMAIN_TAGS: dict[str, str] = {name: TAG_PREFIX + name for name in DOMAIN_TYPES}

_DIGEST_TEXT_RE = re.compile(r"^s512:[0-9a-f]{128}$")


class DigestError(ValueError):
    """A tag, a digest, or a body cannot be hashed under the registry."""


def digest(tag: str, data: bytes) -> bytes:
    """Return H(tag, data): 64 bytes of SHAKE256 over u8(len(tag)) || tag || data.

    The primitive accepts any ASCII tag of 2..255 bytes so a caller can hash a
    domain preimage. ``object_digest`` and ``tag_for`` are what restrict tags
    to the registry. A tag shorter than 2 bytes is rejected so the length
    prefix cannot be the Merkle leaf or node prefix alone (review U-07).
    """
    if not isinstance(tag, str) or not tag.isascii() or "\x00" in tag:
        raise DigestError("tag must be an ASCII string without NUL")
    raw = tag.encode("ascii")
    if not 2 <= len(raw) <= 255:
        raise DigestError("tag length must be 2..255 bytes")
    if not isinstance(data, bytes):
        raise DigestError("digest input must be bytes")
    shake = hashlib.shake_256()
    shake.update(bytes([len(raw)]))
    shake.update(raw)
    shake.update(data)
    return shake.digest(DIGEST_BYTES)


def digest_text(value: bytes) -> str:
    """``s512:`` plus 128 lower-case hex characters."""
    if not isinstance(value, bytes) or len(value) != DIGEST_BYTES:
        raise DigestError("digest text requires 64 bytes")
    return "s512:" + value.hex()


def parse_digest_text(text: str) -> bytes:
    """Parse the ``s512:`` text form. Upper case and other lengths are rejected."""
    if not isinstance(text, str) or _DIGEST_TEXT_RE.fullmatch(text) is None:
        raise DigestError("digest text must be s512: and 128 lower-case hex characters")
    return bytes.fromhex(text[5:])


def tag_for(type_name: str) -> str:
    """Return the registered tag for a record type or a domain name."""
    if type_name in TAGS:
        return TAGS[type_name]
    if type_name in DOMAIN_TAGS:
        return DOMAIN_TAGS[type_name]
    raise DigestError(f"unregistered type {type_name!r}")


def object_digest(type_name: str, body_without_signatures: Mapping[str, Any] | bytes) -> bytes:
    """Hash a signature-free body under the type's tag.

    A ``dict`` is canonicalised first. ``bytes`` must already be canonical JSON.
    The caller removes signature fields; this function does not look inside.
    """
    if type_name not in TAGS:
        raise DigestError(f"object_digest requires a registered record type, got {type_name!r}")
    if isinstance(body_without_signatures, bytes):
        loads_strict(body_without_signatures, reject_noncanonical=True)
        raw = body_without_signatures
    elif isinstance(body_without_signatures, dict):
        raw = dumps(body_without_signatures)
    else:
        raise DigestError("object body must be a dict or canonical bytes")
    return digest(TAGS[type_name], raw)

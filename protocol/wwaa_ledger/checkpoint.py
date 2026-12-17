"""Hash-chained checkpoint blocks and chain verification over the SQL journal.

Honesty note:
- This is a local, permissioned hash-chained checkpoint log operated by one
  administrator on one machine. It is NOT a public blockchain, NOT Byzantine-
  fault-tolerant, and NOT something the WWAA v5.3 public draft defines (the
  spec requires no native chain, p. 71, and labels its own checkpoint sketch
  "issuer finality is not blockchain finality", p. 464).
- Checkpoint body field names follow the spec sketch on p. 464 (``issuer``,
  ``log_namespace``, ``branch_id``, ``epoch``, ``sequence``,
  ``previous_checkpoint_digest``, ``hash_suite``, ``omniroot``,
  ``history_root``, ``history_size``, ``compartment_manifest_digest``,
  ``covered_stream_position``, ``status``, ``issued_at``), plus
  ``validator_set_digest`` and ``threshold`` from the design brief/plan.
- ``status`` inside the signed ``ledger.checkpoint`` body remains ``PROPOSED``;
  finality is carried by the detached ``validator.signature`` set on
  ``FinalizedCheckpoint`` (``ISSUED_FINAL``).
- ``omniroot`` uses the visibility-compartment leaf encoding from spec p. 242
  (``{label, schema, revision_root, blinding}``) over ledger sub-state roots
  supplied by the journal. Blinding defaults to 32 zero bytes because
  validators re-execute all transactions and see full state (appendix C).
- ``history_root`` is a cumulative count-bound Merkle root over all
  signature-free event bodies up to this checkpoint. The current block's
  transaction Merkle root (``tx_root``) is committed inside
  ``compartment_manifest_digest`` so it is cryptographically bound into the
  frozen ``ledger.checkpoint`` body without adding non-schema fields (see
  change request CR-CHAIN-03).
"""

from __future__ import annotations

import copy
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from wwaa_core.canonical import CanonicalError, dumps, format_index, loads_strict, parse_hex, parse_index
from wwaa_core.crypto_pq.public import verify as pq_verify
from wwaa_core.dst import HASH_SUITE, DigestError, digest, digest_text, parse_digest_text
from wwaa_core.merkle import merkle_root_canonical_text, merkle_root_text
from wwaa_core.types import REGISTRY, SchemaError, digest_body, record_digest, validate

from wwaa_ledger.quorum import (
    QuorumError,
    QuorumResult,
    SigningProfile,
    VerifyFn,
    validator_set_digest,
    verify_quorum,
)

COMPARTMENT_LEAF_SCHEMA = "wwaa-poc/compartment.leaf/1"
COMPARTMENT_MANIFEST_SCHEMA = "wwaa-poc/compartment.manifest/1"
COMPARTMENT_MANIFEST_TAG = "wwaa-poc/v1/compartment.manifest"
FINALIZED_BLOCK_SCHEMA = "wwaa-poc/finalized.checkpoint/1"
CHAIN_BUNDLE_SCHEMA = "wwaa-poc/checkpoint.chain/1"
DEFAULT_BLINDING_HEX = "00" * 32

DEFAULT_COMPARTMENTS: tuple[str, ...] = (
    "postings",
    "holds-disputes",
    "rights",
    "demurrage",
    "policy-epoch",
    "decisions",
)


class CheckpointError(ValueError):
    """Raised when constructing, finalising, or decoding a checkpoint fails."""


@dataclass(frozen=True, slots=True)
class ProposedCheckpoint:
    """A proposed (unsigned) checkpoint block plus its derived commitment metadata."""

    body: dict[str, Any]
    body_digest: str
    tx_root: str
    compartment_manifest: dict[str, Any]


@dataclass(frozen=True, slots=True)
class FinalizedCheckpoint:
    """A finalised checkpoint block pairing the frozen ``PROPOSED`` body with quorum votes.

    Records ``signing_profile`` explicitly so production (``production-128s``)
    and fast-tier test (``test-128f``) chains are never confused.
    """

    body: dict[str, Any]
    body_digest: str
    tx_root: str
    compartment_manifest: dict[str, Any]
    signing_profile: SigningProfile
    signatures: tuple[dict[str, Any], ...]
    status: str = "ISSUED_FINAL"

    def to_dict(self) -> dict[str, Any]:
        """Serialise to a canonical JSON-compatible dictionary."""
        return {
            "schema": FINALIZED_BLOCK_SCHEMA,
            "status": self.status,
            "signing_profile": self.signing_profile.value,
            "body_digest": self.body_digest,
            "tx_root": self.tx_root,
            "compartment_manifest": copy.deepcopy(self.compartment_manifest),
            "body": copy.deepcopy(self.body),
            "signatures": [copy.deepcopy(sig) for sig in self.signatures],
        }

    def to_bytes(self) -> bytes:
        """Serialise to RFC 8785 canonical JSON bytes."""
        return dumps(self.to_dict())

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> FinalizedCheckpoint:
        """Parse a finalised checkpoint dictionary without verifying signatures."""
        if not isinstance(data, Mapping):
            raise CheckpointError("finalised checkpoint must be a mapping")
        expected_keys = {
            "schema",
            "status",
            "signing_profile",
            "body_digest",
            "tx_root",
            "compartment_manifest",
            "body",
            "signatures",
        }
        actual_keys = set(data)
        if actual_keys != expected_keys:
            missing = sorted(expected_keys - actual_keys)
            extra = sorted(actual_keys - expected_keys)
            raise CheckpointError(f"finalised checkpoint keys mismatch (missing={missing}, extra={extra})")
        if data["schema"] != FINALIZED_BLOCK_SCHEMA:
            raise CheckpointError(f"unexpected finalised checkpoint schema: {data['schema']!r}")
        if not isinstance(data["status"], str):
            raise CheckpointError("status must be a string")
        try:
            profile = SigningProfile.parse(data["signing_profile"])
        except QuorumError as exc:
            raise CheckpointError(str(exc)) from exc
        if not isinstance(data["body_digest"], str) or not isinstance(data["tx_root"], str):
            raise CheckpointError("body_digest and tx_root must be digest strings")
        if not isinstance(data["body"], dict):
            raise CheckpointError("body must be a dict")
        if not isinstance(data["compartment_manifest"], dict):
            raise CheckpointError("compartment_manifest must be a dict")
        sigs = data["signatures"]
        if not isinstance(sigs, list) or any(not isinstance(item, dict) for item in sigs):
            raise CheckpointError("signatures must be a list of objects")
        return cls(
            body=copy.deepcopy(data["body"]),
            body_digest=data["body_digest"],
            tx_root=data["tx_root"],
            compartment_manifest=copy.deepcopy(data["compartment_manifest"]),
            signing_profile=profile,
            signatures=tuple(copy.deepcopy(item) for item in sigs),
            status=data["status"],
        )

    @classmethod
    def from_bytes(cls, raw: bytes) -> FinalizedCheckpoint:
        """Parse strictly canonical JSON bytes into a ``FinalizedCheckpoint``."""
        try:
            parsed = loads_strict(raw, reject_noncanonical=True)
        except CanonicalError as exc:
            raise CheckpointError(f"non-canonical finalised checkpoint bytes: {exc}") from exc
        return cls.from_dict(parsed)


@dataclass(frozen=True, slots=True)
class BlockVerificationResult:
    """Result of verifying a single finalised checkpoint block."""

    valid: bool
    body_digest: str | None
    sequence: int | None
    signing_profile: str | None
    quorum: QuorumResult | None = None
    reason: str | None = None


@dataclass(frozen=True, slots=True)
class ChainVerificationResult:
    """Result of verifying a checkpoint chain from genesis.

    When ``valid`` is ``False``, ``first_bad_index``, ``first_bad_sequence``,
    ``first_bad_digest``, and ``reason`` identify the first failing block.
    """

    valid: bool
    verified_blocks: int
    first_bad_index: int | None = None
    first_bad_sequence: int | None = None
    first_bad_digest: str | None = None
    reason: str | None = None


def canonical_leaf_bytes(item: Mapping[str, Any] | bytes) -> bytes:
    """Return canonical JSON bytes for a Merkle leaf with signature material stripped.

    Signatures are randomised (review U-06), so registered wire records (such as
    ``wwap.envelope`` or ``signature.block``) have ``digest=False`` fields
    removed via ``wwaa_core.types.digest_body`` before hashing.
    """
    if isinstance(item, bytes):
        parsed = loads_strict(item, reject_noncanonical=True)
        if isinstance(parsed, dict):
            return _strip_if_registered(parsed)
        return item
    if isinstance(item, Mapping):
        return _strip_if_registered(dict(item))
    raise CheckpointError(f"Merkle leaf must be a mapping or canonical bytes, got {type(item).__name__}")


def _strip_if_registered(obj: dict[str, Any]) -> bytes:
    schema = obj.get("schema")
    if isinstance(schema, str) and schema.startswith("wwaa-poc/") and schema.endswith("/1"):
        type_id = schema[len("wwaa-poc/") : -len("/1")]
        if type_id in REGISTRY:
            return dumps(digest_body(type_id, obj))
    return dumps(obj)


def checkpoint_body_digest(body: Mapping[str, Any]) -> str:
    """Validate a ``ledger.checkpoint`` body and return its ``s512:`` object digest."""
    validated = validate("ledger.checkpoint", dict(body))
    return digest_text(record_digest("ledger.checkpoint", validated))


def compute_tx_root(transactions: Sequence[Mapping[str, Any] | bytes]) -> str:
    """Compute the count-bound Merkle root over a block's signature-free transactions."""
    leaves = [canonical_leaf_bytes(tx) for tx in transactions]
    return merkle_root_text(leaves)


def compute_history_root(events: Sequence[Mapping[str, Any] | bytes]) -> tuple[str, int]:
    """Compute the cumulative ``(history_root, history_size)`` over all events so far."""
    leaves = [canonical_leaf_bytes(ev) for ev in events]
    return merkle_root_text(leaves), len(leaves)


def build_compartment_leaves(
    substate_roots: Mapping[str, str],
    *,
    blindings: Mapping[str, str] | None = None,
) -> list[dict[str, Any]]:
    """Encode ledger sub-state roots as sorted spec p. 242 compartment leaves.

    Each leaf has ``{label, schema, revision_root, blinding}``. ``substate_roots``
    maps compartment label -> ``s512:`` root digest supplied by the journal.
    """
    if not isinstance(substate_roots, Mapping):
        raise CheckpointError("substate_roots must be a mapping")
    leaves: list[dict[str, Any]] = []
    for label in sorted(substate_roots):
        if not isinstance(label, str) or not label:
            raise CheckpointError("compartment label must be a non-empty string")
        root_text = substate_roots[label]
        try:
            parse_digest_text(root_text)
        except DigestError as exc:
            raise CheckpointError(f"invalid sub-state root for compartment {label!r}: {exc}") from exc
        blinding = DEFAULT_BLINDING_HEX if blindings is None else blindings.get(label, DEFAULT_BLINDING_HEX)
        try:
            raw_blinding = parse_hex(blinding)
        except CanonicalError as exc:
            raise CheckpointError(f"invalid blinding hex for compartment {label!r}: {exc}") from exc
        if len(raw_blinding) != 32:
            raise CheckpointError(f"blinding for compartment {label!r} must be 32 bytes")
        leaves.append(
            {
                "label": label,
                "schema": COMPARTMENT_LEAF_SCHEMA,
                "revision_root": root_text,
                "blinding": blinding,
            }
        )
    return leaves


def compute_omniroot(
    substate_roots: Mapping[str, str],
    *,
    blindings: Mapping[str, str] | None = None,
) -> tuple[str, list[dict[str, Any]]]:
    """Compute the count-bound OmniRoot over spec p. 242 compartment leaves."""
    leaves = build_compartment_leaves(substate_roots, blindings=blindings)
    return merkle_root_canonical_text(leaves), leaves


def build_compartment_manifest(
    compartment_leaves: Sequence[Mapping[str, Any]],
    *,
    tx_root: str,
    tx_count: int,
) -> tuple[dict[str, Any], str]:
    """Build the canonical compartment manifest binding sub-state leaves and ``tx_root``."""
    try:
        parse_digest_text(tx_root)
    except DigestError as exc:
        raise CheckpointError(f"invalid tx_root: {exc}") from exc
    if type(tx_count) is not int or tx_count < 0:
        raise CheckpointError("tx_count must be a non-negative integer")
    manifest = {
        "schema": COMPARTMENT_MANIFEST_SCHEMA,
        "compartments": [dict(leaf) for leaf in compartment_leaves],
        "tx_root": tx_root,
        "tx_count": format_index(tx_count),
    }
    return manifest, compartment_manifest_digest(manifest)


def compartment_manifest_digest(manifest: Mapping[str, Any]) -> str:
    """Compute the domain-separated ``s512:`` digest of a compartment manifest."""
    return digest_text(digest(COMPARTMENT_MANIFEST_TAG, dumps(dict(manifest))))


def build_checkpoint(
    *,
    height: int,
    previous_checkpoint_digest: str | None,
    block_transactions: Sequence[Mapping[str, Any] | bytes],
    substate_roots: Mapping[str, str],
    validator_set: Mapping[str, Any],
    epoch: int,
    issued_at: int,
    covered_stream_position: int | None = None,
    prior_events: Sequence[Mapping[str, Any] | bytes] | None = None,
    cumulative_events: Sequence[Mapping[str, Any] | bytes] | None = None,
    blindings: Mapping[str, str] | None = None,
    issuer: str = "ledger-sequencer",
    log_namespace: str = "ledger",
    branch_id: str = "main",
    genesis_sequence: int = 0,
) -> ProposedCheckpoint:
    """Build and validate a proposed ``ledger.checkpoint`` block.

    Either ``cumulative_events`` (full event list through this block) or
    ``prior_events`` (events before this block, to which ``block_transactions``
    are appended) may be given; if both are omitted, ``block_transactions`` alone
    forms the cumulative history (genesis).
    """
    if type(height) is not int or height < 0:
        raise CheckpointError("height must be a non-negative integer")
    if height == genesis_sequence:
        if previous_checkpoint_digest is not None:
            raise CheckpointError("genesis checkpoint must have previous_checkpoint_digest=None")
    else:
        if height < genesis_sequence:
            raise CheckpointError(f"height {height} is below genesis_sequence {genesis_sequence}")
        if previous_checkpoint_digest is None:
            raise CheckpointError("non-genesis checkpoint requires previous_checkpoint_digest")
        try:
            parse_digest_text(previous_checkpoint_digest)
        except DigestError as exc:
            raise CheckpointError(f"invalid previous_checkpoint_digest: {exc}") from exc

    if prior_events is not None and cumulative_events is not None:
        raise CheckpointError("pass either prior_events or cumulative_events, not both")

    tx_leaves = [canonical_leaf_bytes(tx) for tx in block_transactions]
    tx_root = merkle_root_text(tx_leaves)

    if cumulative_events is not None:
        all_leaves = [canonical_leaf_bytes(ev) for ev in cumulative_events]
    elif prior_events is not None:
        all_leaves = [canonical_leaf_bytes(ev) for ev in prior_events] + tx_leaves
    else:
        all_leaves = tx_leaves

    history_root = merkle_root_text(all_leaves)
    history_size = len(all_leaves)

    omniroot, compartment_leaves = compute_omniroot(substate_roots, blindings=blindings)
    manifest, manifest_digest = build_compartment_manifest(
        compartment_leaves,
        tx_root=tx_root,
        tx_count=len(tx_leaves),
    )

    validated_set = validate("validator_set", dict(validator_set))
    vset_digest = validator_set_digest(validated_set)
    threshold: int = validated_set["threshold"]

    stream_pos = history_size if covered_stream_position is None else covered_stream_position
    if type(stream_pos) is not int or stream_pos < 0:
        raise CheckpointError("covered_stream_position must be a non-negative integer")
    if type(epoch) is not int or epoch < 0:
        raise CheckpointError("epoch must be a non-negative integer")
    if type(issued_at) is not int or issued_at < 0:
        raise CheckpointError("issued_at must be a non-negative integer")

    body = validate(
        "ledger.checkpoint",
        {
            "schema": "wwaa-poc/ledger.checkpoint/1",
            "issuer": issuer,
            "log_namespace": log_namespace,
            "branch_id": branch_id,
            "epoch": format_index(epoch),
            "sequence": format_index(height),
            "previous_checkpoint_digest": previous_checkpoint_digest,
            "hash_suite": HASH_SUITE,
            "omniroot": omniroot,
            "history_root": history_root,
            "history_size": format_index(history_size),
            "compartment_manifest_digest": manifest_digest,
            "covered_stream_position": format_index(stream_pos),
            "status": "PROPOSED",
            "issued_at": format_index(issued_at),
            "validator_set_digest": vset_digest,
            "threshold": threshold,
        },
    )
    body_digest = checkpoint_body_digest(body)
    return ProposedCheckpoint(
        body=body,
        body_digest=body_digest,
        tx_root=tx_root,
        compartment_manifest=manifest,
    )


def finalize_checkpoint(
    proposed: ProposedCheckpoint,
    votes: Sequence[Mapping[str, Any]],
    *,
    validator_set: Mapping[str, Any],
    key_records: Mapping[str, Mapping[str, Any]],
    signing_profile: SigningProfile = SigningProfile.PRODUCTION_128S,
    expected_execution_domain_digest: str | None = None,
    verify_fn: VerifyFn = pq_verify,
) -> FinalizedCheckpoint:
    """Finalise a proposed checkpoint once threshold distinct valid votes are present.

    Fails closed with ``CheckpointError`` when quorum is not met.
    """
    profile = SigningProfile.parse(signing_profile)
    quorum = verify_quorum(
        votes,
        body=proposed.body,
        validator_set=validator_set,
        key_records=key_records,
        signing_profile=profile,
        expected_execution_domain_digest=expected_execution_domain_digest,
        verify_fn=verify_fn,
    )
    if not quorum.finalized:
        raise CheckpointError(quorum.reason or "quorum not reached")

    return FinalizedCheckpoint(
        body=copy.deepcopy(proposed.body),
        body_digest=proposed.body_digest,
        tx_root=proposed.tx_root,
        compartment_manifest=copy.deepcopy(proposed.compartment_manifest),
        signing_profile=profile,
        signatures=tuple(copy.deepcopy(dict(vote)) for vote in votes),
        status="ISSUED_FINAL",
    )


def verify_checkpoint(
    block: FinalizedCheckpoint | Mapping[str, Any],
    *,
    validator_set: Mapping[str, Any],
    key_records: Mapping[str, Mapping[str, Any]],
    expected_profile: SigningProfile = SigningProfile.PRODUCTION_128S,
    expected_execution_domain_digest: str | None = None,
    block_transactions: Sequence[Mapping[str, Any] | bytes] | None = None,
    cumulative_events: Sequence[Mapping[str, Any] | bytes] | None = None,
    substate_roots: Mapping[str, str] | None = None,
    blindings: Mapping[str, str] | None = None,
    verify_fn: VerifyFn = pq_verify,
) -> BlockVerificationResult:
    """Verify a single finalised checkpoint block against pinned validator state.

    Defaults to ``expected_profile=SigningProfile.PRODUCTION_128S`` so test-128f
    blocks are rejected unless the caller explicitly selects ``TEST_128F``.
    """
    try:
        profile = SigningProfile.parse(expected_profile)
    except QuorumError as exc:
        return BlockVerificationResult(
            valid=False, body_digest=None, sequence=None, signing_profile=None, reason=str(exc)
        )

    if isinstance(block, Mapping):
        try:
            block = FinalizedCheckpoint.from_dict(block)
        except CheckpointError as exc:
            return BlockVerificationResult(
                valid=False, body_digest=None, sequence=None, signing_profile=None, reason=str(exc)
            )
    elif not isinstance(block, FinalizedCheckpoint):
        return BlockVerificationResult(
            valid=False,
            body_digest=None,
            sequence=None,
            signing_profile=None,
            reason=f"expected FinalizedCheckpoint, got {type(block).__name__}",
        )

    seq_hint = _safe_sequence(block.body)
    profile_val = block.signing_profile.value if isinstance(block.signing_profile, SigningProfile) else str(block.signing_profile)

    if block.status != "ISSUED_FINAL":
        return BlockVerificationResult(
            valid=False,
            body_digest=block.body_digest,
            sequence=seq_hint,
            signing_profile=profile_val,
            reason=f"unexpected finalised block status {block.status!r}",
        )

    if block.signing_profile is not profile:
        return BlockVerificationResult(
            valid=False,
            body_digest=block.body_digest,
            sequence=seq_hint,
            signing_profile=profile_val,
            reason=f"block signing profile {profile_val!r} does not match expected {profile.value!r}",
        )

    try:
        validated_body = validate("ledger.checkpoint", dict(block.body))
        computed_digest = checkpoint_body_digest(validated_body)
        seq = parse_index(validated_body["sequence"])
    except (SchemaError, DigestError, CanonicalError) as exc:
        return BlockVerificationResult(
            valid=False,
            body_digest=block.body_digest,
            sequence=seq_hint,
            signing_profile=profile_val,
            reason=f"invalid checkpoint body: {exc}",
        )

    if block.body_digest != computed_digest:
        return BlockVerificationResult(
            valid=False,
            body_digest=block.body_digest,
            sequence=seq,
            signing_profile=profile_val,
            reason="declared body_digest does not match recomputed checkpoint body digest",
        )

    manifest_err = _verify_manifest_and_roots(
        block,
        validated_body,
        block_transactions=block_transactions,
        cumulative_events=cumulative_events,
        substate_roots=substate_roots,
        blindings=blindings,
    )
    if manifest_err is not None:
        return BlockVerificationResult(
            valid=False,
            body_digest=computed_digest,
            sequence=seq,
            signing_profile=profile_val,
            reason=manifest_err,
        )

    try:
        quorum = verify_quorum(
            block.signatures,
            body=validated_body,
            validator_set=validator_set,
            key_records=key_records,
            signing_profile=profile,
            expected_execution_domain_digest=expected_execution_domain_digest,
            verify_fn=verify_fn,
        )
    except (SchemaError, QuorumError, DigestError, CanonicalError) as exc:
        return BlockVerificationResult(
            valid=False,
            body_digest=computed_digest,
            sequence=seq,
            signing_profile=profile_val,
            reason=f"quorum verification error: {exc}",
        )

    if not quorum.finalized:
        return BlockVerificationResult(
            valid=False,
            body_digest=computed_digest,
            sequence=seq,
            signing_profile=profile_val,
            quorum=quorum,
            reason=quorum.reason or "quorum not reached",
        )

    return BlockVerificationResult(
        valid=True,
        body_digest=computed_digest,
        sequence=seq,
        signing_profile=profile_val,
        quorum=quorum,
    )


def verify_chain(
    blocks: Sequence[FinalizedCheckpoint | Mapping[str, Any]],
    *,
    validator_set: Mapping[str, Any],
    key_records: Mapping[str, Mapping[str, Any]],
    expected_profile: SigningProfile = SigningProfile.PRODUCTION_128S,
    expected_execution_domain_digest: str | None = None,
    genesis_sequence: int = 0,
    verify_fn: VerifyFn = pq_verify,
) -> ChainVerificationResult:
    """Verify a checkpoint chain from genesis, naming the first bad block and why."""
    if not blocks:
        return ChainVerificationResult(
            valid=False,
            verified_blocks=0,
            first_bad_index=0,
            reason="chain is empty",
        )

    prev_digest: str | None = None
    prev_seq: int | None = None
    prev_epoch: int | None = None
    prev_issued_at: int | None = None
    prev_history_size: int | None = None
    prev_stream_pos: int | None = None
    chain_coord: tuple[str, str, str] | None = None

    for idx, raw_block in enumerate(blocks):
        res = verify_checkpoint(
            raw_block,
            validator_set=validator_set,
            key_records=key_records,
            expected_profile=expected_profile,
            expected_execution_domain_digest=expected_execution_domain_digest,
            verify_fn=verify_fn,
        )
        if not res.valid:
            return ChainVerificationResult(
                valid=False,
                verified_blocks=idx,
                first_bad_index=idx,
                first_bad_sequence=res.sequence,
                first_bad_digest=res.body_digest,
                reason=f"block {idx}: {res.reason}",
            )

        body = raw_block.body if isinstance(raw_block, FinalizedCheckpoint) else raw_block["body"]
        seq = parse_index(body["sequence"])
        epoch = parse_index(body["epoch"])
        issued_at = parse_index(body["issued_at"])
        history_size = parse_index(body["history_size"])
        stream_pos = parse_index(body["covered_stream_position"])
        coord = (body["issuer"], body["log_namespace"], body["branch_id"])

        link_err: str | None = None
        if idx == 0:
            if seq != genesis_sequence:
                link_err = f"genesis sequence {seq} does not equal expected {genesis_sequence}"
            elif body["previous_checkpoint_digest"] is not None:
                link_err = "genesis block must have previous_checkpoint_digest=None"
            chain_coord = coord
        else:
            assert prev_seq is not None and prev_digest is not None
            assert prev_epoch is not None and prev_issued_at is not None
            assert prev_history_size is not None and prev_stream_pos is not None
            if seq != prev_seq + 1:
                link_err = f"sequence gap: expected {prev_seq + 1}, got {seq}"
            elif body["previous_checkpoint_digest"] != prev_digest:
                link_err = "previous_checkpoint_digest does not match prior block digest"
            elif coord != chain_coord:
                link_err = f"chain identity changed from {chain_coord!r} to {coord!r}"
            elif epoch < prev_epoch:
                link_err = f"ledger epoch moved backwards: {epoch} < {prev_epoch}"
            elif issued_at < prev_issued_at:
                link_err = f"issued_at moved backwards: {issued_at} < {prev_issued_at}"
            elif history_size < prev_history_size:
                link_err = f"history_size shrank: {history_size} < {prev_history_size}"
            elif stream_pos < prev_stream_pos:
                link_err = f"covered_stream_position moved backwards: {stream_pos} < {prev_stream_pos}"

        if link_err is not None:
            return ChainVerificationResult(
                valid=False,
                verified_blocks=idx,
                first_bad_index=idx,
                first_bad_sequence=seq,
                first_bad_digest=res.body_digest,
                reason=f"block {idx}: {link_err}",
            )

        prev_digest = res.body_digest
        prev_seq = seq
        prev_epoch = epoch
        prev_issued_at = issued_at
        prev_history_size = history_size
        prev_stream_pos = stream_pos

    return ChainVerificationResult(valid=True, verified_blocks=len(blocks))


def serialize_chain(
    blocks: Sequence[FinalizedCheckpoint],
    *,
    validator_set: Mapping[str, Any],
    key_records: Mapping[str, Mapping[str, Any]],
    execution_domain_digest: str,
) -> bytes:
    """Serialise a chain and its public verification anchors to canonical JSON bytes.

    Contains public keys and signatures only — never secret key material.
    """
    validated_set = validate("validator_set", dict(validator_set))
    parse_digest_text(execution_domain_digest)
    ordered_keys = {kid: validate("key", dict(rec)) for kid, rec in sorted(key_records.items())}
    bundle = {
        "schema": CHAIN_BUNDLE_SCHEMA,
        "execution_domain_digest": execution_domain_digest,
        "validator_set": validated_set,
        "key_records": ordered_keys,
        "blocks": [block.to_dict() for block in blocks],
    }
    return dumps(bundle)


def deserialize_chain(raw: bytes) -> tuple[list[FinalizedCheckpoint], dict[str, Any], dict[str, dict[str, Any]], str]:
    """Deserialise canonical chain bundle bytes into ``(blocks, validator_set, key_records, domain_digest)``."""
    try:
        parsed = loads_strict(raw, reject_noncanonical=True)
    except CanonicalError as exc:
        raise CheckpointError(f"non-canonical chain bundle bytes: {exc}") from exc
    if not isinstance(parsed, dict) or parsed.get("schema") != CHAIN_BUNDLE_SCHEMA:
        raise CheckpointError("unexpected chain bundle schema")
    expected_keys = {"schema", "execution_domain_digest", "validator_set", "key_records", "blocks"}
    if set(parsed) != expected_keys:
        raise CheckpointError("chain bundle fields mismatch")
    domain = parsed["execution_domain_digest"]
    try:
        parse_digest_text(domain)
    except DigestError as exc:
        raise CheckpointError(f"invalid execution_domain_digest: {exc}") from exc
    vset = validate("validator_set", parsed["validator_set"])
    raw_keys = parsed["key_records"]
    if not isinstance(raw_keys, dict):
        raise CheckpointError("key_records must be a mapping")
    key_records = {kid: validate("key", rec) for kid, rec in raw_keys.items()}
    raw_blocks = parsed["blocks"]
    if not isinstance(raw_blocks, list):
        raise CheckpointError("blocks must be a list")
    blocks = [FinalizedCheckpoint.from_dict(item) for item in raw_blocks]
    return blocks, vset, key_records, domain


def _verify_manifest_and_roots(
    block: FinalizedCheckpoint,
    validated_body: dict[str, Any],
    *,
    block_transactions: Sequence[Mapping[str, Any] | bytes] | None,
    cumulative_events: Sequence[Mapping[str, Any] | bytes] | None,
    substate_roots: Mapping[str, str] | None,
    blindings: Mapping[str, str] | None,
) -> str | None:
    manifest = block.compartment_manifest
    if not isinstance(manifest, dict) or manifest.get("schema") != COMPARTMENT_MANIFEST_SCHEMA:
        return "compartment_manifest has invalid schema"
    if set(manifest) != {"schema", "compartments", "tx_root", "tx_count"}:
        return "compartment_manifest fields mismatch"
    try:
        recomputed_manifest_digest = compartment_manifest_digest(manifest)
    except (CanonicalError, DigestError) as exc:
        return f"cannot hash compartment_manifest: {exc}"
    if recomputed_manifest_digest != validated_body["compartment_manifest_digest"]:
        return "compartment_manifest_digest does not match compartment_manifest"
    if manifest["tx_root"] != block.tx_root:
        return "block tx_root does not match compartment_manifest tx_root"

    compartments = manifest["compartments"]
    if not isinstance(compartments, list):
        return "compartment_manifest compartments must be a list"
    try:
        recomputed_omniroot = merkle_root_canonical_text(compartments)
    except CanonicalError as exc:
        return f"cannot recompute omniroot from compartment_manifest: {exc}"
    if recomputed_omniroot != validated_body["omniroot"]:
        return "checkpoint omniroot does not match compartment leaves"

    if substate_roots is not None:
        expected_omni, _ = compute_omniroot(substate_roots, blindings=blindings)
        if expected_omni != validated_body["omniroot"]:
            return "checkpoint omniroot does not match supplied substate_roots"

    if block_transactions is not None:
        expected_tx_root = compute_tx_root(block_transactions)
        if expected_tx_root != block.tx_root:
            return "block tx_root does not match supplied block_transactions"
        if manifest["tx_count"] != format_index(len(block_transactions)):
            return "compartment_manifest tx_count does not match supplied block_transactions"

    if cumulative_events is not None:
        expected_hist_root, expected_hist_size = compute_history_root(cumulative_events)
        if expected_hist_root != validated_body["history_root"]:
            return "checkpoint history_root does not match supplied cumulative_events"
        if validated_body["history_size"] != format_index(expected_hist_size):
            return "checkpoint history_size does not match supplied cumulative_events"

    return None


def _safe_sequence(body: Any) -> int | None:
    if isinstance(body, Mapping):
        raw = body.get("sequence")
        if isinstance(raw, str):
            try:
                return parse_index(raw)
            except CanonicalError:
                return None
    return None


__all__ = [
    "CHAIN_BUNDLE_SCHEMA",
    "COMPARTMENT_LEAF_SCHEMA",
    "COMPARTMENT_MANIFEST_SCHEMA",
    "COMPARTMENT_MANIFEST_TAG",
    "DEFAULT_BLINDING_HEX",
    "DEFAULT_COMPARTMENTS",
    "FINALIZED_BLOCK_SCHEMA",
    "BlockVerificationResult",
    "ChainVerificationResult",
    "CheckpointError",
    "FinalizedCheckpoint",
    "ProposedCheckpoint",
    "build_checkpoint",
    "build_compartment_leaves",
    "build_compartment_manifest",
    "canonical_leaf_bytes",
    "checkpoint_body_digest",
    "compartment_manifest_digest",
    "compute_history_root",
    "compute_omniroot",
    "compute_tx_root",
    "deserialize_chain",
    "finalize_checkpoint",
    "serialize_chain",
    "verify_chain",
    "verify_checkpoint",
]

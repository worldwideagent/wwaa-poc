"""SPINE revision, memory event, promotion, owner approval and BOM manifest.

Enum tokens are upper case. Appendix L's lower-case materiality spellings,
including the hyphen in ``execution-only``, lost.

A memory-event digest is the ordinary object digest of this record, and
``prev_digest`` sits inside the body. Appendix L.1's preimage
``H(tag, prev_digest, JCS(body))`` is not used: one preimage language keeps
event ids from depending on a second concatenation. The bytes differ from L.1.

Promotion into ``PROCEDURES`` requires an owner-approval digest. Other classes
may leave it null. The owner-approval record is what the cold root signs
with ``SIGN_APPROVAL`` (reference C3's ``SIGN_PROMOTION_APPROVAL`` lost).

A ``GENESIS_SEEDED`` memory event records a procedure loaded at genesis, with
no promotion decision. That event requires ``genesis_digest`` and
``seed_index``. Every other event kind refuses those fields. The same token
is a revision status on a ``spine.bom`` dependency. The event id is still the
ordinary object digest. This record adds no domain tag.
"""

from __future__ import annotations

from typing import Any

from wwaa_core.actions import ActionKind
from wwaa_core.canonical import parse_index
from wwaa_core.types.checks import require_order
from wwaa_core.types.examples import D, ex
from wwaa_core.types.model import (
    Field,
    Record,
    SchemaError,
    arr,
    const,
    digest,
    enum,
    ident,
    index,
    integer,
    item,
    label,
    obj,
    schema_field,
)

_CLASSES = ("STATE", "PROCEDURES", "INVARIANTS", "NOTES", "EPISODES")
_COMPARTMENTS = ("PRIVATE", "MESH", "PUBLIC_ADVISORY")
GENESIS_SEEDED = "GENESIS_SEEDED"
_EVENTS = (
    "REVISION_APPENDED",
    "EVALUATED",
    "PROMOTION_REQUESTED",
    "PROMOTED",
    "REJECTED",
    "PROMOTION_CONFLICT",
    "WITHDRAWN",
    "STALE_MARKED",
    "REVALIDATED",
    "BOM_DECLARED",
    "CHECKPOINT_ISSUED",
    "IMPORTED",
    GENESIS_SEEDED,
)
_REVISION_STATUS = (
    "CAPTURED",
    "PROMOTION_REQUESTED",
    "PROMOTED",
    "REJECTED",
    "SUPERSEDED",
    GENESIS_SEEDED,
)
_REV_ID_PATTERN = r"^(?:[a-z0-9][a-z0-9._:-]{0,127}|s512:[0-9a-f]{128})$"
_APPROVALS = (
    "MANDATE_ISSUE",
    "PROMOTION_APPROVAL",
    "CLIENT_REBIND",
    "EPOCH_BUMP",
    "ACTION_APPROVAL",
)
_EDGES = ("DERIVED_FROM", "SUPPORTS", "CONTRADICTS", "SUPERSEDES", "INVALIDATES")
_MATERIAL = ("ESSENTIAL", "CORROBORATING", "BACKGROUND", "EXECUTION_ONLY")
_COMPLETENESS = (
    "COMPLETE_FOR_DECLARED_CLOSURE",
    "TRUNCATED",
    "MISSING_WITNESS",
    "UNKNOWN_SOURCE",
)
_ACTIONS = tuple(kind.value for kind in ActionKind)


def _rev_id(name: str) -> Field:
    """A short revision ident, or the full ``s512:`` revision id."""
    return Field(name, "str", pattern=_REV_ID_PATTERN, max_len=133)


_REVREF = (ident("issuer"), _rev_id("revision_id"), digest("digest"))
_ARTIFACT = (
    enum("kind", ("ANSWER", "PROCEDURE")),
    ident("object_id"),
    _rev_id("revision_id"),
    digest("digest"),
)
_LIMITS = (
    index("max_depth"),
    index("max_nodes"),
    index("max_edges"),
    const("cycle_rule", "REJECT"),
)
_RIGHTS = (
    digest("grant_digest", null=True),
    digest("license_digest", null=True),
    arr("actions", item("enum", values=_ACTIONS), min_items=0),
)
_ROYALTY = (digest("royalty_policy_digest", null=True), ident("obligation_id", null=True))
_DEP = (
    index("ordinal"),
    obj("ref", _REVREF),
    enum("edge_type", _EDGES),
    enum("materiality", _MATERIAL),
    obj("rights", _RIGHTS),
    obj("royalty", _ROYALTY),
    enum("status", _REVISION_STATUS, optional=True),
)
_CONTRIBUTOR = (ident("contributor_id"), integer("weight", minimum=0, maximum=2**53 - 1))
_UNKNOWN = (digest("hint_digest"), label("reason"))
_REVOKED = (obj("ref", _REVREF), digest("withdrawal_digest"))


class SpineRevision(Record):
    """One immutable SPINE revision header. The payload is a digest, not embedded bytes.

    Class and writer rules are appendix L.2 (spec pp.85, 328). ``compartment``
    spellings are this PoC's tokens for Private, Mesh and Public-advisory.
    """

    type_id = "spine.revision"
    origin = "appendix L.1, spec pp.86, 465; compartment tokens are a PoC spelling"
    fields = (
        schema_field(type_id),
        ident("object_id"),
        enum("spine_class", _CLASSES),
        enum("compartment", _COMPARTMENTS),
        label("purpose"),
        ident("author_principal"),
        digest("license_digest", null=True),
        digest("policy_revision", null=True),
        digest("supersedes", null=True),
        index("valid_from"),
        index("valid_to", null=True),
        digest("payload_digest"),
        digest("source_episode_digest", null=True),
    )
    example = ex(
        type_id,
        object_id="object-1",
        spine_class="EPISODES",
        compartment="MESH",
        purpose="poc:note",
        author_principal="acct-a",
        license_digest=None,
        policy_revision=None,
        supersedes=None,
        valid_from="1",
        valid_to=None,
        payload_digest=D(92),
        source_episode_digest=None,
    )

    @staticmethod
    def check(obj: dict[str, Any]) -> None:
        if obj["valid_to"] is not None:
            require_order("spine.revision", obj["valid_from"], obj["valid_to"])


class MemoryEvent(Record):
    """One link in the memory chain. Position 1 is the only event with a null predecessor.

    See the module docstring for the preimage simplification against appendix L.1.
    A ``GENESIS_SEEDED`` event also carries ``genesis_digest`` and ``seed_index``.
    """

    type_id = "spine.memory_event"
    origin = "appendix L.1; prev_digest is inside the hashed body, a PoC simplification"
    fields = (
        schema_field(type_id),
        index("position"),
        enum("event_type", _EVENTS),
        digest("subject_rev"),
        ident("decision_id", null=True),
        digest("prev_digest", null=True),
        digest("genesis_digest", optional=True),
        index("seed_index", optional=True),
    )
    example = ex(
        type_id,
        position="1",
        event_type="REVISION_APPENDED",
        subject_rev=D(90),
        decision_id=None,
        prev_digest=None,
    )

    @staticmethod
    def check(obj: dict[str, Any]) -> None:
        position = parse_index(obj["position"])
        if position < 1:
            raise SchemaError("spine.memory_event.position", "positions start at 1")
        if (obj["prev_digest"] is None) != (position == 1):
            raise SchemaError("spine.memory_event.prev_digest", "only position 1 has a null predecessor")
        present = [name for name in ("genesis_digest", "seed_index") if name in obj]
        if obj["event_type"] == GENESIS_SEEDED:
            if len(present) != 2:
                raise SchemaError(
                    "spine.memory_event",
                    "a genesis-seeded event requires genesis_digest and seed_index",
                )
            return
        if present:
            raise SchemaError(
                "spine.memory_event",
                "genesis_digest and seed_index are refused on this event kind",
            )


def genesis_seeded_event_example() -> dict[str, Any]:
    """One ``GENESIS_SEEDED`` memory event. Digests are fixtures, not hashes."""
    return ex(
        "spine.memory_event",
        position="1",
        event_type=GENESIS_SEEDED,
        subject_rev=D(90),
        decision_id=None,
        prev_digest=None,
        genesis_digest=D(96),
        seed_index="0",
    )


class PromotionDecision(Record):
    """Promote or reject one revision. Procedures require an owner approval to promote.

    Appendix L.4. Other classes may promote with a null approval digest; the
    gate, not this record, decides whether that is allowed for that class.
    """

    type_id = "spine.promotion_decision"
    origin = "appendix L.4, spec pp.87, 469"
    fields = (
        schema_field(type_id),
        ident("decision_id"),
        digest("target_revision_digest"),
        digest("expected_head_digest", null=True),
        enum("spine_class", _CLASSES),
        enum("outcome", ("PROMOTE", "REJECT")),
        digest("owner_approval_digest", null=True),
        digest("bom_digest", null=True),
    )
    example = ex(
        type_id,
        decision_id="decision-1",
        target_revision_digest=D(90),
        expected_head_digest=None,
        spine_class="STATE",
        outcome="PROMOTE",
        owner_approval_digest=None,
        bom_digest=None,
    )

    @staticmethod
    def check(obj: dict[str, Any]) -> None:
        if obj["spine_class"] == "PROCEDURES" and obj["outcome"] == "PROMOTE":
            if obj["owner_approval_digest"] is None:
                raise SchemaError(
                    "spine.promotion_decision.owner_approval_digest",
                    "promoting a procedure requires an owner approval",
                )


class OwnerApproval(Record):
    """What the cold root signs for an owner-console approval (reference C3)."""

    type_id = "spine.owner_approval"
    origin = "reference C3; kinds are a PoC closed set"
    fields = (
        schema_field(type_id),
        enum("kind", _APPROVALS),
        digest("subject_digest"),
        ident("account_id"),
        ident("node_id"),
        index("expires_at"),
    )
    example = ex(
        type_id,
        kind="PROMOTION_APPROVAL",
        subject_digest=D(91),
        account_id="acct-a",
        node_id="node-1",
        expires_at="500",
    )


class SpineBom(Record):
    """SPINE-BOM manifest (spec p.224, appendix L.7).

    ``evidence_at`` is a logical index. The sketch's timestamp is not a wall
    clock here. Completeness labels match the sketch. A strict profile admits
    only ``COMPLETE_FOR_DECLARED_CLOSURE`` with no revoked dependency; that
    rule belongs to the promoter, and this record still allows the other labels.
    ``mandate_digest`` is optional and names an ``auth.mandate`` or
    ``auth.child_mandate`` object digest. A producer cites that mandate as an
    essential dependency. The example omits the key.
    """

    type_id = "spine.bom"
    origin = "spec p.224, appendix L.7; evidence_at is a PoC logical index"
    fields = (
        schema_field(type_id),
        ident("tenant"),
        ident("bom_id"),
        index("bom_revision"),
        digest("supersedes_manifest_digest", null=True),
        obj("artifact", _ARTIFACT),
        digest("observer_policy_digest"),
        digest("evidence_graph_root"),
        index("evidence_as_of_position"),
        index("evidence_at"),
        obj("limits", _LIMITS),
        arr("dependencies", obj("_", _DEP), min_items=0),
        arr("unknown_dependencies", obj("_", _UNKNOWN), min_items=0),
        arr("revoked_dependencies", obj("_", _REVOKED), min_items=0),
        enum("completeness_label", _COMPLETENESS),
        digest("term_cid", null=True, optional=True),
        Field("mandate_id", "str", min_len=1, max_len=256, null=True, optional=True),
        digest("mandate_digest", optional=True),
        arr("contributors", obj("_", _CONTRIBUTOR), min_items=0, optional=True),
    )
    example = ex(
        type_id,
        tenant="acct-a",
        bom_id="bom-1",
        bom_revision="1",
        supersedes_manifest_digest=None,
        artifact={"kind": "ANSWER", "object_id": "object-1", "revision_id": "rev-1", "digest": D(92)},
        observer_policy_digest=D(93),
        evidence_graph_root=D(94),
        evidence_as_of_position="1",
        evidence_at="2",
        limits={"max_depth": "4", "max_nodes": "32", "max_edges": "64", "cycle_rule": "REJECT"},
        dependencies=[
            {
                "ordinal": "0",
                "ref": {"issuer": "acct-a", "revision_id": "rev-0", "digest": D(95)},
                "edge_type": "DERIVED_FROM",
                "materiality": "ESSENTIAL",
                "rights": {"grant_digest": None, "license_digest": D(53), "actions": ["OBSERVE"]},
                "royalty": {"royalty_policy_digest": D(54), "obligation_id": None},
            }
        ],
        unknown_dependencies=[],
        revoked_dependencies=[],
        completeness_label="COMPLETE_FOR_DECLARED_CLOSURE",
    )

    @staticmethod
    def check(obj: dict[str, Any]) -> None:
        contributors = obj.get("contributors")
        if contributors is not None:
            seen: list[str] = []
            for row in contributors:
                if row["contributor_id"] in seen:
                    raise SchemaError("spine.bom.contributors", "duplicate contributor")
                seen.append(row["contributor_id"])
            kind = obj["artifact"]["kind"]
            if kind == "PROCEDURE" and not contributors:
                raise SchemaError(
                    "spine.bom.contributors",
                    "a published procedure manifest declares its upstream contributors",
                )
            if kind == "ANSWER" and contributors:
                raise SchemaError(
                    "spine.bom.contributors",
                    "contributor weights are for published procedure manifests",
                )
        if obj["completeness_label"] == "COMPLETE_FOR_DECLARED_CLOSURE" and (
            obj["unknown_dependencies"] or obj["revoked_dependencies"]
        ):
            raise SchemaError(
                "spine.bom.completeness_label",
                "complete closure cannot contain unknown or revoked dependencies",
            )
        if obj["completeness_label"] == "UNKNOWN_SOURCE" and not obj["unknown_dependencies"]:
            raise SchemaError(
                "spine.bom.completeness_label",
                "unknown-source completeness requires an unknown dependency",
            )


class ModuleProcedure(Record):
    """Procedure reference a publisher signs in a WWAP envelope (purpose WWAP_ENVELOPE, delegate key).

    ``revision`` counts from 1. The object digest is the procedure digest a
    completion attestation names. Promotion into PROCEDURES still uses
    ``spine.owner_approval`` and ``spine.promotion_decision``. This record
    does not choose whether revision 1 is seeded at genesis.
    """

    type_id = "module.procedure"
    origin = "amendment 3; the module procedure reference"
    fields = (
        schema_field(type_id),
        ident("procedure_id"),
        index("revision"),
        ident("publisher_authority_id"),
        digest("bom_revision_digest"),
        digest("code_digest"),
    )
    example = ex(
        type_id,
        procedure_id="procedure-1",
        revision="1",
        publisher_authority_id="acct-a",
        bom_revision_digest=D(55),
        code_digest=D(210),
    )

    @staticmethod
    def check(obj: dict[str, Any]) -> None:
        if parse_index(obj["revision"]) < 1:
            raise SchemaError("module.procedure.revision", "revision counts from 1")


__all__ = [
    "GENESIS_SEEDED",
    "MemoryEvent",
    "ModuleProcedure",
    "OwnerApproval",
    "PromotionDecision",
    "SpineBom",
    "SpineRevision",
    "genesis_seeded_event_example",
]

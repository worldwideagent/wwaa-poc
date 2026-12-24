"""Resolve and evaluate a published procedure without trusting app-supplied bytes.

The publisher's signed advert selects a procedure by digest. Its data and BOM
are content addressed in the shared genesis. An app can select that advert,
but cannot manufacture a peer Episode or supply the evaluator's receipt.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from wwaa_core.canonical import dumps
from wwaa_core.dst import digest, digest_text, tag_for
from wwaa_core.errors import ApiErrorCode
from wwaa_core.spine import MemoryClass, Revision, RevisionNotFound, RevisionStatus
from wwaa_core.types import record_digest

from wwaa_services.agent_node.api_contract import ApiProblemError

if TYPE_CHECKING:
    from wwaa_services.agent_node.runtime.engine import AgentNodeEngine
    from wwaa_services.bootstrap.genesis import SeededProcedure

MODULE_PURPOSE = "rights:module-procedure"
VALIDATION_PURPOSE = "rights:procedure-validation"


def _invalid(detail: str) -> ApiProblemError:
    return ApiProblemError.from_api_error(ApiErrorCode.SCHEMA_INVALID, detail)


def resolve_publication(
    engine: AgentNodeEngine,
    object_id: str,
    publication_episode_digest: str,
    procedure_digest: str,
) -> SeededProcedure:
    """Require an actual border-verified publication with the pinned procedure digest."""
    if not isinstance(publication_episode_digest, str) or not isinstance(procedure_digest, str):
        raise _invalid("publication_episode_digest and procedure_digest are required")
    try:
        advert = engine.memory.spine.revision(publication_episode_digest)
    except RevisionNotFound as exc:
        raise _invalid("publication Episode not found") from exc
    publisher = advert.header["author_principal"]
    # Border intake indexes only verified adverts, computing the term CID itself.
    # Local ingestion cannot mint the MESH compartment or populate this index.
    if (
        advert.spine_class is not MemoryClass.EPISODES
        or advert.header["compartment"] != "MESH"
        or advert.header["purpose"] != "rights:publish"
        or not any(
            row["episode_digest"] == publication_episode_digest
            and row["issuer_account_id"] == publisher
            and row["term_cid"] is not None
            and row["advert"] == advert.payload
            for row in engine.store.list_adverts()
        )
    ):
        raise _invalid("expected a verified publication with valid terms")
    terms = advert.payload["app_synopsis"]["terms"]
    if terms["completion_predicate_digest"] != procedure_digest:
        raise _invalid("procedure digest differs from the signed publication")
    for seed in engine.genesis.seeded_procedures_for_account(publisher):
        if seed.procedure_id == object_id and seed.procedure_digest == procedure_digest:
            return seed
    raise _invalid("procedure, publisher and object must match a genesis revision")


def _receipt(source: Revision) -> dict[str, Any]:
    return {
        "source_revision_digest": source.revision_id,
        "publication_episode_digest": source.payload["publication_episode_digest"],
        "procedure_digest": source.payload["procedure_digest"],
        "bom_revision_digest": source.payload["procedure"]["bom_revision_digest"],
        "result": "PASS",
    }


def _has_receipt(engine: AgentNodeEngine, source: Revision) -> bool:
    return any(
        revision.header["purpose"] == VALIDATION_PURPOSE
        and revision.header["author_principal"] == engine.account_id
        and revision.payload == _receipt(source)
        for revision in engine.memory.spine.revisions(
            spine_class=MemoryClass.EPISODES, object_id=f"validation-{source.revision_id[5:37]}"
        )
    )


def evaluate_procedure(engine: AgentNodeEngine, source: Revision, bom_digest: str | None) -> None:
    """Check the captured module, content and manifest before requesting approval."""
    if source.spine_class is not MemoryClass.EPISODES or source.header["compartment"] != "PRIVATE":
        raise _invalid("expected a captured procedure Episode")
    payload = source.payload
    seed = resolve_publication(
        engine, source.object_id, payload.get("publication_episode_digest"), payload.get("procedure_digest")
    )
    expected = {**seed.revision_payload, "publication_episode_digest": payload["publication_episode_digest"]}
    if dumps(expected) != dumps(payload):
        raise _invalid("captured procedure differs from published content")
    procedure = payload["procedure"]
    bom = payload["bom"]
    stored = engine.store.get_bom(seed.bom_revision_digest)
    if (
        stored is None
        or stored["bom_record"] != bom
        or digest_text(record_digest("module.procedure", procedure)) != seed.procedure_digest
        or digest_text(digest(tag_for("app_schema"), dumps(payload["content"]))) != procedure["code_digest"]
        or digest_text(record_digest("spine.bom", bom)) != bom_digest
        or procedure["bom_revision_digest"] != bom_digest
        or bom["artifact"]["digest"] != procedure["code_digest"]
        or bom["artifact"]["object_id"] != source.object_id
        or bom["tenant"] != procedure["publisher_authority_id"]
        or bom["completeness_label"] != "COMPLETE_FOR_DECLARED_CLOSURE"
        or bom["unknown_dependencies"]
        or bom["revoked_dependencies"]
    ):
        raise _invalid("procedure validation failed for this SPINE-BOM")
    with engine.memory.capture_lock:
        if not _has_receipt(engine, source):
            engine.memory.spine.capture(
                f"validation-{source.revision_id[5:37]}",
                _receipt(source),
                capabilities=("ingest",),
                author_principal=engine.account_id,
                purpose=VALIDATION_PURPOSE,
            )


def has_validated_procedure(
    engine: AgentNodeEngine, *, procedure_digest: str, bom_revision_digest: str
) -> bool:
    """Require a current promoted revision and node validation of its exact source."""
    spine = engine.memory.spine
    for revision in spine.revisions(spine_class=MemoryClass.PROCEDURES):
        if (
            revision.status is not RevisionStatus.PROMOTED
            or revision.header["purpose"] != MODULE_PURPOSE
            or revision.payload.get("procedure_digest") != procedure_digest
            or revision.payload["procedure"]["bom_revision_digest"] != bom_revision_digest
        ):
            continue
        head = spine.head(MemoryClass.PROCEDURES, revision.object_id)
        if head is None or head.revision_id != revision.revision_id:
            continue
        source = spine.revision(revision.header["source_episode_digest"])
        if source.payload == revision.payload and _has_receipt(engine, source):
            return True
    return False

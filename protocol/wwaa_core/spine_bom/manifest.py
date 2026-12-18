"""Immutable SPINE-BOM manifests and store-backed verification.

The dependency, limit, and completeness concepts follow draft WWAA v5.3 p.224.
The local manifest builder, logical evidence positions, and explicit historical
status claims are PoC machinery. A manifest is unsigned here; a publisher node
can sign its canonical revision separately.

An edge in a manifest never by itself implies a payment. Payment needs a signed
royalty policy and a use receipt (draft WWAA v5.3 pp.98, 108, and 416).
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from copy import deepcopy
from dataclasses import dataclass
from typing import Any

from wwaa_core.canonical import dumps, format_index, loads_strict, parse_index
from wwaa_core.dst import digest_text, object_digest, parse_digest_text
from wwaa_core.spine import MemoryClass, RevisionStatus, Store
from wwaa_core.spine_bom._pending_contract import COMPLETE, EXTRA_FIELDS, UNKNOWN
from wwaa_core.types import validate
from wwaa_core.types.model import ID_PATTERN


class BomError(ValueError):
    """A manifest is malformed or exceeds its declared limits."""


class BomVerificationError(ValueError):
    """A referenced revision, digest, or historical status does not verify."""


@dataclass(frozen=True, slots=True)
class Manifest:
    """A manifest revision represented by immutable canonical bytes."""

    canonical: bytes
    digest: str

    @property
    def revision_id(self) -> str:
        """The content address of this manifest revision."""
        return self.digest

    @property
    def body(self) -> dict[str, Any]:
        """Return a fresh dictionary, keeping the manifest itself immutable."""
        value = loads_strict(self.canonical, reject_noncanonical=True)
        if not isinstance(value, dict):
            raise BomError("manifest is not an object")
        return value


@dataclass(frozen=True, slots=True)
class VerificationResult:
    """The number of checked artifact and dependency references."""

    manifest_digest: str
    evidence_position: int
    checked_revisions: int


def build(
    store: Store,
    *,
    bom_id: str,
    artifact: Mapping[str, Any],
    observer_policy_digest: str,
    evidence_graph_root: str,
    limits: Mapping[str, Any],
    dependencies: Sequence[Mapping[str, Any]] = (),
    bom_revision: str | int = "1",
    supersedes_manifest_digest: str | None = None,
    evidence_as_of_position: str | int | None = None,
    evidence_at: str | int | None = None,
    unknown_dependencies: Sequence[Mapping[str, Any]] = (),
    revoked_dependencies: Sequence[Mapping[str, Any]] = (),
    completeness_label: str = COMPLETE,
    term_cid: str | None = None,
    mandate_id: str | None = None,
    contributors: Sequence[Mapping[str, Any]] = (),
) -> Manifest:
    """Build an immutable manifest, filling digests and statuses from ``store``.

    ``artifact`` needs a ``revision_id`` and may select kind ``ANSWER`` for an
    Episode or ``PROCEDURE`` for a promoted or genesis-seeded Procedures revision. Dependencies
    need ``revision_id``; issuer, edge, materiality, rights, and royalty default
    to the frozen record's ordinary values.
    """
    watermark = store.position if evidence_as_of_position is None else _index(evidence_as_of_position)
    if watermark > store.position:
        raise BomError("evidence position is ahead of the store")
    artifact_revision = _revision_at(store, str(artifact["revision_id"]), watermark, "artifact")
    artifact_kind = str(artifact.get("kind", "ANSWER"))
    _check_artifact_rule(artifact_revision, artifact_kind, verification=False)
    artifact_body = {
        "kind": artifact_kind,
        "object_id": artifact_revision.object_id,
        "revision_id": artifact_revision.revision_id,
        "digest": artifact_revision.revision_id,
    }
    dependency_bodies = []
    for ordinal, dependency in enumerate(dependencies):
        revision = _revision_at(store, str(dependency["revision_id"]), watermark, f"dependency {ordinal}")
        dependency_bodies.append(
            {
                "ordinal": str(ordinal),
                "ref": {
                    "issuer": dependency.get("issuer", revision.header["author_principal"]),
                    "revision_id": revision.revision_id,
                    "digest": revision.revision_id,
                },
                "status": revision.status.value,
                "edge_type": dependency.get("edge_type", "DERIVED_FROM"),
                "materiality": dependency.get("materiality", "ESSENTIAL"),
                "rights": deepcopy(
                    dependency.get(
                        "rights", {"grant_digest": None, "license_digest": None, "actions": []}
                    )
                ),
                "royalty": deepcopy(
                    dependency.get("royalty", {"royalty_policy_digest": None, "obligation_id": None})
                ),
            }
        )
    revoked_bodies = []
    for ordinal, dependency in enumerate(revoked_dependencies):
        ref = dependency.get("ref", dependency)
        revision = _revision_at(store, str(ref["revision_id"]), watermark, f"revoked dependency {ordinal}")
        revoked_bodies.append(
            {
                "ref": {
                    "issuer": ref.get("issuer", revision.header["author_principal"]),
                    "revision_id": revision.revision_id,
                    "digest": revision.revision_id,
                },
                "withdrawal_digest": dependency["withdrawal_digest"],
            }
        )
    body = {
        "schema": "wwaa-poc/spine.bom/1",
        "tenant": store.tenant,
        "bom_id": bom_id,
        "bom_revision": format_index(_index(bom_revision)),
        "supersedes_manifest_digest": supersedes_manifest_digest,
        "artifact": artifact_body,
        "observer_policy_digest": observer_policy_digest,
        "evidence_graph_root": evidence_graph_root,
        "evidence_as_of_position": str(watermark),
        "evidence_at": str(watermark if evidence_at is None else _index(evidence_at)),
        "limits": _limits(limits),
        "dependencies": dependency_bodies,
        "unknown_dependencies": deepcopy(list(unknown_dependencies)),
        "revoked_dependencies": revoked_bodies,
        "completeness_label": completeness_label,
        "term_cid": term_cid,
        "mandate_id": mandate_id,
        "contributors": deepcopy(list(contributors)),
    }
    return _make_manifest(body)


def verify(manifest: Manifest | Mapping[str, Any], store: Store) -> VerificationResult:
    """Verify every artifact/dependency revision, digest, and status at the declared position.

    A manifest edge never by itself implies a payment: payment needs a signed
    royalty policy and a use receipt. This function checks memory evidence only.
    """
    item = _coerce_manifest(manifest)
    body = item.body
    if body["tenant"] != store.tenant:
        raise BomVerificationError("manifest tenant differs from store tenant")
    watermark = int(body["evidence_as_of_position"])
    if watermark > store.position:
        raise BomVerificationError("manifest evidence position is ahead of the store")
    checked = 0
    artifact = body["artifact"]
    revision = _revision_at(store, artifact["revision_id"], watermark, "artifact", verification=True)
    _check_artifact_rule(revision, artifact["kind"], verification=True)
    _check_reference(revision, artifact["object_id"], artifact["digest"], "artifact")
    checked += 1
    for ordinal, dependency in enumerate(body["dependencies"]):
        ref = dependency["ref"]
        label = f"dependency {ordinal}"
        revision = _revision_at(store, ref["revision_id"], watermark, label, verification=True)
        _check_reference(revision, revision.object_id, ref["digest"], label)
        actual_status = revision.status.value
        if dependency["status"] != actual_status:
            raise BomVerificationError(
                f"{label} status is stale or false: claimed {dependency['status']}, actual {actual_status}"
            )
        checked += 1
    for ordinal, dependency in enumerate(body["revoked_dependencies"]):
        ref = dependency["ref"]
        label = f"revoked dependency {ordinal}"
        revision = _revision_at(store, ref["revision_id"], watermark, label, verification=True)
        _check_reference(revision, revision.object_id, ref["digest"], label)
        checked += 1
    return VerificationResult(item.digest, watermark, checked)


def _coerce_manifest(manifest: Manifest | Mapping[str, Any]) -> Manifest:
    if isinstance(manifest, Manifest):
        _validate_body(manifest.body)
        expected = digest_text(object_digest("spine.bom", manifest.canonical))
        if manifest.digest != expected:
            raise BomVerificationError("manifest digest does not match its canonical revision")
        return manifest
    return _make_manifest(dict(manifest))


def _make_manifest(body: Mapping[str, Any]) -> Manifest:
    validated = _validate_body(dict(body))
    canonical = dumps(validated)
    return Manifest(canonical, digest_text(object_digest("spine.bom", canonical)))


def _validate_body(body: dict[str, Any]) -> dict[str, Any]:
    body = deepcopy(body)
    allowed = set(_frozen_skeleton()) | EXTRA_FIELDS
    if set(body) != allowed:
        raise BomError("manifest fields do not match the SPINE-BOM contract and pending extensions")
    frozen = deepcopy(body)
    for field in EXTRA_FIELDS:
        frozen.pop(field)
    artifact_id = body.get("artifact", {}).get("revision_id")
    _revision_text(artifact_id, "artifact.revision_id")
    frozen["artifact"]["revision_id"] = "artifact-revision"
    for ordinal, dependency in enumerate(body.get("dependencies", [])):
        if set(dependency) != set(frozen["dependencies"][ordinal]) | {"status"}:
            raise BomError(f"dependency {ordinal} has unknown or missing fields")
        _revision_text(dependency.get("ref", {}).get("revision_id"), f"dependency {ordinal} revision id")
        frozen["dependencies"][ordinal]["ref"]["revision_id"] = f"rev-{ordinal}"
        frozen["dependencies"][ordinal].pop("status")
        if dependency["status"] not in {status.value for status in RevisionStatus}:
            raise BomError(f"dependency {ordinal} has an unknown status")
    for ordinal, dependency in enumerate(body.get("revoked_dependencies", [])):
        _revision_text(dependency.get("ref", {}).get("revision_id"), f"revoked dependency {ordinal} revision id")
        frozen["revoked_dependencies"][ordinal]["ref"]["revision_id"] = f"revoked-{ordinal}"
    try:
        validated = validate("spine.bom", frozen)
    except Exception as exc:
        raise BomError(str(exc)) from exc
    for field in EXTRA_FIELDS:
        validated[field] = body[field]
    for ordinal, dependency in enumerate(body["dependencies"]):
        validated["dependencies"][ordinal]["ref"]["revision_id"] = dependency["ref"]["revision_id"]
        validated["dependencies"][ordinal]["status"] = dependency["status"]
    for ordinal, dependency in enumerate(body["revoked_dependencies"]):
        validated["revoked_dependencies"][ordinal]["ref"]["revision_id"] = dependency["ref"]["revision_id"]
    validated["artifact"]["revision_id"] = artifact_id
    _validate_extensions(validated)
    _validate_limits(validated)
    return validated


def _frozen_skeleton() -> dict[str, Any]:
    # The frozen example supplies the authoritative required top-level fields;
    # no values from it enter the manifest being validated.
    from wwaa_core.types import example_for

    return example_for("spine.bom")


def _validate_extensions(body: Mapping[str, Any]) -> None:
    if body["term_cid"] is not None:
        parse_digest_text(body["term_cid"])
    mandate_id = body["mandate_id"]
    if mandate_id is not None and (not isinstance(mandate_id, str) or not 1 <= len(mandate_id) <= 256):
        raise BomError("mandate_id must be null or a non-empty bounded string")
    contributors = body["contributors"]
    if not isinstance(contributors, list):
        raise BomError("contributors must be an array")
    seen: set[str] = set()
    for contributor in contributors:
        if not isinstance(contributor, dict) or set(contributor) != {"contributor_id", "weight"}:
            raise BomError("a contributor has exactly contributor_id and integer weight")
        if re.fullmatch(ID_PATTERN, contributor["contributor_id"]) is None:
            raise BomError("contributor_id must be an identifier")
        if type(contributor["weight"]) is not int or not 0 <= contributor["weight"] <= 2**53 - 1:
            raise BomError("contributor weight must be a non-negative safe integer")
        if contributor["contributor_id"] in seen:
            raise BomError("duplicate contributor")
        seen.add(contributor["contributor_id"])
    if body["artifact"]["kind"] == "PROCEDURE" and not contributors:
        raise BomError("a published procedure manifest declares its upstream contributors")
    if body["artifact"]["kind"] == "ANSWER" and contributors:
        raise BomError("contributor weights are for published procedure manifests")
    if body["completeness_label"] == COMPLETE and (body["unknown_dependencies"] or body["revoked_dependencies"]):
        raise BomError("complete closure cannot contain unknown or revoked dependencies")
    if body["completeness_label"] == UNKNOWN and not body["unknown_dependencies"]:
        raise BomError("unknown-source completeness requires an unknown dependency")
    if body["unknown_dependencies"] and body["completeness_label"] == COMPLETE:
        raise BomError("unknown dependencies cannot be labelled complete")


def _validate_limits(body: Mapping[str, Any]) -> None:
    limits = body["limits"]
    nodes = len(body["dependencies"]) + len(body["unknown_dependencies"]) + len(body["revoked_dependencies"])
    if nodes > int(limits["max_nodes"]):
        raise BomError("manifest exceeds max_nodes")
    if len(body["dependencies"]) > int(limits["max_edges"]):
        raise BomError("manifest exceeds max_edges")


def _limits(limits: Mapping[str, Any]) -> dict[str, str]:
    if set(limits) not in (
        {"max_depth", "max_nodes", "max_edges"},
        {"max_depth", "max_nodes", "max_edges", "cycle_rule"},
    ):
        raise BomError("limits require max_depth, max_nodes, max_edges and cycle_rule REJECT")
    if "cycle_rule" in limits and limits["cycle_rule"] != "REJECT":
        raise BomError("only cycle_rule REJECT is supported")
    return {
        "max_depth": format_index(_index(limits["max_depth"])),
        "max_nodes": format_index(_index(limits["max_nodes"])),
        "max_edges": format_index(_index(limits["max_edges"])),
        "cycle_rule": "REJECT",
    }


def _revision_at(
    store: Store,
    revision_id: str,
    watermark: int,
    label: str,
    *,
    verification: bool = False,
) -> Any:
    try:
        _revision_text(revision_id, label)
        return store.revision(revision_id, as_of=watermark)
    except Exception as exc:
        error = BomVerificationError if verification else BomError
        raise error(f"{label} revision is missing at position {watermark}") from exc


def _revision_text(value: Any, label: str) -> None:
    try:
        parse_digest_text(value)
    except Exception as exc:
        raise BomError(f"{label} must be an s512 revision digest") from exc


def _check_artifact_rule(revision: Any, kind: str, *, verification: bool) -> None:
    error = BomVerificationError if verification else BomError
    expected = MemoryClass.PROCEDURES if kind == "PROCEDURE" else MemoryClass.EPISODES
    if revision.spine_class is not expected:
        raise error(f"artifact kind {kind} requires class {expected.value}")
    if kind == "PROCEDURE" and revision.status not in (
        RevisionStatus.GENESIS_SEEDED,
        RevisionStatus.PROMOTED,
    ):
        raise error("PROCEDURE artifact must be promoted or genesis-seeded at the declared position")


def _check_reference(revision: Any, object_id: str, claimed_digest: str, label: str) -> None:
    if revision.object_id != object_id:
        raise BomVerificationError(f"{label} object id differs from the stored revision")
    if revision.revision_id != claimed_digest:
        raise BomVerificationError(f"{label} digest differs from the stored revision")


def _index(value: str | int) -> int:
    if isinstance(value, int) and type(value) is not int:
        raise BomError("index must be an integer or integer string")
    if isinstance(value, int):
        if value < 0:
            raise BomError("index must be non-negative")
        return value
    try:
        return parse_index(value)
    except Exception as exc:
        raise BomError("index must be an integer or integer string") from exc

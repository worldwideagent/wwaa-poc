"""SPINE governed memory and SPINE-BOM management for an agent node.

Wraps ``wwaa_core.spine.Store`` and ``wwaa_core.spine_bom``:
- Inbound external data lands exclusively in ``EPISODES`` (captured, never promoted).
- Promotion of the node's own verified records (pinned terms, final hold receipts)
  into ``STATE`` is committed via a ``spine.promotion_decision`` signed on the
  isolated signer's ``adjudicator.sock``.
- Promotion into ``PROCEDURES`` requires an owner-console cold-root
  ``spine.owner_approval`` before adjudicator commit (spec pp.85-87).
- Spending decisions build an immutable ``spine.bom`` manifest via
  ``wwaa_core.spine_bom.build`` naming the Episodes, ``term_cid``, and mandate
  the gate actually relied on.
"""

from __future__ import annotations

import base64
import secrets
from collections.abc import Mapping, Sequence
from typing import TYPE_CHECKING, Any

from wwaa_core.canonical import dumps, format_index, parse_index
from wwaa_core.dst import digest, digest_text, object_digest, tag_for
from wwaa_core.errors import ApiErrorCode, ReasonCode
from wwaa_core.merkle import merkle_root_text
from wwaa_core.spine import (
    CapabilityError,
    MemoryClass,
    PromotionError,
    Revision,
    RevisionNotFound,
    Store,
    decision_body,
)
from wwaa_core.spine_bom import BomError
from wwaa_core.spine_bom import build as build_bom
from wwaa_core.spine_bom import verify as verify_bom
from wwaa_core.types import record_digest, validate
from wwaa_core.types.signing import SignPurpose

from wwaa_services.agent_node.api_contract import (
    ApiProblemError,
    ApprovalHandoff,
    BomArtifact,
    BomDependency,
    BomDraftRequest,
    BomLimits,
    BomResponse,
    BomRevisionRef,
    BomRevokedDependency,
    BomRights,
    BomRoyalty,
    BomUnknownDependency,
    CallerAuth,
    EpisodeIngestRequest,
    EpisodeIngestResponse,
    PromotionProposalRequest,
    PromotionProposalResponse,
    SpineClassName,
    SpineQueryResponse,
    SpineRevisionView,
    SpineStatusName,
)
from wwaa_services.agent_node.mesh_contract import (
    InspectSpineEntry,
    InspectSpineResponse,
)
from wwaa_services.agent_node.runtime.state_facts import (
    ALLOWED_NODE_STATE_FACTS,
    NodeVerifiedStateFact,
)
from wwaa_services.agent_node.runtime.status import StatusUnavailableError

if TYPE_CHECKING:
    from wwaa_services.agent_node.runtime.engine import AgentNodeEngine

_SOURCE_APP = "app:ingested_unverified"
_SOURCE_MESH = "mesh:external_unverified"
_SOURCE_NODE = "node:verified_local"
_SOURCE_GENESIS_SEEDED = "genesis:seeded"


def _map_spine_status(raw_status: str) -> SpineStatusName:
    mapping: dict[str, SpineStatusName] = {
        "CAPTURED": "CAPTURED",
        "PROMOTION_REQUESTED": "EVALUATED",
        "PROMOTED": "PROMOTED",
        "REJECTED": "REJECTED",
        "SUPERSEDED": "STALE",
    }
    return mapping.get(raw_status, "CAPTURED")


def _safe_ident(candidate: str, fallback_prefix: str = "rev") -> str:
    """Return a valid <=128-char ``IdentStr`` for API projections."""
    if len(candidate) <= 128 and not candidate.startswith("s512:"):
        return candidate
    if candidate.startswith("s512:"):
        return f"{fallback_prefix}-{candidate[5:21]}"
    return candidate[:128]


class MemoryManager:
    """Manages one owner's five-class SPINE store and immutable SPINE-BOM manifests."""

    def __init__(self, engine: AgentNodeEngine, spine_store: Store) -> None:
        self._engine = engine
        self.spine = spine_store

    def load_seeded_procedures(self) -> int:
        """Load genesis-seeded ``PROCEDURES`` for this account at first start (Ruling 13).

        Seeded procedures enter ``PROCEDURES`` directly as genesis-seeded
        revisions (zero blocks, zero signatures) and their verified ``spine.bom``
        manifests are stored in ``boms``. Idempotent across restarts.
        """
        loaded = 0
        for sp in self._engine.genesis.seeded_procedures_for_account(self._engine.account_id):
            hdr = sp.revision_header
            payload = sp.revision_payload
            inserted = self._engine.store.save_seeded_procedure(
                revision_digest=sp.revision_id,
                object_id=hdr["object_id"],
                procedure_id=sp.procedure_id,
                revision_no=str(sp.revision),
                author_principal=hdr["author_principal"],
                content={"header": hdr, "payload": payload},
                bom_revision_digest=sp.bom_revision_digest,
                epoch=0,
            )
            bom_body = sp.bom
            api_deps = [
                BomDependency(
                    ordinal=dep["ordinal"],
                    ref=BomRevisionRef(
                        issuer=dep["ref"]["issuer"],
                        revision_id=_safe_ident(dep["ref"]["revision_id"], "rev"),
                        digest=dep["ref"]["digest"],
                    ),
                    edge_type=dep["edge_type"],
                    materiality=dep["materiality"],
                    rights=BomRights.model_validate(dep["rights"]),
                    royalty=BomRoyalty.model_validate(dep["royalty"]),
                )
                for dep in bom_body.get("dependencies", [])
            ]
            art = bom_body["artifact"]
            bom_view = BomResponse(
                bom_revision_digest=sp.bom_revision_digest,
                tenant=bom_body["tenant"],
                bom_id=bom_body["bom_id"],
                bom_revision=bom_body["bom_revision"],
                supersedes_manifest_digest=bom_body.get("supersedes_manifest_digest"),
                artifact=BomArtifact(
                    kind=art["kind"],
                    object_id=art["object_id"],
                    revision_id=_safe_ident(art["revision_id"], "art"),
                    digest=art["digest"],
                ),
                observer_policy_digest=bom_body["observer_policy_digest"],
                evidence_graph_root=bom_body["evidence_graph_root"],
                evidence_as_of_position=bom_body["evidence_as_of_position"],
                evidence_at=bom_body["evidence_at"],
                limits=BomLimits.model_validate(bom_body["limits"]),
                dependencies=api_deps,
                unknown_dependencies=[
                    BomUnknownDependency.model_validate(u)
                    for u in bom_body.get("unknown_dependencies", [])
                ],
                revoked_dependencies=[
                    BomRevokedDependency.model_validate(r)
                    for r in bom_body.get("revoked_dependencies", [])
                ],
                completeness_label=bom_body["completeness_label"],
                royalty_policy_digest=None,
                use_receipt_digests=[],
            )
            self._engine.store.save_bom(
                bom_revision_digest=sp.bom_revision_digest,
                bom_record=bom_body,
                api_view=bom_view.model_dump(mode="json"),
                epoch=0,
            )
            if inserted:
                loaded += 1
        return loaded

    def _seeded_to_api_view(self, row: Mapping[str, Any]) -> SpineRevisionView:
        content = row["content"]
        hdr = content["header"]
        payload = content["payload"]
        return SpineRevisionView(
            revision_digest=row["revision_digest"],
            object_id=row["object_id"],
            spine_class="PROCEDURES",
            compartment=hdr["compartment"],
            purpose=hdr["purpose"],
            author_principal=hdr["author_principal"],
            status="PROMOTED",
            source_label=_SOURCE_GENESIS_SEEDED,
            license_digest=hdr.get("license_digest"),
            supersedes=hdr.get("supersedes"),
            valid_from=hdr["valid_from"],
            valid_to=hdr.get("valid_to"),
            observed_at="0",
            recorded_at="0",
            payload_digest=hdr["payload_digest"],
            payload=dict(payload),
        )

    def _seeded_to_inspect_entry(self, row: Mapping[str, Any]) -> InspectSpineEntry:
        content = row["content"]
        hdr = content["header"]
        return InspectSpineEntry(
            revision_digest=row["revision_digest"],
            object_id=row["object_id"],
            spine_class="PROCEDURES",
            compartment=hdr["compartment"],
            purpose=hdr["purpose"],
            author_principal=hdr["author_principal"],
            status="PROMOTED",
            source_label=_SOURCE_GENESIS_SEEDED,
            valid_from=hdr["valid_from"],
            valid_to=hdr.get("valid_to"),
            observed_at="0",
            recorded_at="0",
            payload_digest=hdr["payload_digest"],
        )

    def _source_label_for(self, revision: Revision) -> str:
        author = revision.header.get("author_principal", "")
        if revision.spine_class is MemoryClass.EPISODES:
            if revision.header.get("compartment") == "MESH":
                return _SOURCE_MESH
            if author == self._engine.account_id:
                return _SOURCE_NODE
            return _SOURCE_APP
        return _SOURCE_NODE

    def _revision_to_api_view(self, revision: Revision) -> SpineRevisionView:
        h = revision.header
        pos_str = str(revision.record_position)
        return SpineRevisionView(
            revision_digest=revision.revision_id,
            object_id=h["object_id"],
            spine_class=h["spine_class"],
            compartment=h["compartment"],
            purpose=h["purpose"],
            author_principal=h["author_principal"],
            status=_map_spine_status(revision.status.value),
            source_label=self._source_label_for(revision),
            license_digest=h.get("license_digest"),
            supersedes=h.get("supersedes"),
            valid_from=h["valid_from"],
            valid_to=h.get("valid_to"),
            observed_at=pos_str,
            recorded_at=pos_str,
            payload_digest=h["payload_digest"],
            payload=dict(revision.payload),
        )

    def capture_border_episode(
        self,
        *,
        object_id: str,
        payload: Mapping[str, Any],
        author_principal: str,
        purpose: str,
        valid_from: int = 0,
        valid_to: int | None = None,
    ) -> Revision:
        """Capture verified inbound border data as an unpromoted SPINE Episode."""
        return self.spine.capture(
            object_id,
            payload,
            capabilities=("ingest",),
            author_principal=author_principal,
            purpose=purpose,
            compartment="MESH",
            valid_from=format_index(valid_from),
            valid_to=None if valid_to is None else format_index(valid_to),
        )

    def ingest_episode(
        self,
        caller: CallerAuth,
        body: EpisodeIngestRequest,
        *,
        idempotency_key: str,
    ) -> EpisodeIngestResponse:
        """Ingest external material from the app as a captured, unpromoted Episode."""
        body_digest = digest_text(digest(tag_for("app_schema"), dumps(body.model_dump(mode="json"))))
        cached = self._engine.check_idempotency("ingest_episode", idempotency_key, body_digest)
        if cached is not None:
            return EpisodeIngestResponse.model_validate(cached)

        if not self._engine.store.has_app_schema(body.app_schema_cid):
            raise ApiProblemError.from_api_error(
                ApiErrorCode.UNSUPPORTED_APP_SCHEMA,
                f"app_schema_cid {body.app_schema_cid} is not registered on this node",
            )

        rev = self.spine.capture(
            body.object_id,
            body.payload,
            capabilities=caller.capabilities,
            author_principal=caller.app_id,
            purpose=body.purpose,
            compartment="PRIVATE",
            valid_from=body.valid_from or "0",
            valid_to=body.valid_to,
        )
        self._engine.emit_event(
            kind="episode.captured",
            episode_id=rev.revision_id,
            verification={
                "verified": False,
                "sender_authority_id": caller.app_id,
                "policy_epoch": self._engine.store.get_meta("policy_epoch", "1"),
                "checkpoint_seq": None,
            },
            payload={
                "object_id": rev.object_id,
                "purpose": body.purpose,
                "source_label": _SOURCE_APP,
            },
        )
        resp = EpisodeIngestResponse(
            revision_digest=rev.revision_id,
            object_id=rev.object_id,
            spine_class="EPISODES",
            status="CAPTURED",
            source_label=_SOURCE_APP,
        )
        self._engine.store.save_idempotency(
            "ingest_episode", idempotency_key, body_digest, 201, resp.model_dump(mode="json")
        )
        return resp

    def promote_own_state_record(
        self,
        *,
        fact: NodeVerifiedStateFact,
        object_id: str,
        payload: Mapping[str, Any],
        epoch: int,
    ) -> Revision | None:
        """Capture and promote a closed-list node-verified fact into ``STATE`` via ``adjudicator.sock``."""
        if fact not in ALLOWED_NODE_STATE_FACTS:
            raise ValueError(f"fact {fact!r} is not in ALLOWED_NODE_STATE_FACTS")
        try:
            key_snap = self._engine.status.get_spine_key_snapshot()
        except StatusUnavailableError:
            return None

        episode = self.spine.capture(
            object_id,
            payload,
            capabilities=("ingest",),
            author_principal=self._engine.account_id,
            purpose=fact.value,
            compartment="PRIVATE",
            valid_from=format_index(epoch),
        )
        existing_head = self.spine.head(MemoryClass.STATE, object_id)
        expected_head = None if existing_head is None else existing_head.revision_id
        req_id = f"prom-state-{secrets.token_hex(8)}"
        prom_req = self.spine.request_promotion(
            episode.revision_id,
            MemoryClass.STATE,
            req_id,
            capabilities=("ingest",),
            expected_head=expected_head,
        )
        dec_body = decision_body(prom_req, outcome="PROMOTE")
        sig_block = self._sign_spine_decision(
            decision=dec_body,
            key_snap=key_snap,
            ledger_epoch=epoch,
        )
        if sig_block is None:
            return None
        commit = self.spine.commit_promotion(dec_body, sig_block, key_snap, ledger_epoch=epoch)
        return self.spine.revision(commit.revision_id)

    def _sign_spine_decision(
        self,
        *,
        decision: Mapping[str, Any],
        key_snap: Any,
        ledger_epoch: int,
        owner_approval: Mapping[str, Any] | None = None,
        owner_approval_signature: Mapping[str, Any] | None = None,
    ) -> dict[str, Any] | None:
        decision_digest = digest_text(object_digest("spine.promotion_decision", dict(decision)))
        keyset_commit = digest_text(object_digest("keyset", key_snap.keyset))
        ctx = validate(
            "signed.context",
            {
                "schema": "wwaa-poc/signed.context/1",
                "protocol_id": "wwaa-poc",
                "profile_version": "1",
                "suite_id": key_snap.adjudicator_key["suite_id"],
                "execution_domain_digest": key_snap.execution_domain_digest,
                "account_id": self._engine.account_id,
                "policy_epoch": key_snap.keyset["policy_epoch"],
                "authority_id": self._engine.node_id,
                "purpose": SignPurpose.SPINE_DECISION.value,
                "audience": self._engine.node_id,
                "operation_id": decision["decision_id"],
                "nonce": secrets.token_bytes(32).hex(),
                "validity_and_fence": {
                    "not_before": format_index(ledger_epoch),
                    "expires_at": format_index(ledger_epoch + 168),
                    "writer_fence": None,
                },
                "keyset_commitment": keyset_commit,
                "payload_digest": decision_digest,
            },
        )
        evidence = {
            "mandate_chain": [],
            "approval_digest": decision.get("owner_approval_digest"),
            "policy_head_digest": None,
        }
        res = self._engine.signer.sign_spine_decision(
            account_id=self._engine.account_id,
            m=ctx,
            payload=decision,
            evidence=evidence,
            owner_approval=owner_approval,
            owner_approval_signature=owner_approval_signature,
        )
        if not res.ok or res.signature is None or res.key_id is None:
            return None
        return validate(
            "signature.block",
            {
                "schema": "wwaa-poc/signature.block/1",
                "alg": ctx["suite_id"],
                "key_id": res.key_id,
                "sig": res.signature.hex(),
                "ctx": ctx,
            },
        )

    def request_promotion(
        self,
        caller: CallerAuth,
        body: PromotionProposalRequest,
        *,
        idempotency_key: str,
    ) -> PromotionProposalResponse:
        """Create a durable promotion proposal; every app promotion waits for owner approval (Ruling 15).

        Never calls ``adjudicator.sock`` on an application request alone.
        """
        body_digest = digest_text(digest(tag_for("app_schema"), dumps(body.model_dump(mode="json"))))
        cached = self._engine.check_idempotency("request_promotion", idempotency_key, body_digest)
        if cached is not None:
            return PromotionProposalResponse.model_validate(cached)

        target_cls = MemoryClass(body.target_spine_class)
        # Validate source revision exists and matches target_object_id (Finding #20).
        try:
            source_rev = self.spine.revision(body.source_revision_digest)
        except RevisionNotFound as exc:
            raise ApiProblemError.not_found(
                f"source revision {body.source_revision_digest} not found"
            ) from exc
        if body.target_object_id != source_rev.object_id:
            raise ApiProblemError.from_api_error(
                ApiErrorCode.SCHEMA_INVALID,
                f"target_object_id {body.target_object_id!r} does not match source object_id {source_rev.object_id!r}",
            )
        if body.bom_revision_digest is not None and self._engine.store.get_bom(body.bom_revision_digest) is None:
            raise ApiProblemError.from_api_error(
                ApiErrorCode.SCHEMA_INVALID,
                f"bom_revision_digest {body.bom_revision_digest} does not exist in node store",
            )

        current_head = self.spine.head(target_cls, body.target_object_id)
        actual_head = None if current_head is None else current_head.revision_id
        if actual_head != body.expected_head_digest:
            raise ApiProblemError.from_api_error(
                ApiErrorCode.REVISION_CONFLICT,
                f"expected head {body.expected_head_digest!r} does not match current head {actual_head!r}",
            )

        proposal_id = f"prop-{secrets.token_hex(8)}"
        try:
            # Pass caller's actual capabilities, never hardcoded ("ingest",) (Finding #20).
            prom_req = self.spine.request_promotion(
                body.source_revision_digest,
                target_cls,
                proposal_id,
                capabilities=tuple(caller.capabilities),
                expected_head=body.expected_head_digest,
            )
        except RevisionNotFound as exc:
            raise ApiProblemError.not_found(f"source revision {body.source_revision_digest} not found") from exc
        except CapabilityError as exc:
            raise ApiProblemError.from_api_error(ApiErrorCode.CAPABILITY_MISSING, str(exc)) from exc
        except PromotionError as exc:
            raise ApiProblemError.from_api_error(ApiErrorCode.SCHEMA_INVALID, str(exc)) from exc

        epoch = self._engine.status.current_ledger_epoch(allow_cached=True)
        expires_at = format_index(epoch + 168)
        owner_approval = validate(
            "spine.owner_approval",
            {
                "schema": "wwaa-poc/spine.owner_approval/1",
                "kind": "PROMOTION_APPROVAL",
                "subject_digest": prom_req.target_revision_id,
                "account_id": self._engine.account_id,
                "node_id": self._engine.node_id,
                "expires_at": expires_at,
            },
        )
        canonical_bytes = dumps(owner_approval)
        approval_digest = digest_text(record_digest("spine.owner_approval", owner_approval))
        # Owner console refuses unbound promotion_card fields not covered by spine.owner_approval bytes.
        self._engine.store.save_approval_request(
            approval_request_digest=approval_digest,
            kind="PROMOTION_APPROVAL",
            subject_digest=prom_req.target_revision_id,
            status="PENDING",
            expires_at=expires_at,
            card={},
            canonical_payload_b64=base64.b64encode(canonical_bytes).decode("ascii"),
            canonical_payload_digest=approval_digest,
            epoch=epoch,
        )
        approval_handoff = ApprovalHandoff(
            approval_request_digest=approval_digest,
            kind="PROMOTION_APPROVAL",
            url=f"{self._engine.config.console_origin}/approve/{approval_digest}",
            account_id=self._engine.account_id,
            node_id=self._engine.node_id,
            expires_at=expires_at,
            status="PENDING",
        )
        status_str = "NEEDS_APPROVAL"
        reasons = [ReasonCode.APPROVAL_REQUIRED]

        self._engine.store.save_promotion_proposal(
            {
                "proposal_id": proposal_id,
                "source_revision_digest": body.source_revision_digest,
                "target_object_id": body.target_object_id,
                "target_spine_class": body.target_spine_class,
                "expected_head_digest": body.expected_head_digest,
                "bom_revision_digest": body.bom_revision_digest,
                "status": status_str,
                "approval_request_digest": approval_digest,
                "reason_codes": [r.value for r in reasons],
                "recorded_epoch": epoch,
            }
        )
        resp = PromotionProposalResponse(
            proposal_id=proposal_id,
            source_revision_digest=body.source_revision_digest,
            target_object_id=body.target_object_id,
            target_spine_class=body.target_spine_class,
            status=status_str,  # type: ignore[arg-type]
            approval=approval_handoff,
            reason_codes=reasons,
        )
        self._engine.store.save_idempotency(
            "request_promotion", idempotency_key, body_digest, 202, resp.model_dump(mode="json")
        )
        return resp

    def commit_owner_approved_promotion(
        self,
        *,
        approval_request_digest: str,
        owner_approval: Mapping[str, Any],
        owner_signature: Mapping[str, Any],
        ledger_epoch: int,
    ) -> None:
        """Commit a pending promotion after verifying cold-root approval."""
        prop = self._engine.store.find_promotion_by_approval(approval_request_digest)
        if prop is None:
            return
        prom_req = self.spine.request(prop["proposal_id"])
        key_snap = self._engine.status.get_spine_key_snapshot()
        dec_body = decision_body(prom_req, owner_approval=owner_approval, outcome="PROMOTE")
        sig_block = self._sign_spine_decision(
            decision=dec_body,
            key_snap=key_snap,
            ledger_epoch=ledger_epoch,
            owner_approval=owner_approval,
            owner_approval_signature=owner_signature,
        )
        if sig_block is None:
            prop["status"] = "REJECTED"
            self._engine.store.save_promotion_proposal(prop)
            return
        self.spine.commit_promotion(
            dec_body,
            sig_block,
            key_snap,
            ledger_epoch=ledger_epoch,
            owner_approval=owner_approval,
            owner_signature=owner_signature,
        )
        prop["status"] = "COMMITTED"
        self._engine.store.save_promotion_proposal(prop)
        self._engine.emit_event(
            kind="spine.status_changed",
            episode_id=prom_req.target_revision_id,
            verification={
                "verified": True,
                "sender_authority_id": self._engine.account_id,
                "policy_epoch": self._engine.store.get_meta("policy_epoch", "1"),
                "checkpoint_seq": None,
            },
            payload={
                "proposal_id": prop["proposal_id"],
                "target_spine_class": prop["target_spine_class"],
                "status": "PROMOTED",
            },
        )

    def get_promotion_proposal(self, proposal_id: str) -> PromotionProposalResponse:
        prop = self._engine.store.get_promotion_proposal(proposal_id)
        if prop is None:
            raise ApiProblemError.not_found(f"promotion proposal {proposal_id} not found")
        approval_handoff: ApprovalHandoff | None = None
        if prop["approval_request_digest"]:
            approval_handoff = self._engine.approvals.get_approval_handoff(prop["approval_request_digest"])
        return PromotionProposalResponse(
            proposal_id=prop["proposal_id"],
            source_revision_digest=prop["source_revision_digest"],
            target_object_id=prop["target_object_id"],
            target_spine_class=prop["target_spine_class"],
            status=prop["status"],
            approval=approval_handoff,
            reason_codes=[ReasonCode(code) for code in prop["reason_codes"]],
        )

    def query_spine(
        self,
        *,
        spine_class: SpineClassName | None = None,
        object_id: str | None = None,
        status: SpineStatusName | None = None,
        as_of_recorded: str | None = None,
        limit: int = 50,
    ) -> SpineQueryResponse:
        as_of = None if as_of_recorded is None else parse_index(as_of_recorded)
        revs = self.spine.revisions(spine_class=spine_class, object_id=object_id, as_of=as_of)
        views = [self._revision_to_api_view(r) for r in revs]
        if spine_class in (None, "PROCEDURES"):
            seen_ids = {v.revision_digest for v in views}
            for row in self._engine.store.list_seeded_procedures(object_id=object_id):
                if row["revision_digest"] not in seen_ids:
                    views.append(self._seeded_to_api_view(row))
        if status is not None:
            views = [v for v in views if v.status == status]
        views = views[:limit]
        return SpineQueryResponse(
            revisions=views,
            watermark=str(self._engine.status.current_watermark()),
        )

    def get_spine_revision(self, revision_digest: str) -> SpineRevisionView:
        try:
            rev = self.spine.revision(revision_digest)
        except RevisionNotFound:
            seeded = self._engine.store.get_seeded_procedure(revision_digest)
            if seeded is not None:
                return self._seeded_to_api_view(seeded)
            raise ApiProblemError.not_found(f"SPINE revision {revision_digest} not found") from None
        return self._revision_to_api_view(rev)

    def build_spending_bom(
        self,
        *,
        operation_id: str,
        term_cid: str,
        mandate_id: str,
        mandate_revision_id: str | None,
        dependency_revision_ids: Sequence[str],
        action_kinds: Sequence[str],
        epoch: int,
    ) -> BomResponse:
        """Build, verify, and persist an immutable SPINE-BOM for a spending decision."""
        # Record the decision artifact in SPINE so spine_bom.build/verify checks it against the store.
        artifact_rev = self.spine.capture(
            f"decision-{operation_id[:24]}",
            {
                "operation_id": operation_id,
                "term_cid": term_cid,
                "mandate_id": mandate_id,
            },
            capabilities=("ingest",),
            author_principal=self._engine.account_id,
            purpose="protocol:decision_bom",
            compartment="PRIVATE",
            valid_from=format_index(epoch),
        )

        dep_specs: list[dict[str, Any]] = []
        seen_revs: set[str] = set()
        for rev_id in dependency_revision_ids:
            if rev_id in seen_revs:
                continue
            seen_revs.add(rev_id)
            dep_specs.append(
                {
                    "revision_id": rev_id,
                    "edge_type": "DERIVED_FROM",
                    "materiality": "ESSENTIAL",
                    "rights": {
                        "grant_digest": None,
                        "license_digest": None,
                        "actions": list(action_kinds),
                    },
                }
            )
        if mandate_revision_id and mandate_revision_id not in seen_revs:
            seen_revs.add(mandate_revision_id)
            dep_specs.append(
                {
                    "revision_id": mandate_revision_id,
                    "edge_type": "SUPPORTS",
                    "materiality": "ESSENTIAL",
                    "rights": {
                        "grant_digest": None,
                        "license_digest": None,
                        "actions": list(action_kinds),
                    },
                }
            )

        leaf_bytes = [dumps({"rev": d["revision_id"]}) for d in dep_specs] or [dumps({"term_cid": term_cid})]
        evidence_root = merkle_root_text(leaf_bytes)
        observer_policy = digest_text(
            digest(tag_for("spine.bom"), dumps({"node_id": self._engine.node_id, "version": 1}))
        )

        manifest = build_bom(
            self.spine,
            bom_id=f"bom-{operation_id[:24]}",
            artifact={"kind": "ANSWER", "revision_id": artifact_rev.revision_id},
            observer_policy_digest=observer_policy,
            evidence_graph_root=evidence_root,
            limits={"max_depth": "4", "max_nodes": "32", "max_edges": "64", "cycle_rule": "REJECT"},
            dependencies=dep_specs,
            bom_revision="1",
            evidence_at=format_index(epoch),
            term_cid=term_cid,
            mandate_id=mandate_id,
        )
        # Verify the newly constructed BOM directly against the SPINE store.
        verify_bom(manifest, self.spine)

        body = manifest.body
        api_deps: list[BomDependency] = []
        for dep in body["dependencies"]:
            dep_rev = self.spine.revision(dep["ref"]["revision_id"])
            api_deps.append(
                BomDependency(
                    ordinal=dep["ordinal"],
                    ref=BomRevisionRef(
                        issuer=dep["ref"]["issuer"],
                        revision_id=_safe_ident(dep_rev.object_id, "rev"),
                        digest=dep["ref"]["digest"],
                    ),
                    edge_type=dep["edge_type"],
                    materiality=dep["materiality"],
                    rights=BomRights.model_validate(dep["rights"]),
                    royalty=BomRoyalty.model_validate(dep["royalty"]),
                )
            )

        api_view = BomResponse(
            bom_revision_digest=manifest.digest,
            tenant=body["tenant"],
            bom_id=body["bom_id"],
            bom_revision=body["bom_revision"],
            supersedes_manifest_digest=body["supersedes_manifest_digest"],
            artifact=BomArtifact(
                kind=body["artifact"]["kind"],
                object_id=body["artifact"]["object_id"],
                revision_id=_safe_ident(body["artifact"]["revision_id"], "art"),
                digest=term_cid,
            ),
            observer_policy_digest=body["observer_policy_digest"],
            evidence_graph_root=body["evidence_graph_root"],
            evidence_as_of_position=body["evidence_as_of_position"],
            evidence_at=body["evidence_at"],
            limits=BomLimits.model_validate(body["limits"]),
            dependencies=api_deps,
            unknown_dependencies=[],
            revoked_dependencies=[],
            completeness_label=body["completeness_label"],
            royalty_policy_digest=None,
            use_receipt_digests=[],
        )
        # Store the wire-validated spine.bom alongside the Local Agent API projection.
        self._engine.store.save_bom(
            bom_revision_digest=manifest.digest,
            bom_record=body,
            api_view=api_view.model_dump(mode="json"),
            epoch=epoch,
        )
        return api_view

    def submit_bom_draft(
        self,
        caller: CallerAuth,
        body: BomDraftRequest,
        *,
        idempotency_key: str,
    ) -> BomResponse:
        """Canonicalise, digest, and persist an app-submitted SPINE-BOM draft."""
        body_digest = digest_text(digest(tag_for("app_schema"), dumps(body.model_dump(mode="json"))))
        cached = self._engine.check_idempotency("submit_bom_draft", idempotency_key, body_digest)
        if cached is not None:
            return BomResponse.model_validate(cached)

        epoch = self._engine.status.current_ledger_epoch(allow_cached=True)
        leaf_bytes = [dumps(d.model_dump(mode="json")) for d in body.dependencies] or [
            dumps(body.artifact.model_dump(mode="json"))
        ]
        evidence_root = merkle_root_text(leaf_bytes)
        pos = str(self.spine.position)

        wire_record = validate(
            "spine.bom",
            {
                "schema": "wwaa-poc/spine.bom/1",
                "tenant": self._engine.account_id,
                "bom_id": body.bom_id,
                "bom_revision": body.bom_revision,
                "supersedes_manifest_digest": body.supersedes_manifest_digest,
                "artifact": body.artifact.model_dump(mode="json"),
                "observer_policy_digest": body.observer_policy_digest,
                "evidence_graph_root": evidence_root,
                "evidence_as_of_position": pos,
                "evidence_at": format_index(epoch),
                "limits": body.limits.model_dump(mode="json"),
                "dependencies": [d.model_dump(mode="json") for d in body.dependencies],
                "unknown_dependencies": [u.model_dump(mode="json") for u in body.unknown_dependencies],
                "revoked_dependencies": [r.model_dump(mode="json") for r in body.revoked_dependencies],
                "completeness_label": body.completeness_label,
            },
        )
        bom_digest = digest_text(object_digest("spine.bom", wire_record))
        api_view = BomResponse(
            bom_revision_digest=bom_digest,
            tenant=self._engine.account_id,
            bom_id=body.bom_id,
            bom_revision=body.bom_revision,
            supersedes_manifest_digest=body.supersedes_manifest_digest,
            artifact=body.artifact,
            observer_policy_digest=body.observer_policy_digest,
            evidence_graph_root=evidence_root,
            evidence_as_of_position=pos,
            evidence_at=format_index(epoch),
            limits=body.limits,
            dependencies=list(body.dependencies),
            unknown_dependencies=[
                BomUnknownDependency.model_validate(u.model_dump(mode="json"))
                for u in body.unknown_dependencies
            ],
            revoked_dependencies=[
                BomRevokedDependency.model_validate(r.model_dump(mode="json"))
                for r in body.revoked_dependencies
            ],
            completeness_label=body.completeness_label,
        )
        self._engine.store.save_bom(
            bom_revision_digest=bom_digest,
            bom_record=wire_record,
            api_view=api_view.model_dump(mode="json"),
            epoch=epoch,
        )
        self._engine.store.save_idempotency(
            "submit_bom_draft", idempotency_key, body_digest, 201, api_view.model_dump(mode="json")
        )
        return api_view

    def get_bom(self, bom_revision_digest: str) -> BomResponse:
        row = self._engine.store.get_bom(bom_revision_digest)
        if row is None:
            raise ApiProblemError.not_found(f"BOM {bom_revision_digest} not found")
        return BomResponse.model_validate(row["api_view"])

    def get_inspect_spine(
        self,
        *,
        spine_class: SpineClassName | None = None,
        limit: int = 100,
    ) -> InspectSpineResponse:
        """Read-only SPINE and BOM projection for ``GET /inspect/v1/spine`` (mutates nothing)."""
        revs = self.spine.revisions(spine_class=spine_class)[:limit]
        entries = [
            InspectSpineEntry(
                revision_digest=r.revision_id,
                object_id=r.object_id,
                spine_class=r.header["spine_class"],
                compartment=r.header["compartment"],
                purpose=r.header["purpose"],
                author_principal=r.header["author_principal"],
                status=_map_spine_status(r.status.value),
                source_label=self._source_label_for(r),
                valid_from=r.header["valid_from"],
                valid_to=r.header.get("valid_to"),
                observed_at=str(r.record_position),
                recorded_at=str(r.record_position),
                payload_digest=r.header["payload_digest"],
            )
            for r in revs
        ]
        if spine_class in (None, "PROCEDURES"):
            seen_ids = {e.revision_digest for e in entries}
            for row in self._engine.store.list_seeded_procedures():
                if row["revision_digest"] not in seen_ids:
                    entries.append(self._seeded_to_inspect_entry(row))
        entries = entries[:limit]
        boms = [row["bom_record"] for row in self._engine.store.list_boms()]
        wm = self._engine.store.get_meta("paused_observed_epoch") or str(self.spine.position)
        return InspectSpineResponse(
            node_id=self._engine.node_id,
            account_id=self._engine.account_id,
            watermark=wm,
            revisions=entries,
            boms=boms,
        )


__all__ = ["BomError", "MemoryManager"]

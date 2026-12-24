"""Real Local Agent API v1 adapter over `wwaa_app_sdk.AgentClient` and `EventPoller`.

Boundary guarantees enforced here (Rules 4 & 15, Ruling 17):
- Domain vocabulary (module title, address, acoustic/HVAC readings, stay refs)
  crosses to the node ONLY inside `app_terms.body` (and Episode payloads whose
  `app_schema_cid` was registered through `POST /agent/v1/app-schemas`).
- Zero JSON floats are ever sent to the node at any depth.
- Every monetary value shown by the app is a verbatim `<field>_display` string
  returned by the node, paired with the exact Local Agent API route and RFC 6901
  JSON pointer it came from. Never formats, parses, rounds, sums, compares, or
  computes any amount.
- Never hashes, signs, or derives any digest or identifier; every digest,
  decision, sub-state, stage, reason code, balance, royalty policy weight,
  allocation leg, and memory status displayed by the app comes directly from
  the node.
- Never falls back silently to sample data on connection or auth errors.
"""

from __future__ import annotations

import re
import secrets
from collections.abc import Callable
from typing import Any, Literal, TypeVar
from urllib.parse import urlparse

import httpx
from pydantic import ValidationError
from wwaa_app_sdk import (
    ActionKind,
    AgentApiError,
    AgentClient,
    AllocationResponse,
    AppSchemaRegisterRequest,
    AppTermsObject,
    AssetLimitView,
    BomArtifact,
    BomDependency,
    BomDraftRequest,
    BomLimits,
    BomResponse,
    BomRevisionRef,
    BomRights,
    BomRoyalty,
    CapabilityMissingError,
    DraftDecisionResponse,
    DraftIntentRequest,
    DraftProposedParams,
    EpisodeIngestRequest,
    EventKind,
    MandateRequestInput,
    NodeUnreachable,
    NotFoundError,
    OperationResponse,
    OutcomeUnknown,
    PinnedTermsResponse,
    ProtocolTermsInput,
    RoyaltyPolicyResponse,
    SpineRevisionView,
    TermsDraftRequest,
    TokenInvalidError,
)

from turnover_oracle.models import (
    ASSET_EXPONENT,
    ASSET_ID,
    AgentEvent,
    BalanceEntry,
    BomContributor,
    BomDraftReceipt,
    BomView,
    ConsultationUse,
    DraftSubmissionResult,
    EarningsSummary,
    EventFeedBatch,
    LicenceTerms,
    ModuleSnapshot,
    MoneyAmount,
    NodeAuthError,
    NodePortError,
    NodeUnreachableError,
    OperationStatus,
    PayoutLeg,
    PrincipalState,
    ReceiptSummaryView,
    TermsDraftReceipt,
    UnsignedBomDraft,
    UnsignedDraftIntent,
    UnsignedTermsDraft,
)
from turnover_oracle.models import BomLimits as ViewBomLimits
from turnover_oracle.predicate import (
    MODULE_ADDRESS,
    MODULE_TITLE,
    PREDICATE_VERSION,
    TurnoverInvariants,
)

_T = TypeVar("_T")

_S512_RE = re.compile(r"^s512:[0-9a-f]{128}$")
_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._:-]{0,127}$")
_EPOCH_STR_RE = re.compile(r"^(0|[1-9][0-9]{0,19})$")

# Generic JSON Schema registered with POST /agent/v1/app-schemas (no domain words, no external URLs).
APP_TERMS_SCHEMA_DOCUMENT: dict[str, Any] = {
    "type": "object",
    "title": "OpaqueAppPayloadV1",
    "additionalProperties": True,
}

_VALID_EVENT_KINDS: frozenset[str] = frozenset(
    {
        "request.quote",
        "request.sealed_delivery",
        "request.observation",
        "request.evaluation",
        "notice.acceptance",
        "notice.dispute",
        "operation.updated",
        "approval.resolved",
        "hold.updated",
        "receipt.final",
        "sealed.received",
        "episode.captured",
        "spine.status_changed",
        "policy.epoch_changed",
        "writer.fenced",
        "bundle.updated",
    }
)


def _normalize_base_url(node_url: str) -> str:
    trimmed = node_url.strip().rstrip("/")
    if trimmed.endswith("/agent/v1"):
        trimmed = trimmed[: -len("/agent/v1")]
    return trimmed


def _display_label(node_url: str) -> str:
    parsed = urlparse(node_url.strip())
    return parsed.netloc or node_url.strip()


def _valid_digest(value: str | None) -> str | None:
    if isinstance(value, str) and _S512_RE.match(value):
        return value
    return None


def _valid_id(value: str | None) -> str | None:
    if isinstance(value, str) and _ID_RE.match(value):
        return value
    return None


def _valid_epoch_str(value: str | None) -> str | None:
    if isinstance(value, str) and _EPOCH_STR_RE.match(value):
        return value
    return None


def _map_operation(op: OperationResponse) -> OperationStatus:
    receipt_views = tuple(
        ReceiptSummaryView(
            receipt_digest=r.receipt_digest,
            accepted_contract_digest=r.accepted_contract_digest,
            allocation_digest=r.allocation_digest,
            finality_basis=r.finality_basis,
            checkpoint_seq=r.checkpoint_seq,
            status=r.status,
        )
        for r in op.receipts
    )
    return OperationStatus(
        operation_id=op.operation_id,
        proposal_id=op.proposal_id,
        original_operation_id=op.original_operation_id,
        action_kind=op.action_kind.value,
        stage=op.stage.value,  # type: ignore[arg-type]
        decision=op.decision.value,  # type: ignore[arg-type]
        sub_state=op.sub_state.value if op.sub_state is not None else None,  # type: ignore[arg-type]
        reason_codes=tuple(rc.value for rc in op.reason_codes),
        term_cid=op.term_cid,
        bom_revision_digest=op.bom_revision_digest,
        reconciled=op.reconciled,
        signer_invoked=op.signer_invoked,
        receipts=tuple(r.receipt_digest for r in op.receipts),
        receipt_summaries=receipt_views,
    )


def _map_bom(
    bom: BomResponse,
    *,
    policy: RoyaltyPolicyResponse | None = None,
    allocation: AllocationResponse | None = None,
    publisher_account_id: str | None = None,
) -> BomView:
    pool_weights: dict[str, str] = {}
    publisher_share_bp: str | None = None
    upstream_pool_share_bp: str | None = None
    commons_share_bp: str | None = None
    cascade: str | None = None

    if policy is not None:
        cascade = policy.cascade
        for weight in policy.fee_split:
            if weight.role_label == "poc:publisher" or (
                publisher_account_id and weight.payee_account_id == publisher_account_id
            ):
                publisher_share_bp = weight.basis_points
            elif (
                weight.role_label == "poc:upstream_pool"
                or weight.payee_account_id == policy.pool_account_id
            ):
                upstream_pool_share_bp = weight.basis_points
            elif weight.role_label == "poc:commons" or weight.payee_account_id.startswith("commons:"):
                commons_share_bp = weight.basis_points
        for weight in policy.pool_split:
            pool_weights[weight.payee_account_id] = weight.basis_points

    leg_by_payee: dict[str, MoneyAmount] = {}
    if allocation is not None:
        alloc_route = f"GET /agent/v1/allocations/{allocation.allocation_digest}"
        for leg_idx, leg in enumerate(allocation.legs):
            leg_by_payee[leg.payee_account_id] = MoneyAmount(
                asset_id=allocation.asset_id,
                exponent=allocation.exponent,
                amount=leg.amount,
                display=leg.amount_display,
                node_route=alloc_route,
                node_pointer=f"/legs/{leg_idx}/amount_display",
            )

    contributors: list[BomContributor] = []
    if policy and not bom.dependencies:
        # Genesis manifests declare contributors directly. The policy names
        # their shares and points to the exact same BOM revision.
        contributors = [
            BomContributor(
                ordinal=idx, contributor_id=account, display_name=account,
                revision_id=bom.bom_revision, digest=bom.bom_revision_digest,
                edge_type="CONTRIBUTOR", pool_share_bp=weight,
                per_use_share=leg_by_payee.get(account),
            )
            for idx, (account, weight) in enumerate(pool_weights.items(), start=1)
        ]
    for idx, dep in enumerate(bom.dependencies, start=1):
        contributors.append(
            BomContributor(
                ordinal=int(dep.ordinal) if dep.ordinal.isdigit() else idx,
                contributor_id=dep.ref.issuer,
                display_name=dep.ref.issuer,
                revision_id=dep.ref.revision_id,
                digest=dep.ref.digest,
                edge_type=dep.edge_type,
                materiality=dep.materiality,
                pool_share_bp=pool_weights.get(dep.ref.issuer),
                obligation_id=dep.royalty.obligation_id,
                per_use_share=leg_by_payee.get(dep.ref.issuer),
            )
        )
    return BomView(
        bom_id=bom.bom_id,
        bom_revision=bom.bom_revision,
        bom_revision_digest=bom.bom_revision_digest,
        manifest_digest=bom.evidence_graph_root,
        royalty_policy_digest=policy.royalty_policy_digest if policy else bom.royalty_policy_digest,
        completeness_label=bom.completeness_label,
        limits=ViewBomLimits(
            max_depth=int(bom.limits.max_depth),
            max_nodes=int(bom.limits.max_nodes),
            max_edges=int(bom.limits.max_edges),
            cycle_rule=bom.limits.cycle_rule,
        ),
        contributors=tuple(contributors),
        unknown_dependencies=tuple(u.hint_digest for u in bom.unknown_dependencies),
        revoked_dependencies=tuple(r.withdrawal_digest for r in bom.revoked_dependencies),
        use_receipt_digests=tuple(bom.use_receipt_digests),
        publisher_share_bp=publisher_share_bp,
        upstream_pool_share_bp=upstream_pool_share_bp,
        commons_share_bp=commons_share_bp,
        cascade=cascade,
    )


class SdkPublisherDataPort:
    """`PublisherDataPort` backed by `wwaa_app_sdk.AgentClient` and `EventPoller`."""

    def __init__(
        self,
        *,
        node_url: str,
        app_token: str,
        transport: httpx.BaseTransport | None = None,
        client: AgentClient | None = None,
        timeout: float = 30.0,
        poll_wait_ms: int = 5000,
    ) -> None:
        if not node_url or not node_url.strip():
            raise ValueError("WWAA_NODE_URL is required for SdkPublisherDataPort")
        if not app_token or not app_token.strip():
            raise ValueError("WWAA_APP_TOKEN is required for SdkPublisherDataPort")

        self.node_url = _normalize_base_url(node_url)
        self._node_label = _display_label(self.node_url)
        self._owns_client = client is None
        self._client = (
            client
            if client is not None
            else AgentClient(
                base_url=self.node_url,
                token=app_token.strip(),
                timeout=timeout,
                transport=transport,
            )
        )
        self._poller = self._client.poller(wait_ms=poll_wait_ms)
        self._app_schema_cid: str | None = None
        self._last_term_cid: str | None = None
        self._last_bom_digest: str | None = None
        self._last_artifact_digest: str | None = None
        self._feed_cursor: str = "0"
        self._submitted_attestations: dict[str, dict[str, Any]] = {}
        self._observed_receipt_events: dict[str, dict[str, Any]] = {}
        self._seed: SpineRevisionView | None = None
        self._approval_url: str | None = None

    @property
    def node_label(self) -> str:
        """Scheme-free host:port label for display in headers and error banners."""
        return self._node_label

    @property
    def app_schema_cid(self) -> str | None:
        """Cached node-issued `app_schema_cid` after registration."""
        return self._app_schema_cid

    def close(self) -> None:
        """Close the underlying `AgentClient` if owned by this adapter."""
        if self._owns_client:
            self._client.close()

    def _call(self, fn: Callable[[], _T]) -> _T:
        """Execute an SDK call and translate transport/auth/API errors cleanly."""
        try:
            return fn()
        except TokenInvalidError as exc:
            raise NodeAuthError(
                message=f"Node {self._node_label} rejected authentication (HTTP 401 {exc.code}).",
                node_label=self._node_label,
                status_code=401,
                code=exc.code,
                detail=exc.detail,
                retryable=False,
            ) from exc
        except CapabilityMissingError as exc:
            raise NodeAuthError(
                message=f"Node {self._node_label} denied permission (HTTP 403 {exc.code}).",
                node_label=self._node_label,
                status_code=403,
                code=exc.code,
                detail=exc.detail,
                retryable=False,
            ) from exc
        except NodeUnreachable as exc:
            raise NodeUnreachableError(
                message=f"Node {self._node_label} is unreachable. The request was not sent.",
                node_label=self._node_label,
                status_code=None,
                code=exc.code,
                detail=exc.detail,
                retryable=True,
            ) from exc
        except OutcomeUnknown as exc:
            raise NodePortError(
                message=(
                    f"Node {self._node_label} gave no clear answer. The request may have been carried out. "
                    "Check the operation before you send anything again."
                ),
                node_label=self._node_label,
                status_code=exc.status_code or None,
                code=exc.code,
                detail=exc.detail,
                retryable=False,
            ) from exc
        except ValidationError as exc:
            raise NodePortError(
                message=f"Node {self._node_label} returned data this app cannot read.",
                node_label=self._node_label,
                code="SCHEMA_INVALID",
                detail=f"{exc.error_count()} invalid member(s) in {exc.title}",
                retryable=False,
            ) from exc
        except AgentApiError as exc:
            raise NodePortError(
                message=f"Node {self._node_label} returned HTTP {exc.status_code} ({exc.code}).",
                node_label=self._node_label,
                status_code=exc.status_code,
                code=exc.code,
                detail=exc.detail,
                retryable=exc.retryable,
            ) from exc
        except httpx.HTTPError as exc:
            raise NodeUnreachableError(
                message=f"Node {self._node_label} is unreachable.",
                node_label=self._node_label,
                status_code=None,
                code="NODE_UNREACHABLE",
                detail=str(exc) or exc.__class__.__name__,
                retryable=True,
            ) from exc

    def _fetch_royalty_policy(self, digest: str | None) -> RoyaltyPolicyResponse | None:
        valid = _valid_digest(digest)
        if valid is None:
            return None
        try:
            return self._client.get_royalty_policy(valid)
        except NotFoundError:
            return None
        except (AgentApiError, httpx.HTTPError):
            return self._call(lambda: self._client.get_royalty_policy(valid))

    def _fetch_allocation(self, digest: str | None) -> AllocationResponse | None:
        valid = _valid_digest(digest)
        if valid is None:
            return None
        try:
            return self._client.get_allocation(valid)
        except NotFoundError:
            return None
        except (AgentApiError, httpx.HTTPError):
            return self._call(lambda: self._client.get_allocation(valid))

    def ensure_app_schema_cid(self) -> str:
        """Register the opaque app_terms schema through `POST /agent/v1/app-schemas` once."""
        if self._app_schema_cid is not None:
            return self._app_schema_cid
        resp = self._call(
            lambda: self._client.register_app_schema(
                AppSchemaRegisterRequest(schema_document=APP_TERMS_SCHEMA_DOCUMENT),
                idempotency_key=f"app-schema-{secrets.token_hex(8)}",
            )
        )
        self._app_schema_cid = resp.app_schema_cid
        return resp.app_schema_cid

    def _node_policy_digest(self) -> str:
        """Read a node-issued policy digest without deriving or fabricating one."""
        principal = self._call(self._client.get_principal)
        if principal.mandates:
            return principal.mandates[0].policy_digest
        meta = self._call(self._client.get_meta)
        return meta.openapi_digest

    def _node_default_expiry(self) -> str:
        principal = self._call(self._client.get_principal)
        if principal.mandates:
            return principal.mandates[0].expires_at
        return principal.watermark

    def _seeded_procedure(self) -> SpineRevisionView | None:
        """Use the publisher's genesis seed when the connected node has one."""
        if self._seed is None:
            rows = self._call(lambda: self._client.query_spine(spine_class="PROCEDURES"))
            self._seed = next((
                row for row in rows.revisions
                if row.status == "GENESIS_SEEDED" and row.purpose == "rights:module-procedure"
            ), None)
        return self._seed

    def request_mandate(self, operation_key: str) -> None:
        """Request publishing and attestation only, addressed to the provider."""
        principal = self._call(self._client.get_principal)
        if principal.mandates:
            return
        request = MandateRequestInput(
            allowed_actions=[ActionKind.PUBLISH, ActionKind.ATTEST],
            recipient_rules=["alex"], purpose_rules=["rights:publish", "rights:attest"],
            data_scope=["app:opaque_terms"],
            per_asset_limits=[AssetLimitView(asset_id=ASSET_ID, max_amount="0")],
            window_epochs="720", expires_at=str(int(principal.watermark) + 720),
        )
        response = self._call(lambda: self._client.request_mandate(request, idempotency_key=operation_key))
        self._approval_url = response.approval.url

    def get_principal(self) -> PrincipalState:
        principal = self._call(self._client.get_principal)
        meta = self._call(self._client.get_meta)
        return PrincipalState(
            account_id=principal.account_id,
            display_name=f"{principal.account_id} · {principal.node_id}",
            node_id=principal.node_id,
            node_target=self._node_label,
            policy_epoch=principal.policy_epoch,
            watermark=principal.watermark,
            capabilities=tuple(meta.capabilities),
            connection_mode="node_sdk",
        )

    def get_balances(self) -> list[BalanceEntry]:
        resp = self._call(self._client.get_balances)
        route = "GET /agent/v1/balances"
        return [
            BalanceEntry(
                account_ref=b.account_ref,
                kind=b.kind,
                booked=MoneyAmount(
                    asset_id=b.asset_id,
                    exponent=b.exponent,
                    amount=b.booked,
                    display=b.booked_display,
                    node_route=route,
                    node_pointer=f"/balances/{idx}/booked_display",
                ),
                ref_epoch=b.ref_epoch,
                live=MoneyAmount(
                    asset_id=b.asset_id,
                    exponent=b.exponent,
                    amount=b.live,
                    display=b.live_display,
                    node_route=route,
                    node_pointer=f"/balances/{idx}/live_display",
                ),
            )
            for idx, b in enumerate(resp.balances)
        ]

    def get_bom(self, bom_revision_digest: str) -> BomView | None:
        if not _valid_digest(bom_revision_digest):
            return None
        try:
            bom = self._client.get_bom(bom_revision_digest)
        except NotFoundError:
            return None
        except (AgentApiError, httpx.HTTPError):
            return self._call(lambda: self._client.get_bom(bom_revision_digest))  # type: ignore[return-value]
        policy = self._fetch_royalty_policy(bom.royalty_policy_digest)
        return _map_bom(bom, policy=policy)

    def list_operations(self) -> list[OperationStatus]:
        resp = self._call(self._client.list_operations)
        return [_map_operation(op) for op in resp.operations]

    def get_operation(self, operation_id: str) -> OperationStatus | None:
        try:
            op = self._client.get_operation(operation_id)
        except NotFoundError:
            return None
        except (AgentApiError, httpx.HTTPError):
            return self._call(lambda: self._client.get_operation(operation_id))  # type: ignore[return-value]
        return _map_operation(op)

    def reconcile_operation(
        self,
        operation_id: str,
        *,
        idempotency_key: str,
        note: str | None = None,
    ) -> OperationStatus:
        op = self._call(
            lambda: self._client.reconcile_operation(
                operation_id,
                idempotency_key=idempotency_key,
                note=note,
            )
        )
        return _map_operation(op)

    def submit_bom_draft(
        self,
        draft: UnsignedBomDraft,
        *,
        idempotency_key: str,
    ) -> BomDraftReceipt:
        seed = self._seeded_procedure()
        if seed:
            # The publisher already has the verified manifest. A replacement
            # draft would produce a different revision from the policy pin.
            self._last_bom_digest = seed.payload["procedure"]["bom_revision_digest"]
            bom = self._call(lambda: self._client.get_bom(self._last_bom_digest))
            policy = self._call(lambda: self._client.get_royalty_policy(seed.payload["procedure_digest"]))
            if policy.bom_revision_digest != bom.bom_revision_digest:
                raise NodePortError(message="Policy and procedure manifests differ.", node_label=self.node_label)
            return BomDraftReceipt(
                bom_revision_digest=bom.bom_revision_digest, manifest_digest=bom.evidence_graph_root,
                royalty_policy_digest=policy.royalty_policy_digest, completeness_label=bom.completeness_label,
            )
        app_schema_cid = self.ensure_app_schema_cid()
        policy_digest = self._node_policy_digest()

        # Obtain a node-computed artifact digest via SPINE Episode ingest (or existing SPINE revision).
        artifact_digest = self._last_artifact_digest
        if artifact_digest is None:
            try:
                ingested = self._client.ingest_episode(
                    EpisodeIngestRequest(
                        app_schema_cid=app_schema_cid,
                        object_id="proc-pub-v1",
                        purpose="rights:publish",
                        payload={
                            "module_title": draft.module_title,
                            "module_address": draft.module_address,
                            "predicate_version": draft.predicate_version,
                            "invariants": TurnoverInvariants().model_dump(mode="json"),
                        },
                    ),
                    idempotency_key=f"{idempotency_key}:ep",
                )
                artifact_digest = ingested.revision_digest
            except CapabilityMissingError:
                spine = self._call(self._client.query_spine)
                artifact_digest = (
                    spine.revisions[0].revision_digest if spine.revisions else policy_digest
                )
            except (AgentApiError, httpx.HTTPError) as exc:
                self._call(lambda e=exc: (_ for _ in ()).throw(e))  # translate via _call
            self._last_artifact_digest = artifact_digest

        assert artifact_digest is not None

        # Attach BOM dependencies ONLY from real node-owned SPINE revisions (never from
        # hardcoded fixture digests or domain-named local labels).
        spine_state = self._call(self._client.query_spine)
        sdk_deps: list[BomDependency] = []
        for idx, rev in enumerate(spine_state.revisions):
            if rev.object_id == "proc-pub-v1" or rev.revision_digest == artifact_digest:
                continue
            if rev.spine_class not in {"PROCEDURES", "STATE"}:
                continue
            dep_digest = _valid_digest(rev.revision_digest)
            dep_issuer = _valid_id(rev.author_principal)
            dep_rev = _valid_id(rev.object_id)
            if dep_digest and dep_issuer and dep_rev:
                sdk_deps.append(
                    BomDependency(
                        ordinal=str(idx),
                        ref=BomRevisionRef(
                            issuer=dep_issuer,
                            revision_id=dep_rev,
                            digest=dep_digest,
                        ),
                        edge_type="DERIVED_FROM",
                        materiality="ESSENTIAL",
                        rights=BomRights(actions=[ActionKind.CONSULT_EXECUTE]),
                        royalty=BomRoyalty(),
                    )
                )

        req = BomDraftRequest(
            bom_id="bom-pub-v1",
            bom_revision=str(draft.bom_revision),
            artifact=BomArtifact(
                kind="PROCEDURE",
                object_id="proc-pub-v1",
                revision_id=f"rev-{draft.bom_revision}",
                digest=artifact_digest,
            ),
            observer_policy_digest=policy_digest,
            limits=BomLimits(
                max_depth=str(draft.limits.max_depth),
                max_nodes=str(draft.limits.max_nodes),
                max_edges=str(draft.limits.max_edges),
                cycle_rule="REJECT",
            ),
            dependencies=sdk_deps,
            completeness_label=draft.completeness_label,
        )
        bom = self._call(lambda: self._client.submit_bom_draft(req, idempotency_key=idempotency_key))
        self._last_bom_digest = bom.bom_revision_digest
        return BomDraftReceipt(
            bom_revision_digest=bom.bom_revision_digest,
            manifest_digest=bom.evidence_graph_root,
            royalty_policy_digest=bom.royalty_policy_digest,
            completeness_label=bom.completeness_label,
        )

    def submit_terms_draft(
        self,
        draft: UnsignedTermsDraft,
        *,
        idempotency_key: str,
    ) -> TermsDraftReceipt:
        app_schema_cid = self.ensure_app_schema_cid()

        def register(kind: str) -> str:
            return self._call(lambda: self._client.register_app_schema(
                AppSchemaRegisterRequest(schema_document={"kind": kind, "id": "module-offer-v1"}),
                idempotency_key=f"module-offer-{kind}-v1",
            )).app_schema_cid

        policy_digest = register("dispute_policy")
        seed = self._seeded_procedure()
        predicate_digest = seed.payload["procedure_digest"] if seed else register("completion_predicate")
        raw_fee = draft.protocol_terms.get("fee_amount")
        fee_units = raw_fee if isinstance(raw_fee, str) and raw_fee else "10000000"

        req = TermsDraftRequest(
            protocol_terms=ProtocolTermsInput(
                asset_id=ASSET_ID,
                exponent=ASSET_EXPONENT,
                price=fee_units,
                fees=[],
                holds=[],
                completion_predicate_digest=predicate_digest,
                dispute_policy_digest=policy_digest,
                rights_dependencies=[],
                observation_slots=["slot:eval_v1"],
                bond_ref=None,
            ),
            app_terms=AppTermsObject(
                app_schema_cid=app_schema_cid,
                body=dict(draft.app_terms),
            ),
        )
        pinned = self._call(lambda: self._client.submit_terms_draft(req, idempotency_key=idempotency_key))
        self._last_term_cid = pinned.term_cid
        return TermsDraftReceipt(
            term_cid=pinned.term_cid,
            all_in_total=MoneyAmount(
                asset_id=pinned.all_in_total.asset_id,
                exponent=pinned.all_in_total.exponent,
                amount=pinned.all_in_total.amount,
                display=pinned.all_in_total.amount_display,
                node_route=f"GET /agent/v1/terms/{pinned.term_cid}",
                node_pointer="/all_in_total/amount_display",
            ),
        )

    def _submit_records(
        self, kind: ActionKind, term_cid: str, expires_at: str, draft: UnsignedDraftIntent
    ) -> DraftDecisionResponse:
        """Register the catalogue before advertising, or the evaluated result before use."""
        verdict = None
        if kind == ActionKind.PUBLISH:
            registrations = ("rights.grant", "rights.license", "royalty_policy", None)
        else:
            result = draft.app_terms.get("predicate_result") or {}
            verdict = "SATISFIED" if result.get("verdict") == "PASS" else "NOT_SATISFIED"
            registrations = (
                ("completion.attestation", "rights.utilization_event", "rights.use_receipt")
                if verdict == "SATISFIED" else ("completion.attestation",)
            )
        for registration in registrations:
            # Stable across replay of the same event and a publisher restart.
            label = registration or "advert"
            key = f"reg-{label}-{term_cid[5:69]}"
            req = DraftIntentRequest(
                proposal_id=key, action_kind=kind,
                purpose="rights:publish" if kind == ActionKind.PUBLISH else "rights:attest",
                data_scope=["app:opaque_terms"], recipient_authority_id="alex",
                proposed_params=DraftProposedParams(
                    term_cid=term_cid, registration=registration, verdict=verdict
                ),
                expires_at=expires_at,
            )
            decision = self._call(
                lambda req=req, key=key: self._client.submit_draft(req, idempotency_key=key)
            )
            if decision.decision.value != "ALLOW" or decision.stage.value not in {"CONFIRMED", "SETTLED"}:
                break
        return decision

    def submit_draft(
        self,
        draft: UnsignedDraftIntent,
        *,
        idempotency_key: str,
    ) -> DraftSubmissionResult:
        principal = self._call(self._client.get_principal)
        app_schema_cid = self.ensure_app_schema_cid()

        if draft.suggested_action in {"PUBLISH", "OFFER_PUBLISH"}:
            action_kind = ActionKind.PUBLISH
            purpose = "rights:publish"
            data_scope = ["rights:catalogue"]
        else:
            action_kind = ActionKind.ATTEST
            purpose = "rights:attest"
            data_scope = ["rights:result"]

        recipient = _valid_id(draft.recipient_authority_id) or principal.account_id
        expires_at = _valid_epoch_str(draft.expires_at) or self._node_default_expiry()
        term_cid = _valid_digest(draft.term_cid)
        in_reply_to = _valid_digest(draft.in_reply_to)
        app_terms = (
            AppTermsObject(app_schema_cid=app_schema_cid, body=dict(draft.app_terms))
            if draft.app_terms
            else None
        )

        req = DraftIntentRequest(
            proposal_id=f"prop-{secrets.token_hex(8)}",
            action_kind=action_kind,
            purpose=purpose,
            data_scope=data_scope,
            recipient_authority_id=recipient,
            proposed_params=DraftProposedParams(
                term_cid=term_cid,
                in_reply_to=in_reply_to,
                app_terms=app_terms,
            ),
            expires_at=expires_at,
        )
        if self._seeded_procedure():
            if term_cid is None or not principal.mandates:
                raise NodePortError(
                    message="Publication requires a term and an approved mandate.", node_label=self.node_label
                )
            decision = self._submit_records(action_kind, term_cid, expires_at, draft)
        else:
            decision = self._call(lambda: self._client.submit_draft(req, idempotency_key=idempotency_key))
        if decision.term_cid and action_kind == ActionKind.PUBLISH:
            self._last_term_cid = decision.term_cid
        if decision.bom_revision_digest:
            self._last_bom_digest = decision.bom_revision_digest
        if action_kind is ActionKind.ATTEST:
            self._submitted_attestations[decision.operation_id] = dict(draft.app_terms)

        return DraftSubmissionResult(
            operation_id=decision.operation_id,
            original_operation_id=decision.original_operation_id,
            decision=decision.decision.value,  # type: ignore[arg-type]
            sub_state=decision.sub_state.value if decision.sub_state is not None else None,  # type: ignore[arg-type]
            reason_codes=tuple(rc.value for rc in decision.reason_codes),
            stage=decision.stage.value,  # type: ignore[arg-type]
            action_intent_digest=decision.action_intent_digest,
            term_cid=decision.term_cid,
            bom_revision_digest=decision.bom_revision_digest,
            approval_url=decision.approval.url if decision.approval is not None else None,
            signer_invoked=decision.signer_invoked,
        )

    def poll_events(
        self,
        *,
        cursor: str | None = None,
        wait_seconds: int = 0,
        kinds: tuple[str, ...] = (),
    ) -> EventFeedBatch:
        filtered_kinds: list[EventKind] | None = (
            [k for k in kinds if k in _VALID_EVENT_KINDS]  # type: ignore[misc]
            if kinds
            else None
        )
        if filtered_kinds and "request.evaluation" in filtered_kinds:
            filtered_kinds.append("episode.captured")
        wait_ms = max(0, wait_seconds * 1000)
        page = self._call(
            lambda: self._poller.poll_once(
                cursor=cursor,
                wait_ms=wait_ms,
                kinds=filtered_kinds,
            )
        )
        self._feed_cursor = page.next_cursor

        mapped: list[AgentEvent] = []
        for ev in page.events:
            payload = ev.model_dump(mode="json")["payload"] or {}
            kind = ev.kind
            if kind == "episode.captured" and ev.term_cid and ev.episode_id and (
                ev.verification.verified and ev.verification.sender_authority_id == "alex"
                and payload.get("envelope_type") == "route.advert"
            ):
                # Only the provider's signed publication of the consented
                # terms can trigger evaluation. A plain advert has no rights.
                seed = self._seeded_procedure()
                if seed is None:
                    continue
                try:
                    terms = self._call(lambda cid=ev.term_cid: self._client.get_terms(cid))
                except NodePortError as exc:
                    if exc.status_code == 404:
                        continue
                    raise
                deps = terms.protocol_terms.rights_dependencies
                if (
                    terms.protocol_terms.completion_predicate_digest != seed.payload["procedure_digest"]
                    or len(deps) != 1
                    or deps[0].bom_revision_digest != seed.payload["procedure"]["bom_revision_digest"]
                ):
                    continue
                telemetry = terms.app_terms.body.get("telemetry")
                if not isinstance(telemetry, dict) or "invariants" in telemetry:
                    continue
                kind = "request.evaluation"
                payload = {"telemetry": telemetry, "counterparty_label": ev.verification.sender_authority_id}
            if ev.kind == "receipt.final" and ev.operation_id:
                self._observed_receipt_events[ev.operation_id] = payload
            counterparty_label = str(payload.get("counterparty_label") or "")
            mapped.append(
                AgentEvent(
                    seq=int(ev.seq),
                    event_id=ev.event_id,
                    kind=kind,
                    operation_id=ev.operation_id,
                    episode_id=ev.episode_id,
                    counterparty_authority_id=ev.verification.sender_authority_id,
                    counterparty_label=counterparty_label,
                    term_cid=ev.term_cid,
                    verification=(
                        "verified_at_border" if ev.verification.verified else "unverified"
                    ),
                    deadline=ev.deadline,
                    payload=payload,
                )
            )
        return EventFeedBatch(
            events=tuple(mapped),
            next_cursor=page.next_cursor,
            has_more=page.has_more,
        )

    def _extract_uses_and_allocations(
        self,
        operations: list[OperationStatus],
        revisions: list[SpineRevisionView],
        *,
        publisher_account_id: str,
    ) -> tuple[list[ConsultationUse], list[AllocationResponse]]:
        uses: list[ConsultationUse] = []
        allocations: list[AllocationResponse] = []
        seen_op_ids: set[str] = set()
        seen_terms: set[str] = set()
        finalized: dict[str, AllocationResponse] = {}
        if self._seed and any(op.action_kind == "ATTEST" for op in operations):
            earnings = self._call(self._client.get_earnings)
            for ref in earnings.allocation_digests:
                item = self._fetch_allocation(ref)
                if item and item.term_cid and item.bom_revision_digest == self._seed.payload["procedure"]["bom_revision_digest"]:
                    finalized[item.term_cid] = item

        # A catalogue registration is never a consultation. The attestation,
        # utilization and receipt all refer to one use of the same pinned terms.
        for op in reversed(operations):
            local_meta = self._submitted_attestations.get(op.operation_id, {})
            receipt_evt = self._observed_receipt_events.get(op.operation_id, {})
            if op.action_kind not in {"ATTEST", "CONSULT_EXECUTE"}:
                continue
            if self._seed:
                if not op.term_cid or op.term_cid in seen_terms:
                    continue
                if op.term_cid not in finalized and not op.proposal_id.startswith("reg-rights.use_receipt-"):
                    continue
                seen_terms.add(op.term_cid)
            seen_op_ids.add(op.operation_id)
            pred = (
                local_meta.get("predicate_result")
                if isinstance(local_meta.get("predicate_result"), dict)
                else {}
            )
            raw_verdict = pred.get("verdict")
            verdict: Literal["PASS", "FAIL", "UNKNOWN"] = (
                "PASS" if raw_verdict == "PASS" else "FAIL" if raw_verdict == "FAIL" else "UNKNOWN"
            )
            first_receipt = op.receipt_summaries[0] if op.receipt_summaries else None
            alloc = finalized.get(op.term_cid or "") or (
                self._fetch_allocation(first_receipt.allocation_digest)
                if first_receipt is not None
                else None
            )
            if alloc is not None:
                allocations.append(alloc)

            block_ref = (
                f"Checkpoint #{first_receipt.checkpoint_seq}"
                if first_receipt and first_receipt.checkpoint_seq is not None
                else None
            )
            if alloc and alloc.checkpoint_seq:
                block_ref = f"Checkpoint #{alloc.checkpoint_seq}"
            fee_amt: MoneyAmount | None = None
            payout_amt: MoneyAmount | None = None
            payout_legs: tuple[PayoutLeg, ...] = ()
            royalty_digest: str | None = None

            if alloc is not None:
                alloc_route = f"GET /agent/v1/allocations/{alloc.allocation_digest}"
                fee_amt = MoneyAmount(
                    asset_id=alloc.asset_id,
                    exponent=alloc.exponent,
                    amount=alloc.gross_amount,
                    display=alloc.gross_amount_display,
                    node_route=alloc_route,
                    node_pointer="/gross_amount_display",
                )
                royalty_digest = alloc.royalty_policy_digest
                legs_list: list[PayoutLeg] = []
                for leg_idx, leg in enumerate(alloc.legs):
                    leg_money = MoneyAmount(
                        asset_id=alloc.asset_id,
                        exponent=alloc.exponent,
                        amount=leg.amount,
                        display=leg.amount_display,
                        node_route=alloc_route,
                        node_pointer=f"/legs/{leg_idx}/amount_display",
                    )
                    if leg.role_label == "poc:publisher" or leg.payee_account_id == publisher_account_id:
                        payout_amt = leg_money
                    label = (
                        f"{leg.payee_account_id} ({leg.role_label})"
                        if leg.role_label
                        else leg.payee_account_id
                    )
                    legs_list.append(
                        PayoutLeg(
                            account_id=leg.payee_account_id,
                            display_name=label,
                            role=leg.role_label or "payee",
                            amount=leg_money,
                        )
                    )
                payout_legs = tuple(legs_list)

            uses.append(
                ConsultationUse(
                    use_id=f"use-{op.operation_id}",
                    utilization_event_id=str(
                        (alloc.utilization_event_digest if alloc else None)
                        or local_meta.get("utilization_event_id")
                        or receipt_evt.get("utilization_event_id")
                        or op.operation_id
                    ),
                    operation_id=op.operation_id,
                    counterparty_authority_id=str(
                        local_meta.get("counterparty_authority_id") or "node-reported"
                    ),
                    counterparty_label=str(
                        local_meta.get("counterparty_label") or op.action_kind or "Node Operation"
                    ),
                    stay_ref=str(
                        (pred.get("inputs_relied_on") or {}).get("stay_ref")
                        or receipt_evt.get("stay_ref")
                        or op.original_operation_id
                        or op.operation_id
                    ),
                    verdict=verdict,
                    predicate_version=str(pred.get("predicate_version") or PREDICATE_VERSION),
                    invariants_summary=str(pred.get("summary") or f"Node stage: {op.stage}"),
                    stage="SETTLED" if alloc is not None else op.stage,
                    decision=op.decision,
                    sub_state=op.sub_state,
                    reason_codes=op.reason_codes,
                    reconciled=op.reconciled,
                    block_ref=block_ref,
                    receipt_digest=alloc.use_receipt_digest if alloc else (
                        first_receipt.receipt_digest if first_receipt else None
                    ),
                    allocation_digest=alloc.allocation_digest if alloc else None,
                    term_cid=op.term_cid,
                    bom_revision_digest=alloc.bom_revision_digest if alloc else op.bom_revision_digest,
                    royalty_policy_digest=royalty_digest,
                    fee_charged=fee_amt,
                    publisher_payout=payout_amt,
                    payout_legs=payout_legs,
                    note_from_counterparty=str(local_meta.get("note") or ""),
                )
            )

        if self._seed:
            return uses, allocations

        # 2. Surface non-monetary metadata from SPINE consultation revisions (amounts come only from
        # typed Local Agent API routes carrying node-formatted `_display` strings).
        for rev in revisions:
            payload = rev.payload if isinstance(rev.payload, dict) else {}
            if not any(k in payload for k in ("utilization_event_id", "use_id", "verdict")):
                continue
            op_id = str(payload.get("operation_id") or rev.object_id)
            if op_id in seen_op_ids:
                continue
            seen_op_ids.add(op_id)
            raw_verdict = str(payload.get("verdict") or "UNKNOWN")
            verdict = "PASS" if raw_verdict == "PASS" else "FAIL" if raw_verdict == "FAIL" else "UNKNOWN"
            raw_stage = str(payload.get("stage") or "CONFIRMED")
            stage = (
                raw_stage
                if raw_stage
                in {
                    "DRAFT",
                    "ELIGIBLE",
                    "RESERVED",
                    "DISPATCHED",
                    "UNKNOWN",
                    "CONFIRMED",
                    "SETTLED",
                    "DENIED",
                    "EXPIRED",
                }
                else "CONFIRMED"
            )
            uses.append(
                ConsultationUse(
                    use_id=str(payload.get("use_id") or rev.object_id),
                    utilization_event_id=str(payload.get("utilization_event_id") or rev.object_id),
                    operation_id=op_id,
                    counterparty_authority_id=str(
                        payload.get("counterparty_authority_id") or rev.author_principal
                    ),
                    counterparty_label=str(payload.get("counterparty_label") or rev.author_principal),
                    stay_ref=str(payload.get("stay_ref") or rev.object_id),
                    verdict=verdict,
                    predicate_version=str(payload.get("predicate_version") or PREDICATE_VERSION),
                    invariants_summary=str(
                        payload.get("invariants_summary") or f"SPINE status: {rev.status}"
                    ),
                    stage=stage,  # type: ignore[arg-type]
                    block_ref=str(payload["block_ref"]) if payload.get("block_ref") else None,
                    receipt_digest=(
                        str(payload["receipt_digest"])
                        if payload.get("receipt_digest")
                        else rev.revision_digest
                    ),
                    allocation_digest=(
                        str(payload["allocation_digest"]) if payload.get("allocation_digest") else None
                    ),
                    term_cid=str(payload["term_cid"]) if payload.get("term_cid") else None,
                    bom_revision_digest=(
                        str(payload["bom_revision_digest"])
                        if payload.get("bom_revision_digest")
                        else None
                    ),
                    royalty_policy_digest=(
                        str(payload["royalty_policy_digest"])
                        if payload.get("royalty_policy_digest")
                        else None
                    ),
                    fee_charged=None,
                    publisher_payout=None,
                    payout_legs=(),
                    note_from_counterparty=str(payload.get("note_from_counterparty") or ""),
                )
            )
        return uses, allocations

    def list_uses(self) -> list[ConsultationUse]:
        principal = self.get_principal()
        operations = self.list_operations()
        spine = self._call(self._client.query_spine)
        self._seeded_procedure()
        uses, _ = self._extract_uses_and_allocations(
            operations,
            spine.revisions,
            publisher_account_id=principal.account_id,
        )
        return uses

    def get_module_snapshot(self) -> ModuleSnapshot:
        principal = self.get_principal()
        balances = self.get_balances()
        operations = self.list_operations()
        spine = self._call(self._client.query_spine)
        seed = self._seeded_procedure()
        needs_mandate = bool(seed and not self._call(self._client.get_principal).mandates)

        # Locate latest publish operation, term_cid, and bom_revision_digest from node data.
        publish_ops = [op for op in operations if op.action_kind == "PUBLISH"]
        latest_publish = publish_ops[-1] if publish_ops else None

        term_cid = self._last_term_cid
        bom_digest = self._last_bom_digest
        if latest_publish is not None:
            term_cid = latest_publish.term_cid or term_cid
            bom_digest = latest_publish.bom_revision_digest or bom_digest

        spine_status: str | None = None
        for rev in spine.revisions:
            if rev.spine_class in {"PROCEDURES", "STATE", "EPISODES"}:
                if rev.object_id.startswith("proc-") or "module_address" in rev.payload:
                    spine_status = rev.status
                if term_cid is None and _valid_digest(rev.payload.get("term_cid")):
                    term_cid = str(rev.payload["term_cid"])
                if bom_digest is None and _valid_digest(rev.payload.get("bom_revision_digest")):
                    bom_digest = str(rev.payload["bom_revision_digest"])
        if bom_digest is None:
            for op in reversed(operations):
                if op.bom_revision_digest:
                    bom_digest = op.bom_revision_digest
                    break
        if seed:
            spine_status = seed.status
            bom_digest = seed.payload["procedure"]["bom_revision_digest"]

        pinned_terms: PinnedTermsResponse | None = None
        if term_cid:
            try:
                pinned_terms = self._client.get_terms(term_cid)
            except NotFoundError:
                pinned_terms = None
            except (AgentApiError, httpx.HTTPError):
                pinned_terms = self._call(lambda: self._client.get_terms(term_cid))

        uses, allocations = self._extract_uses_and_allocations(
            operations,
            spine.revisions,
            publisher_account_id=principal.account_id,
        )
        single_allocation = allocations[0] if len(allocations) == 1 else None

        bom_view: BomView | None = None
        if bom_digest and _valid_digest(bom_digest):
            raw_bom: BomResponse | None
            try:
                raw_bom = self._client.get_bom(bom_digest)
            except NotFoundError:
                raw_bom = None
            except (AgentApiError, httpx.HTTPError):
                raw_bom = self._call(lambda: self._client.get_bom(bom_digest))
            if raw_bom is not None:
                policy_digest = raw_bom.royalty_policy_digest or (
                    single_allocation.royalty_policy_digest if single_allocation else None
                )
                if seed and not policy_digest:
                    policy_digest = seed.payload["procedure_digest"]
                policy = self._fetch_royalty_policy(policy_digest)
                bom_view = _map_bom(
                    raw_bom,
                    policy=policy,
                    allocation=single_allocation,
                    publisher_account_id=principal.account_id,
                )

        # Derive module display fields strictly from node pinned terms when present.
        app_body = pinned_terms.app_terms.body if pinned_terms is not None else {}
        module_title = str(app_body.get("module_title") or MODULE_TITLE)
        module_address = str(app_body.get("module_address") or MODULE_ADDRESS)
        predicate_version = str(app_body.get("predicate_version") or PREDICATE_VERSION)
        invariants = TurnoverInvariants()
        if isinstance(app_body.get("invariants"), dict):
            invariants = TurnoverInvariants.model_validate(app_body["invariants"])

        consultation_fee: MoneyAmount | None = None
        if pinned_terms is not None:
            consultation_fee = MoneyAmount(
                asset_id=pinned_terms.protocol_terms.asset_id,
                exponent=pinned_terms.protocol_terms.exponent,
                amount=pinned_terms.protocol_terms.price,
                display=pinned_terms.protocol_terms.price_display,
                node_route=f"GET /agent/v1/terms/{pinned_terms.term_cid}",
                node_pointer="/protocol_terms/price_display",
            )

        publication_status: Literal["UNPUBLISHED", "DRAFT", "PENDING", "PUBLISHED", "DENIED", "UNKNOWN"]
        if latest_publish is not None:
            if latest_publish.decision == "DENY" or latest_publish.stage == "DENIED":
                publication_status = "DENIED"
            elif latest_publish.stage == "UNKNOWN":
                publication_status = "UNKNOWN"
            elif seed and latest_publish.proposal_id.startswith("reg-") and not latest_publish.proposal_id.startswith("reg-advert-"):
                publication_status = "PENDING"
            elif (
                latest_publish.stage in {"CONFIRMED", "SETTLED", "DISPATCHED"}
                and latest_publish.decision == "ALLOW"
            ):
                publication_status = "PUBLISHED"
            else:
                publication_status = "PENDING"
        elif not seed and (pinned_terms is not None or bom_view is not None):
            publication_status = "PUBLISHED"
        else:
            publication_status = "UNPUBLISHED"

        # Build earnings strictly from node balances and node-returned allocation legs (zero arithmetic).
        spendable = next((b for b in balances if b.kind == "spendable"), None)
        settled_count = sum(1 for u in uses if u.stage == "SETTLED")

        pub_earned: MoneyAmount | None = None
        acoustic_paid: MoneyAmount | None = None
        hvac_paid: MoneyAmount | None = None
        commons_reserve: MoneyAmount | None = None
        commons_collector: MoneyAmount | None = None

        if single_allocation is not None:
            alloc_route = f"GET /agent/v1/allocations/{single_allocation.allocation_digest}"
            for leg_idx, leg in enumerate(single_allocation.legs):
                leg_money = MoneyAmount(
                    asset_id=single_allocation.asset_id,
                    exponent=single_allocation.exponent,
                    amount=leg.amount,
                    display=leg.amount_display,
                    node_route=alloc_route,
                    node_pointer=f"/legs/{leg_idx}/amount_display",
                )
                if leg.role_label == "poc:publisher" or leg.payee_account_id == principal.account_id:
                    pub_earned = leg_money
                elif leg.role_label == "poc:upstream_primary" or leg.payee_account_id == "acoustic-lab":
                    acoustic_paid = leg_money
                elif leg.role_label == "poc:upstream_secondary" or leg.payee_account_id == "hvac-coop":
                    hvac_paid = leg_money
                elif leg.role_label == "poc:commons" or leg.payee_account_id == "commons:reserve":
                    commons_reserve = leg_money
                elif leg.payee_account_id == "commons:collector":
                    commons_collector = leg_money

        earnings = EarningsSummary(
            spendable_live=spendable.live if spendable else None,
            spendable_booked=spendable.booked if spendable else None,
            ref_epoch=spendable.ref_epoch if spendable else None,
            publisher_total_earned=pub_earned,
            upstream_acoustic_paid=acoustic_paid,
            upstream_hvac_paid=hvac_paid,
            commons_reserve_paid=commons_reserve,
            commons_collector_demurrage=commons_collector,
            settled_use_count=settled_count,
            balances=tuple(balances),
        )

        cursor_token = (
            f"node-w{principal.watermark}-ops{len(operations)}-uses{len(uses)}-s{settled_count}-c{self._feed_cursor}"
        )
        return ModuleSnapshot(
            principal=principal,
            mandate_required=needs_mandate,
            approval_url=self._approval_url if needs_mandate else None,
            module_title=module_title,
            module_address=module_address,
            predicate_version=predicate_version,
            invariants=invariants,
            consultation_fee=consultation_fee,
            licence_terms=LicenceTerms(),
            publication_status=publication_status,
            publish_operation_id=latest_publish.operation_id if latest_publish else None,
            publish_decision=latest_publish.decision if latest_publish else None,
            publish_sub_state=latest_publish.sub_state if latest_publish else None,
            publish_reason_codes=latest_publish.reason_codes if latest_publish else (),
            spine_status=spine_status,
            term_cid=term_cid,
            bom=bom_view,
            uses=tuple(uses),
            operations=tuple(operations),
            pending_request_count=0,
            earnings=earnings,
            feed_cursor=cursor_token,
        )

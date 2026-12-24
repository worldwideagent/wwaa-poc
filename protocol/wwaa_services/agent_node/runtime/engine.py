"""Agent node runtime engine (framework-free).

Coordinates the owner's SQLite store, five-class SPINE memory store,
deterministic broker gate, isolated signer client (over Unix sockets),
ledger sequencer client, and peer border clients. Contains no FastAPI or
HTTP server logic so every method is directly callable and testable.
"""

from __future__ import annotations

import asyncio
import hashlib
import secrets
import threading
from collections.abc import Mapping, Sequence
from typing import Any

import httpx
from wwaa_core.actions import ActionKind
from wwaa_core.broker.budget import BudgetKey, in_flight_for, spent_for
from wwaa_core.canonical import dumps, format_index, parse_amount, parse_index
from wwaa_core.dst import FIXTURE_ASSET_EXPONENT, FIXTURE_ASSET_ID, digest, digest_text, tag_for
from wwaa_core.errors import ApiErrorCode, Decision, ReasonCode, Stage, SubState
from wwaa_core.spine import ChainHead, MemoryClass
from wwaa_core.spine import Store as SpineStore
from wwaa_core.types import validate
from wwaa_core.vouch.royalty import PolicyWeight, largest_remainder

from wwaa_services.agent_node.api_contract import (
    API_VERSION,
    AgentEvent,
    AllocationLeg,
    AllocationResponse,
    ApiProblemError,
    ApprovalHandoff,
    ApprovalStatusName,
    AppSchemaRegisterRequest,
    AppSchemaRegisterResponse,
    BalanceEntry,
    BalancesResponse,
    BomDraftRequest,
    BomResponse,
    BudgetBreakdown,
    BundleExportRequest,
    BundleImportRequest,
    BundleImportsListResponse,
    BundleResponse,
    CallerAuth,
    DisputeNoticeProjection,
    DraftDecisionResponse,
    DraftIntentRequest,
    EarningsPayeeTotal,
    EarningsResponse,
    EpisodeIngestRequest,
    EpisodeIngestResponse,
    EventFeedResponse,
    EventKindName,
    FrozenSliceView,
    HealthResponse,
    HoldEntry,
    HoldOpenClaimView,
    HoldsResponse,
    MandateActionLimitView,
    MandateAssetLimitView,
    MandateRequestInput,
    MandateRequestResponse,
    MandateSummary,
    MetaResponse,
    OperationResponse,
    OperationsListResponse,
    PeerEntry,
    PeersResponse,
    PinnedTermsResponse,
    PrincipalResponse,
    PromotionProposalRequest,
    PromotionProposalResponse,
    ReconcileRequest,
    RedeliverRequest,
    RoyaltyPolicyResponse,
    RoyaltySplitWeight,
    SealedCreateRequest,
    SealedCreateResponse,
    SealedOpenRequest,
    SealedOpenResponse,
    SpineClassName,
    SpineQueryResponse,
    SpineRevisionView,
    SpineStatusName,
    TermsDraftRequest,
    TransferTarget,
    serialize_openapi_schema,
)
from wwaa_services.agent_node.border_contract import (
    BorderClient,
    BorderEnvelopeResponse,
    BorderHealthResponse,
    BorderManifestResponse,
    BorderNotificationsResponse,
    BorderOperationStatusResponse,
    ServiceProblemError,
)
from wwaa_services.agent_node.config import AgentNodeConfig, ensure_app_token
from wwaa_services.agent_node.hooks_contract import (
    KNOWN_NODE_FAULTS,
    HooksLogResponse,
    NodeFaultRequest,
    NodeFaultResponse,
    RecordedHookEntry,
)
from wwaa_services.agent_node.mesh_contract import (
    ApprovalRequestCardResponse,
    ApprovalRequestsListResponse,
    DemoHookLogEntry,
    InspectEffectsResponse,
    InspectFlowEntry,
    InspectFlowResponse,
    InspectHooksResponse,
    InspectImportResponse,
    InspectSpineResponse,
    OwnerApprovalAck,
    OwnerApprovalSubmission,
)
from wwaa_services.agent_node.runtime import transfer
from wwaa_services.agent_node.runtime.approvals import ApprovalManager
from wwaa_services.agent_node.runtime.border_intake import BorderIntake
from wwaa_services.agent_node.runtime.display import display_amount
from wwaa_services.agent_node.runtime.gate_runner import GateRunner
from wwaa_services.agent_node.runtime.memory import MemoryManager
from wwaa_services.agent_node.runtime.rights import lookup_publication, record_id
from wwaa_services.agent_node.runtime.sealed import SealedManager
from wwaa_services.agent_node.runtime.status import (
    StatusTracker,
    StatusUnavailableError,
    format_account_balances,
)
from wwaa_services.agent_node.store import IdempotencyConflictError, NodeStore, SQLiteNonceStore
from wwaa_services.bootstrap.genesis import Genesis
from wwaa_services.isolated_signer.client import IsolatedSignerClient
from wwaa_services.ledger_node.contract import LedgerClientError, SequencerClient

_OPENAPI_DIGEST: str | None = None


def _openapi_digest() -> str:
    global _OPENAPI_DIGEST
    if _OPENAPI_DIGEST is None:
        _OPENAPI_DIGEST = digest_text(digest(tag_for("app_schema"), serialize_openapi_schema()))
    return _OPENAPI_DIGEST


class AgentNodeEngine:
    """Protocol-side agent node runtime for one owner account.

    Holds no private keys: every signature and KEM decapsulation crosses the
    isolated signer's Unix sockets via ``IsolatedSignerClient``.
    """

    def __init__(
        self,
        *,
        config: AgentNodeConfig,
        genesis: Genesis,
        signer_client: IsolatedSignerClient | None = None,
        ledger_client: SequencerClient | None = None,
        ledger_transport: httpx.BaseTransport | None = None,
        peer_transports: Mapping[str, httpx.BaseTransport] | None = None,
        extra_app_tokens: Mapping[str, CallerAuth] | None = None,
    ) -> None:
        self.config = config
        self.genesis = genesis
        self.node_id = config.node_id

        acct_entry = genesis.account_for_runtime(config.runtime_id)
        # Standby is a genesis fact: this runtime has no owner yet. The manifest
        # always sets account_id, so a missing config account is not the signal.
        # A finalized client.rebind clears the flag via bind_runtime.
        self._standby = acct_entry is None
        if config.account_id is not None:
            self.account_id = config.account_id
        elif acct_entry is not None:
            self.account_id = acct_entry.account_id
        else:
            # Standby runtime (e.g. second client before rebind) uses runtime id until bound.
            self.account_id = config.runtime_id

        config.data_dir.mkdir(parents=True, exist_ok=True)
        self.store = NodeStore(config.db_path)
        if self._standby and (bound := self.store.get_meta("imported_account")):
            self.account_id = bound
            self._standby = False
        self.export_delivered = threading.Event()
        self.nonce_store = SQLiteNonceStore(self.store)
        memory_path = (config.data_dir / "imported-spine.sqlite"
                       if acct_entry is None and not self._standby else config.spine_db_path)
        spine_store = SpineStore(memory_path, tenant=self.account_id)

        self._app_token = ensure_app_token(config)
        self._app_tokens: dict[str, CallerAuth] = {
            self._app_token: CallerAuth(
                account_id=self.account_id,
                node_id=self.node_id,
                app_id=config.app_id,
                capabilities=list(config.app_capabilities),  # type: ignore[arg-type]
            )
        }
        if extra_app_tokens:
            self._app_tokens.update(extra_app_tokens)

        self._hooks_token = config.hooks_token

        self.signer = signer_client or IsolatedSignerClient(config.signer_sock_dir)
        self._owns_ledger = ledger_client is None
        ledger_http_timeout = max(30.0, (config.ledger_wait_ms / 1000.0) + 10.0)
        self.ledger = ledger_client or SequencerClient(
            config.ledger_url,
            timeout=ledger_http_timeout,
            transport=ledger_transport,
        )

        self._peer_transports: dict[str, httpx.BaseTransport] = dict(peer_transports or {})
        self._peer_clients: dict[str, BorderClient] = {}
        self._seed_peers_from_genesis()

        self._event_cond = threading.Condition()
        self._waiter_lock = threading.Lock()
        self._event_waiters: list[tuple[asyncio.AbstractEventLoop, asyncio.Event]] = []

        self.status = StatusTracker(self)
        self.memory = MemoryManager(self, spine_store)
        self.approvals = ApprovalManager(self)
        self.border = BorderIntake(self)
        self.gate_runner = GateRunner(self)
        self.sealed = SealedManager(self)

        # Ruling 13: load genesis-seeded procedures at first start (idempotent, 0 blocks, 0 signatures).
        self.memory.load_seeded_procedures()

        # Crash recovery on startup (Finding #14): any op left in DISPATCHED becomes UNKNOWN
        # with its signed envelope and reservation preserved, so a later redelivery uses the same bytes.
        self._recover_inflight_operations()
        self.gate_runner.remember_signed_statements()
        self.border.remember_waiting_observations()

    def _recover_inflight_operations(self) -> None:
        """Open a signed operation that never got an answer.

        The stage and its history row commit together. No event is sent here:
        the operation remains open, and the next reconcile announces the outcome.
        """
        inflight = self.store.list_operations(stage=Stage.DISPATCHED.value, limit=200)
        for op in inflight:
            with self.store.write_tx():
                current = self.store.get_operation(op["operation_id"])
                if current is None or current["stage"] != Stage.DISPATCHED.value:
                    continue
                current["stage"] = Stage.UNKNOWN.value
                current["decision"] = Decision.INDETERMINATE.value
                current["sub_state"] = SubState.PENDING.value
                current["reason_codes"] = [ReasonCode.EFFECT_UNKNOWN.value]
                self.store.save_operation(current)
                self.store.append_operation_history(
                    operation_id=current["operation_id"],
                    from_stage=Stage.DISPATCHED.value,
                    to_stage=Stage.UNKNOWN.value,
                    event_name="CRASH_RECOVERY",
                    epoch=int(current["recorded_epoch"]),
                )

    def _seed_peers_from_genesis(self) -> None:
        for acct in self.genesis.owner_accounts():
            if acct.node_id is None:
                continue
            peer_ep = self.genesis.peers.nodes.get(acct.node_id)
            if peer_ep is not None:
                self.store.upsert_peer(
                    acct.account_id,
                    acct.node_id,
                    f"http://{peer_ep.address}:{peer_ep.port}",
                )

    def register_peer(
        self,
        *,
        account_id: str,
        node_id: str,
        base_url: str,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        """Register or override a peer border endpoint (including in-process ASGI transports)."""
        self.store.upsert_peer(account_id, node_id, base_url)
        existing = self._peer_clients.pop(account_id, None)
        if existing is not None:
            existing.close()
        if transport is not None:
            self._peer_transports[account_id] = transport

    def peer_client_for(self, account_id: str) -> BorderClient | None:
        """Return a blocking ``BorderClient`` for ``account_id`` if known."""
        status = self.status._cached_status.get(account_id)
        if status is not None and status.active_writer_fence and account_id not in self._peer_transports:
            # Only a provisioned destination whose two keys are currently
            # enrolled can receive deliveries after a change of writer.
            target = next((
                rt for rt in self.genesis.runtimes.values()
                if rt.is_standby
                and (rt.delegate_key_id in status.keyset["delegate_key_ids"] or status.delegate_bindings.get(rt.node_id))
                and rt.kem_key.key_id == status.keyset.get("kem_key_id")
            ), None)
            if not target or target.node_id not in self.genesis.peers.nodes:
                return None
            peer = self.store.get_peer(account_id)
            if peer is None or peer["node_id"] != target.node_id:
                endpoint = self.genesis.peers.nodes[target.node_id]
                self.register_peer(account_id=account_id, node_id=target.node_id,
                                   base_url=f"http://{endpoint.address}:{endpoint.port}")
        if account_id in self._peer_clients:
            return self._peer_clients[account_id]
        peer = self.store.get_peer(account_id)
        if peer is None:
            return None
        client = BorderClient(
            peer["base_url"],
            transport=self._peer_transports.get(account_id),
        )
        self._peer_clients[account_id] = client
        return client

    @property
    def app_token(self) -> str:
        """The node's generated/configured application bearer token (never logged)."""
        return self._app_token

    @property
    def allow_decision_count(self) -> int:
        """Total ALLOW decisions recorded by this node (boundary rule 10)."""
        return self.store.get_counter("allow_count")

    @property
    def signer_accept_count(self) -> int:
        """Total successful signing/decapsulation calls made to the isolated signer."""
        return self.store.get_counter("signer_accept_count")

    @property
    def signer_refuse_count(self) -> int:
        """Total refused signing/decapsulation calls from the isolated signer."""
        return self.store.get_counter("signer_refuse_count")

    @property
    def signer_connection_count(self) -> int:
        """Total operational signer connections attempted by this node."""
        return self.signer_accept_count + self.signer_refuse_count

    def close(self) -> None:
        """Close all database and HTTP client resources cleanly."""
        for client in self._peer_clients.values():
            client.close()
        self._peer_clients.clear()
        if self._owns_ledger:
            self.ledger.close()
        self.memory.spine.close()
        self.store.close()

    def memory_chain_head(self) -> ChainHead:
        """Return the externally publishable SPINE memory chain head ``(digest, position)``."""
        return self.memory.spine.memory_chain_head()

    def state_digest(self) -> str:
        """Deterministic digest over all durable node + SPINE state (for read-only invariance tests)."""
        head = self.memory_chain_head()
        h = hashlib.shake_256()
        h.update(self.store.state_digest().encode("ascii"))
        h.update(b"|")
        h.update(str(head.position).encode("ascii"))
        h.update(b"|")
        h.update((head.digest or "").encode("ascii"))
        return "s512:" + h.hexdigest(64)

    # -- authentication & idempotency helpers ---------------------------------

    def authenticate_app(self, token: str) -> CallerAuth | None:
        """Constant-time lookup of an application bearer token (safe for arbitrary UTF-8 input)."""
        token_b = token.encode("utf-8")
        for known, caller in self._app_tokens.items():
            if secrets.compare_digest(token_b, known.encode("utf-8")):
                return caller
        return None

    def authenticate_hooks(self, token: str) -> bool:
        """Constant-time check of the separate demo-hooks runner token (safe for arbitrary UTF-8 input)."""
        if not self._hooks_token:
            return False
        token_b = token.encode("utf-8")
        if any(secrets.compare_digest(token_b, t.encode("utf-8")) for t in self._app_tokens):
            return False
        return secrets.compare_digest(token_b, self._hooks_token.encode("utf-8"))

    def check_idempotency(
        self,
        scope: str,
        idempotency_key: str,
        body_digest: str,
    ) -> dict[str, Any] | None:
        """Return cached Local Agent API response or raise HTTP 409 ``IDEMPOTENCY_KEY_REUSED``."""
        try:
            hit = self.store.lookup_idempotency(scope, idempotency_key, body_digest)
        except IdempotencyConflictError as exc:
            raise ApiProblemError.from_api_error(
                ApiErrorCode.IDEMPOTENCY_KEY_REUSED,
                str(exc),
            ) from exc
        return None if hit is None else hit[1]

    def check_service_idempotency(
        self,
        scope: str,
        idempotency_key: str,
        body_digest: str,
    ) -> dict[str, Any] | None:
        """Return cached mesh/hooks response or raise HTTP 409 ``IDEMPOTENCY_KEY_REUSED``."""
        try:
            hit = self.store.lookup_idempotency(scope, idempotency_key, body_digest)
        except IdempotencyConflictError as exc:
            raise ServiceProblemError(
                code="IDEMPOTENCY_KEY_REUSED",
                status=409,
                title="Idempotency Key Reused",
                detail=str(exc),
            ) from exc
        return None if hit is None else hit[1]

    def emit_event(
        self,
        *,
        kind: str,
        verification: Mapping[str, Any],
        operation_id: str | None = None,
        episode_id: str | None = None,
        term_cid: str | None = None,
        sealed_id: str | None = None,
        deadline: str | None = None,
        dispute: DisputeNoticeProjection | Mapping[str, Any] | None = None,
        payload: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Append one monotonic event and wake any long-polling ``GET /agent/v1/events`` waiter."""
        dispute_dict: Mapping[str, Any] | None
        if isinstance(dispute, DisputeNoticeProjection):
            dispute_dict = dispute.model_dump(mode="json")
        else:
            dispute_dict = dispute
        evt = self.store.append_event(
            kind=kind,
            verification=verification,
            operation_id=operation_id,
            episode_id=episode_id,
            term_cid=term_cid,
            sealed_id=sealed_id,
            deadline=deadline,
            dispute=dispute_dict,
            payload=payload,
        )
        with self._event_cond:
            self._event_cond.notify_all()
        with self._waiter_lock:
            waiters = list(self._event_waiters)
        for loop, async_ev in waiters:
            if not loop.is_closed():
                try:
                    loop.call_soon_threadsafe(async_ev.set)
                except RuntimeError:
                    pass
        return evt

    # -- Local Agent API reads ------------------------------------------------

    def get_health(self, caller: CallerAuth) -> HealthResponse:
        del caller
        degraded = self.status.is_follower_paused
        if self._empty_standby_read():
            # No owner account exists yet, so there is no status read to fail.
            # A governed follower pause is still degraded.
            return HealthResponse(
                status="degraded" if degraded else "ok",
                node_id=self.node_id,
                account_id=self.account_id,
                policy_epoch=format_index(self.genesis.ledger.initial_policy_epoch),
                watermark=str(self.status.current_watermark()),
            )
        try:
            status = self.status.get_account_status(self.account_id, respect_pause=True)
            policy_epoch = str(status.policy_state["policy_epoch"])
        except StatusUnavailableError:
            degraded = True
            policy_epoch = self.store.get_meta("policy_epoch", "1") or "1"
        return HealthResponse(
            status="degraded" if degraded else "ok",
            node_id=self.node_id,
            account_id=self.account_id,
            policy_epoch=policy_epoch,
            watermark=str(self.status.current_watermark()),
        )

    def get_meta(self, caller: CallerAuth) -> MetaResponse:
        return MetaResponse(
            api_version=API_VERSION,
            openapi_digest=_openapi_digest(),
            action_kinds=list(ActionKind),
            capabilities=list(caller.capabilities),
        )

    def get_principal(self, caller: CallerAuth) -> PrincipalResponse:
        del caller
        self.status.sync_holds_and_clock()
        try:
            status = self.status.get_account_status(self.account_id, respect_pause=True)
            policy_epoch = str(status.policy_state["policy_epoch"])
        except StatusUnavailableError:
            policy_epoch = self.store.get_meta("policy_epoch", "1") or "1"

        mandate_rows = self.store.list_mandates(active_only=True, registered_only=True)
        budget_ledger = self.store.load_budget_ledger(self.account_id)
        unknown_ops = self.store.list_operations(stage=Stage.UNKNOWN.value, limit=200)
        unknown_by_key: dict[tuple[str, str], int] = {}
        for op in unknown_ops:
            res = op.get("budget_reservation")
            if isinstance(res, dict):
                k = (str(res["budget_authority_id"]), str(res["asset_id"]))
                unknown_by_key[k] = unknown_by_key.get(k, 0) + parse_amount(str(res["amount"]))

        mandate_summaries: list[MandateSummary] = []
        budgets: list[BudgetBreakdown] = []
        seen_budget_keys: set[tuple[str, str]] = set()
        for row in mandate_rows:
            b = row["body"]
            mandate_summaries.append(
                MandateSummary(
                    mandate_id=b["mandate_id"],
                    principal_id=b["principal_id"],
                    delegate_id=b["delegate_id"],
                    policy_digest=b["policy_digest"],
                    allowed_actions=[ActionKind(a) for a in b["allowed_actions"]],
                    recipient_rules=list(b["recipient_rules"]),
                    purpose_rules=list(b["purpose_rules"]),
                    data_scope=list(b["data_scope"]),
                    per_asset_limits=[
                        MandateAssetLimitView(
                            asset_id=x["asset_id"],
                            max_amount=x["max_amount"],
                            max_amount_display=display_amount(x["max_amount"], x["asset_id"]),
                        )
                        for x in b["per_asset_limits"]
                    ],
                    fee_limits=[
                        MandateAssetLimitView(
                            asset_id=x["asset_id"],
                            max_amount=x["max_amount"],
                            max_amount_display=display_amount(x["max_amount"], x["asset_id"]),
                        )
                        for x in b["fee_limits"]
                    ],
                    budget_authority_id=b["budget_authority_id"],
                    expires_at=b["expires_at"],
                    depth_remaining=b["attenuation"]["depth_remaining"],
                    parent_mandate_digest=b["attenuation"]["parent_mandate_digest"],
                    mandate_digest=row["mandate_digest"],
                    per_action_limits=[
                        MandateActionLimitView(
                            action_kind=ActionKind(x["action_kind"]),
                            asset_id=x["asset_id"],
                            max_amount=x["max_amount"],
                            max_amount_display=display_amount(x["max_amount"], x["asset_id"]),
                        )
                        for x in b.get("per_action_limits") or ()
                    ],
                )
            )
            for lim in b["per_asset_limits"]:
                asset_id = lim["asset_id"]
                bk_pair = (b["budget_authority_id"], asset_id)
                if bk_pair in seen_budget_keys:
                    continue
                seen_budget_keys.add(bk_pair)
                limit_amt = parse_amount(lim["max_amount"])
                bk = BudgetKey(
                    principal_id=self.account_id,
                    budget_authority_id=b["budget_authority_id"],
                    asset_id=asset_id,
                )
                spent = spent_for(budget_ledger, bk)
                in_flight = in_flight_for(budget_ledger, bk)
                unknown_amt = min(in_flight, unknown_by_key.get(bk_pair, 0))
                held_amt = max(0, in_flight - unknown_amt)
                remaining = max(0, limit_amt - spent - in_flight)
                budgets.append(
                    BudgetBreakdown(
                        budget_authority_id=b["budget_authority_id"],
                        asset_id=asset_id,
                        exponent=FIXTURE_ASSET_EXPONENT,
                        limit_amount=str(limit_amt),
                        limit_amount_display=display_amount(limit_amt, asset_id),
                        spent_amount=str(spent),
                        spent_amount_display=display_amount(spent, asset_id),
                        held_amount=str(held_amt),
                        held_amount_display=display_amount(held_amt, asset_id),
                        unknown_amount=str(unknown_amt),
                        unknown_amount_display=display_amount(unknown_amt, asset_id),
                        remaining_amount=str(remaining),
                        remaining_amount_display=display_amount(remaining, asset_id),
                    )
                )

        return PrincipalResponse(
            account_id=self.account_id,
            node_id=self.node_id,
            policy_epoch=policy_epoch,
            watermark=str(self.status.current_watermark()),
            mandates=mandate_summaries,
            budgets=budgets,
            transfer_targets=[
                TransferTarget(node_id=rt.node_id, delegate_key_id=rt.delegate_key_id)
                for rt in self.genesis.runtimes.values()
                if rt.is_standby and rt.node_id != self.node_id
            ],
        )

    def list_peers(self, caller: CallerAuth) -> PeersResponse:
        del caller
        peers: list[PeerEntry] = []
        for acct in self.genesis.owner_accounts():
            if acct.account_id == self.account_id or acct.node_id is None:
                continue
            if acct.node_id in self.genesis.peers.nodes:
                peers.append(PeerEntry(account_id=acct.account_id, node_id=acct.node_id))
        return PeersResponse(account_id=self.account_id, peers=peers)

    def _empty_standby_read(self) -> bool:
        """True when this runtime is still unbound and its account is not on the ledger.

        ``_standby`` is recorded from the genesis runtime owner at startup and cleared
        by ``bind_runtime`` after a finalized rebind. The configured account must also
        be absent from genesis, so a real owner is never answered with an empty list.
        """
        return self._standby and self.account_id not in self.genesis.accounts

    def bind_runtime(self, account_id: str) -> None:
        """Leave standby once a finalized rebind binds this runtime to a genesis owner.

        Later balance and health reads follow the ledger for ``account_id``.
        A runtime that is already bound, or a name that is not in genesis, is unchanged.
        """
        if not self._standby or account_id not in self.genesis.accounts:
            return
        previous = self.account_id
        # Never promote the standby principal's memory into the new owner.
        imported = SpineStore(self.config.data_dir / "imported-spine.sqlite", tenant=account_id)
        self.memory.spine.close()
        self.memory = MemoryManager(self, imported)
        self.account_id = account_id
        self._standby = False
        self._app_tokens = {
            token: (
                auth.model_copy(update={"account_id": account_id})
                if auth.account_id == previous
                else auth
            )
            for token, auth in self._app_tokens.items()
        }

    def get_balances(self, caller: CallerAuth) -> BalancesResponse:
        del caller
        # Ruling 22: a standby runtime has no ledger account. An empty list is that
        # state. Ruling 21: any other ledger failure, including on a bound runtime,
        # is still VERIFICATION_UNAVAILABLE. Do not synthesize a zero row.
        if self._empty_standby_read():
            return BalancesResponse(
                account_id=self.account_id,
                watermark=str(self.status.current_watermark()),
                balances=[],
            )
        self.status.sync_holds_and_clock()
        ledger_epoch = self.status.current_ledger_epoch(allow_cached=True)
        try:
            acct_resp = self.ledger.get_ledger_account(self.account_id)
            rows = format_account_balances(self.account_id, acct_resp.accounts, ledger_epoch)
        except Exception as exc:
            raise ApiProblemError.from_api_error(
                ApiErrorCode.VERIFICATION_UNAVAILABLE,
                f"ledger balances unavailable: {exc}",
            ) from exc
        return BalancesResponse(
            account_id=self.account_id,
            watermark=str(self.status.current_watermark()),
            balances=[BalanceEntry.model_validate(r) for r in rows],
        )

    def list_holds(self, caller: CallerAuth) -> HoldsResponse:
        del caller
        observed = self.status.sync_holds_and_clock()
        known = self.store.list_known_holds()
        entries: list[HoldEntry] = []
        for row in known:
            frozen_slices: list[FrozenSliceView] = []
            try:
                # Ruling 21: a failed read is never a default. Omit the row until the ledger reports it.
                lh = observed.get(row["hold_id"]) or self.ledger.get_ledger_hold(row["hold_id"])
                if lh.hold_id != row["hold_id"] or lh.term_cid != row["term_cid"]:
                    continue
                state = lh.state
                live_amount = lh.live_amount
                frozen_slices = [
                    FrozenSliceView(
                        slice_id=s.slice_id,
                        hold_id=s.hold_id,
                        asset_id=s.asset_id,
                        amount=s.amount,
                        amount_display=display_amount(s.amount, s.asset_id),
                    )
                    for s in lh.frozen_slices
                ]
                open_claims = [
                    HoldOpenClaimView(
                        account_ref=claim.account_ref,
                        amount=claim.amount,
                        amount_display=display_amount(claim.amount, lh.asset_id),
                        secured_amount=claim.secured_amount,
                        secured_amount_display=display_amount(claim.secured_amount, lh.asset_id),
                    )
                    for claim in lh.open_claims
                ]
            except Exception:
                continue
            asset_id = row["asset_id"]
            entries.append(
                HoldEntry(
                    hold_id=row["hold_id"],
                    term_cid=row["term_cid"],
                    asset_id=asset_id,
                    exponent=int(row["exponent"]),
                    principal_amount=row["principal_amount"],
                    principal_amount_display=display_amount(row["principal_amount"], asset_id),
                    carry_amount=row["carry_amount"],
                    carry_amount_display=display_amount(row["carry_amount"], asset_id),
                    locked_amount=row["locked_amount"],
                    locked_amount_display=display_amount(row["locked_amount"], asset_id),
                    live_amount=live_amount,
                    live_amount_display=display_amount(live_amount, asset_id),
                    state=state,
                    max_hold_epochs=row["max_hold_epochs"],
                    frozen_slices=frozen_slices,
                    open_claims=open_claims,
                )
            )
        return HoldsResponse(
            account_id=self.account_id,
            watermark=str(self.status.current_watermark()),
            holds=entries,
        )

    # -- Local Agent API delegations ------------------------------------------

    def request_mandate(
        self,
        caller: CallerAuth,
        body: MandateRequestInput,
        *,
        idempotency_key: str,
    ) -> MandateRequestResponse:
        return self.approvals.request_mandate(caller, body, idempotency_key=idempotency_key)

    def register_app_schema(
        self,
        caller: CallerAuth,
        body: AppSchemaRegisterRequest,
        *,
        idempotency_key: str,
    ) -> AppSchemaRegisterResponse:
        return self.gate_runner.register_app_schema(caller, body, idempotency_key=idempotency_key)

    def submit_terms_draft(
        self,
        caller: CallerAuth,
        body: TermsDraftRequest,
        *,
        idempotency_key: str,
    ) -> PinnedTermsResponse:
        return self.gate_runner.submit_terms_draft(caller, body, idempotency_key=idempotency_key)

    def get_terms(self, caller: CallerAuth, term_cid: str) -> PinnedTermsResponse:
        return self.gate_runner.get_terms(caller, term_cid)

    def submit_draft(
        self,
        caller: CallerAuth,
        body: DraftIntentRequest,
        *,
        idempotency_key: str,
    ) -> DraftDecisionResponse:
        return self.gate_runner.submit_draft(caller, body, idempotency_key=idempotency_key)

    def record_untyped_draft(
        self,
        caller: CallerAuth,
        raw_draft: dict[str, Any],
        *,
        idempotency_key: str,
    ) -> DraftDecisionResponse:
        return self.gate_runner.record_untyped_draft(caller, raw_draft, idempotency_key=idempotency_key)

    def list_operations(
        self,
        caller: CallerAuth,
        *,
        stage: Stage | None = None,
        limit: int = 50,
    ) -> OperationsListResponse:
        self.status.sync_holds_and_clock()
        return self.gate_runner.list_operations(caller, stage=stage, limit=limit)

    def get_operation(self, caller: CallerAuth, operation_id: str) -> OperationResponse:
        self.status.sync_holds_and_clock()
        return self.gate_runner.get_operation(caller, operation_id)

    def reconcile_operation(
        self,
        caller: CallerAuth,
        operation_id: str,
        body: ReconcileRequest,
        *,
        idempotency_key: str,
    ) -> OperationResponse:
        return self.gate_runner.reconcile_operation(
            caller, operation_id, body, idempotency_key=idempotency_key
        )

    def redeliver_operation(
        self,
        caller: CallerAuth,
        operation_id: str,
        body: RedeliverRequest,
        *,
        idempotency_key: str,
    ) -> OperationResponse:
        return self.gate_runner.redeliver_operation(
            caller, operation_id, body, idempotency_key=idempotency_key
        )

    def get_approval(self, caller: CallerAuth, approval_request_digest: str) -> ApprovalHandoff:
        del caller
        return self.approvals.get_approval_handoff(approval_request_digest)

    def get_events(
        self,
        caller: CallerAuth,
        *,
        cursor: str | None = None,
        wait_ms: int = 0,
        limit: int = 50,
        kinds: Sequence[EventKindName] | None = None,
    ) -> EventFeedResponse:
        del caller
        self.status.sync_holds_and_clock()
        after_seq = 0
        if cursor:
            try:
                after_seq = int(cursor)
            except ValueError as exc:
                raise ApiProblemError.from_api_error(
                    ApiErrorCode.SCHEMA_INVALID,
                    f"cursor must be an integer sequence, got {cursor!r}",
                ) from exc

        items, last_seq, has_more = self.store.list_events(
            after_seq=after_seq, limit=limit, kinds=kinds
        )
        if not items and wait_ms > 0:
            timeout_s = min(wait_ms, 30000) / 1000.0
            with self._event_cond:
                self._event_cond.wait(timeout=timeout_s)
            items, last_seq, has_more = self.store.list_events(
                after_seq=after_seq, limit=limit, kinds=kinds
            )

        return EventFeedResponse(
            events=[AgentEvent.model_validate(item) for item in items],
            next_cursor=str(last_seq),
            has_more=has_more,
        )

    async def get_events_async(
        self,
        caller: CallerAuth,
        *,
        cursor: str | None = None,
        wait_ms: int = 0,
        limit: int = 50,
        kinds: Sequence[EventKindName] | None = None,
    ) -> EventFeedResponse:
        """Non-blocking async long-poll event feed for HTTP handlers (Finding #12)."""
        del caller
        self.status.sync_holds_and_clock()
        after_seq = 0
        if cursor:
            try:
                after_seq = int(cursor)
            except ValueError as exc:
                raise ApiProblemError.from_api_error(
                    ApiErrorCode.SCHEMA_INVALID,
                    f"cursor must be an integer sequence, got {cursor!r}",
                ) from exc

        items, last_seq, has_more = self.store.list_events(
            after_seq=after_seq, limit=limit, kinds=kinds
        )
        if not items and wait_ms > 0:
            timeout_s = min(wait_ms, 30000) / 1000.0
            loop = asyncio.get_running_loop()
            ev = asyncio.Event()
            entry = (loop, ev)
            with self._waiter_lock:
                self._event_waiters.append(entry)
            try:
                # Re-check after registering waiter to eliminate lost-wakeup race.
                items, last_seq, has_more = self.store.list_events(
                    after_seq=after_seq, limit=limit, kinds=kinds
                )
                if not items:
                    try:
                        await asyncio.wait_for(ev.wait(), timeout=timeout_s)
                    except TimeoutError:
                        pass
                    items, last_seq, has_more = self.store.list_events(
                        after_seq=after_seq, limit=limit, kinds=kinds
                    )
            finally:
                with self._waiter_lock:
                    if entry in self._event_waiters:
                        self._event_waiters.remove(entry)

        return EventFeedResponse(
            events=[AgentEvent.model_validate(item) for item in items],
            next_cursor=str(last_seq),
            has_more=has_more,
        )

    def ingest_episode(
        self,
        caller: CallerAuth,
        body: EpisodeIngestRequest,
        *,
        idempotency_key: str,
    ) -> EpisodeIngestResponse:
        return self.memory.ingest_episode(caller, body, idempotency_key=idempotency_key)

    def request_promotion(
        self,
        caller: CallerAuth,
        body: PromotionProposalRequest,
        *,
        idempotency_key: str,
    ) -> PromotionProposalResponse:
        return self.memory.request_promotion(caller, body, idempotency_key=idempotency_key)

    def get_promotion_proposal(
        self,
        caller: CallerAuth,
        proposal_id: str,
    ) -> PromotionProposalResponse:
        del caller
        return self.memory.get_promotion_proposal(proposal_id)

    def query_spine(
        self,
        caller: CallerAuth,
        *,
        spine_class: SpineClassName | None = None,
        object_id: str | None = None,
        status: SpineStatusName | None = None,
        as_of_valid: str | None = None,
        as_of_observed: str | None = None,
        as_of_recorded: str | None = None,
        limit: int = 50,
    ) -> SpineQueryResponse:
        del caller, as_of_valid, as_of_observed
        return self.memory.query_spine(
            spine_class=spine_class,
            object_id=object_id,
            status=status,
            as_of_recorded=as_of_recorded,
            limit=limit,
        )

    def get_spine_revision(
        self,
        caller: CallerAuth,
        revision_digest: str,
    ) -> SpineRevisionView:
        del caller
        return self.memory.get_spine_revision(revision_digest)

    def submit_bom_draft(
        self,
        caller: CallerAuth,
        body: BomDraftRequest,
        *,
        idempotency_key: str,
    ) -> BomResponse:
        return self.memory.submit_bom_draft(caller, body, idempotency_key=idempotency_key)

    def get_bom(self, caller: CallerAuth, bom_revision_digest: str) -> BomResponse:
        del caller
        return self.memory.get_bom(bom_revision_digest)

    def create_sealed(
        self,
        caller: CallerAuth,
        body: SealedCreateRequest,
        *,
        idempotency_key: str,
    ) -> SealedCreateResponse:
        return self.sealed.create_sealed(caller, body, idempotency_key=idempotency_key)

    def open_sealed(
        self,
        caller: CallerAuth,
        sealed_id: str,
        body: SealedOpenRequest,
        *,
        idempotency_key: str,
    ) -> SealedOpenResponse:
        return self.sealed.open_sealed(caller, sealed_id, body, idempotency_key=idempotency_key)

    def request_bundle_export(
        self,
        caller: CallerAuth,
        body: BundleExportRequest,
        *,
        idempotency_key: str,
    ) -> BundleResponse:
        body_id = digest_text(digest(tag_for("bundle.manifest"), dumps(body.model_dump(mode="json"))))
        cached = self.check_idempotency("bundle_export", idempotency_key, body_id)
        if cached is not None:
            return BundleResponse.model_validate(cached)
        response = transfer.prepare(self, caller, body)
        self.store.save_idempotency(
            "bundle_export", idempotency_key, body_id, 200, response.model_dump(mode="json")
        )
        return response

    def request_bundle_import(
        self,
        caller: CallerAuth,
        body: BundleImportRequest,
        *,
        idempotency_key: str,
    ) -> BundleResponse:
        body_id = digest_text(digest(tag_for("bundle.manifest"), dumps(body.model_dump(mode="json"))))
        cached = self.check_idempotency("bundle_import", idempotency_key, body_id)
        if cached is not None:
            return BundleResponse.model_validate(cached)
        response = transfer.receive(self, body)
        self.store.save_idempotency(
            "bundle_import", idempotency_key, body_id, 200, response.model_dump(mode="json")
        )
        return response

    def list_bundle_imports(
        self,
        caller: CallerAuth,
        *,
        limit: int = 50,
    ) -> BundleImportsListResponse:
        del caller
        rows = self.store.list_bundles(direction="IMPORT", limit=limit)
        items = [
            BundleResponse(
                bundle_id=row["bundle_id"],
                direction=row["direction"],
                status=row["status"],
                approval=(
                    self.approvals.get_approval_handoff(row["approval_request_digest"])
                    if row["approval_request_digest"]
                    else None
                ),
                bundle_b64=row["bundle_b64"],
                import_report=transfer.public_report(row["import_report"], row["verify2_report"]),
                reason_codes=[ReasonCode(c) for c in row["reason_codes"]],
            )
            for row in rows
        ]
        return BundleImportsListResponse(imports=items)

    def get_bundle(self, caller: CallerAuth, bundle_id: str) -> BundleResponse:
        del caller
        row = self.store.get_bundle(bundle_id)
        if row is None:
            raise ApiProblemError.not_found(f"bundle {bundle_id} not found")
        if row["direction"] == "EXPORT" and row["status"] == "NEEDS_APPROVAL":
            transfer.finish(self, row)
        if row["direction"] == "EXPORT" and row["status"] == "READY":
            self.export_delivered.set()
        return BundleResponse(
            bundle_id=row["bundle_id"],
            direction=row["direction"],
            status=row["status"],
            approval=(
                self.approvals.get_approval_handoff(row["approval_request_digest"])
                if row["approval_request_digest"]
                else None
            ),
            bundle_b64=row["bundle_b64"],
            import_report=transfer.public_report(row["import_report"], row["verify2_report"]),
            reason_codes=[ReasonCode(c) for c in row["reason_codes"]],
        )

    def _resolve_pinned_module_fee(
        self,
        *,
        royalty_policy_digest: str,
        bom_revision_digest: str,
        policy_row: Mapping[str, Any],
    ) -> int | None:
        """Resolve the pinned module fee for ``royalty_policy_digest`` without inventing numbers."""
        for pt in self.store.list_pinned_terms():
            terms = pt.get("terms") or {}
            for dep in terms.get("rights_dependencies") or ():
                if str(dep.get("royalty_policy_digest")) == royalty_policy_digest:
                    return parse_amount(str(dep["fee"]))
        for rev in self.memory.spine.revisions(spine_class=MemoryClass.PROCEDURES):
            payload = rev.payload
            bom = payload.get("bom") if isinstance(payload, Mapping) else None
            content = payload.get("content") if isinstance(payload, Mapping) else None
            if (
                isinstance(content, Mapping)
                and content.get("fee_amount") is not None
                and isinstance(bom, Mapping)
                and (
                    str(bom.get("bom_id", "")) == bom_revision_digest
                    or payload.get("bom_revision_digest") == bom_revision_digest
                    or self.store.get_bom(bom_revision_digest) is not None
                )
            ):
                return parse_amount(str(content["fee_amount"]))
        for acc in self.genesis.initial_acceptances:
            ref = acc.royalty_policy_ref
            if (
                ref.get("fee_amount") is not None
                and (
                    acc.acceptance_digest == royalty_policy_digest
                    or ref.get("royalty_policy_digest") == royalty_policy_digest
                    or (
                        ref.get("pool_account_id") == policy_row.get("pool_account_id")
                        and len(ref.get("fee_split") or ()) == len(policy_row.get("fee_split") or ())
                    )
                )
            ):
                return parse_amount(str(ref["fee_amount"]))
        raw_fee = policy_row.get("fee_amount") or policy_row.get("module_fee")
        if raw_fee is not None:
            return parse_amount(str(raw_fee))
        return None

    def get_royalty_policy(
        self,
        caller: CallerAuth,
        royalty_policy_digest: str,
    ) -> RoyaltyPolicyResponse:
        """Resolve a policy by its digest or preview an accepted genesis procedure's schedule."""
        del caller
        row = self.store.get_royalty_policy(royalty_policy_digest)
        if row is None:
            publication = lookup_publication(self.genesis, royalty_policy_digest)
            if publication is None:
                raise ApiProblemError.not_found(f"royalty policy {royalty_policy_digest} not found")
            royalty_policy_digest = publication.policy_digest
            row = dict(publication.policy, royalty_policy_digest=royalty_policy_digest)
        asset_id = str(row["asset_id"])
        fee_split_raw = list(row["fee_split"])
        pool_split_raw = list(row["pool_split"])
        module_fee = self._resolve_pinned_module_fee(
            royalty_policy_digest=royalty_policy_digest,
            bom_revision_digest=str(row["bom_revision_digest"]),
            policy_row=row,
        )
        fee_shares: tuple[int, ...] | None = None
        pool_shares: tuple[int, ...] | None = None
        if module_fee is not None:
            fee_weights = tuple(
                PolicyWeight(str(item["payee_account_id"]), int(item["basis_points"]))
                for item in fee_split_raw
            )
            fee_shares = largest_remainder(module_fee, fee_weights)
            pool_total = 0
            for item, share in zip(fee_split_raw, fee_shares, strict=True):
                if str(item["payee_account_id"]) == str(row["pool_account_id"]):
                    pool_total = share
                    break
            pool_weights = tuple(
                PolicyWeight(str(item["payee_account_id"]), int(item["basis_points"]))
                for item in pool_split_raw
            )
            pool_shares = largest_remainder(pool_total, pool_weights)

        fee_split = [
            RoyaltySplitWeight(
                payee_account_id=str(item["payee_account_id"]),
                basis_points=str(item["basis_points"]),
                role_label=item.get("role_label"),
                per_use_amount=None if fee_shares is None else str(fee_shares[idx]),
                per_use_amount_display=(
                    None if fee_shares is None else display_amount(fee_shares[idx], asset_id)
                ),
            )
            for idx, item in enumerate(fee_split_raw)
        ]
        pool_split = [
            RoyaltySplitWeight(
                payee_account_id=str(item["payee_account_id"]),
                basis_points=str(item["basis_points"]),
                role_label=item.get("role_label"),
                per_use_amount=None if pool_shares is None else str(pool_shares[idx]),
                per_use_amount_display=(
                    None if pool_shares is None else display_amount(pool_shares[idx], asset_id)
                ),
            )
            for idx, item in enumerate(pool_split_raw)
        ]
        return RoyaltyPolicyResponse(
            royalty_policy_digest=str(row["royalty_policy_digest"]),
            bom_revision_digest=str(row["bom_revision_digest"]),
            license_digest=str(row["license_digest"]),
            asset_id=asset_id,
            exponent=int(row["exponent"]),
            fee_split=fee_split,
            pool_account_id=str(row["pool_account_id"]),
            pool_split=pool_split,
            cascade="NONE",
        )

    def _sync_allocations(self, checkpoint: int) -> None:
        """Fetch only settled allocations for this node's own signed receipts."""
        known = {row.get("use_receipt_digest") for row in self.store.list_royalty_allocations()}
        for op in self.store.list_operations(limit=1000):
            envelope = op.get("dispatched_envelope") or {}
            if op["stage"] != Stage.CONFIRMED.value or envelope.get("type") != "rights.use_receipt":
                continue
            receipt = envelope["payload"]
            use_id = record_id("rights.use_receipt", receipt)
            if use_id in known:
                continue
            try:
                result = self.ledger.get_royalty_allocation(use_id)
            except (LedgerClientError, httpx.HTTPError, OSError):
                continue
            row = result.allocation
            if (
                row["use_receipt_digest"] != use_id
                or row["term_cid"] != op["term_cid"]
                or row["royalty_policy_digest"] != receipt["royalty_policy_digest"]
                or row["bom_revision_digest"] != receipt["bom_revision_digest"]
                or row["utilization_event_digest"] != receipt["utilization_event_digest"]
                or record_id("royalty.allocation", row) != result.allocation_digest
                or not row["finalized"]
                or parse_index(row["checkpoint_seq"]) > checkpoint
            ):
                continue
            self.store.save_royalty_allocation(
                allocation_digest=result.allocation_digest,
                allocation=dict(row, allocation_digest=result.allocation_digest),
                epoch=self.status.current_ledger_epoch(allow_cached=True),
            )

    def get_earnings(self, caller: CallerAuth) -> EarningsResponse:
        """Sum per-payee credits across ledger-final settled allocations at the current watermark."""
        del caller
        self.status.sync_holds_and_clock()
        verified_cp_seq = self.status._cached_checkpoint_seq
        try:
            latest_cp = self.status.verify_latest_checkpoint()
            if latest_cp is not None:
                verified_cp_seq = parse_index(str(latest_cp.body["sequence"]))
        except StatusUnavailableError:
            pass

        totals: dict[tuple[str, str | None], int] = {}
        order: list[tuple[str, str | None]] = []
        asset_id = FIXTURE_ASSET_ID
        exponent = FIXTURE_ASSET_EXPONENT
        commons_demurrage_total = 0
        allocation_digests: list[str] = []
        self._sync_allocations(verified_cp_seq)

        for row in self.store.list_royalty_allocations():
            if row.get("finalized") is not True:
                continue
            cp_raw = row.get("checkpoint_seq")
            if cp_raw is not None and parse_index(str(cp_raw)) > verified_cp_seq:
                continue
            if row.get("allocation_digest"):
                allocation_digests.append(str(row["allocation_digest"]))
            asset_id = str(row.get("asset_id") or asset_id)
            exponent = int(row.get("exponent", exponent))
            legs = list(row.get("legs") or ())
            legs_sum = 0
            has_demurrage_leg = False
            for leg in legs:
                payee_id = str(leg["payee_account_id"])
                role_label = leg.get("role_label")
                amt = parse_amount(str(leg["amount"]))
                legs_sum += amt
                if payee_id == "commons:decay" or role_label == "poc:commons_demurrage":
                    has_demurrage_leg = True
                key = (payee_id, role_label)
                if key not in totals:
                    order.append(key)
                    totals[key] = 0
                totals[key] += amt
            if not has_demurrage_leg:
                explicit_dem = row.get("commons_demurrage")
                if explicit_dem is not None:
                    commons_demurrage_total += parse_amount(str(explicit_dem))
                else:
                    gross = parse_amount(str(row["gross_amount"]))
                    if gross > legs_sum:
                        commons_demurrage_total += gross - legs_sum

        payees = [
            EarningsPayeeTotal(
                payee_account_id=payee_id,
                role_label=role_label,
                amount=str(totals[(payee_id, role_label)]),
                amount_display=display_amount(totals[(payee_id, role_label)], asset_id),
            )
            for payee_id, role_label in order
        ]
        commons_dem_str = str(commons_demurrage_total) if commons_demurrage_total > 0 else None
        commons_dem_disp = (
            display_amount(commons_demurrage_total, asset_id) if commons_demurrage_total > 0 else None
        )
        return EarningsResponse(
            account_id=self.account_id,
            watermark=str(self.status.current_watermark()),
            asset_id=asset_id,
            exponent=exponent,
            payees=payees,
            allocation_digests=allocation_digests,
            commons_demurrage=commons_dem_str,
            commons_demurrage_display=commons_dem_disp,
        )

    def get_allocation(
        self,
        caller: CallerAuth,
        allocation_digest: str,
    ) -> AllocationResponse:
        del caller
        row = self.store.get_royalty_allocation(allocation_digest)
        if row is None:
            raise ApiProblemError.not_found(f"allocation {allocation_digest} not found")
        asset_id = str(row["asset_id"])
        legs = [
            AllocationLeg(
                payee_account_id=leg["payee_account_id"],
                amount=leg["amount"],
                amount_display=display_amount(leg["amount"], asset_id),
                basis_points=leg.get("basis_points"),
                role_label=leg.get("role_label"),
            )
            for leg in row["legs"]
        ]
        return AllocationResponse(
            allocation_digest=row["allocation_digest"],
            royalty_policy_digest=row["royalty_policy_digest"],
            bom_revision_digest=row["bom_revision_digest"],
            use_receipt_digest=row.get("use_receipt_digest"),
            utilization_event_digest=row.get("utilization_event_digest"),
            term_cid=row.get("term_cid"),
            checkpoint_seq=row.get("checkpoint_seq"),
            asset_id=asset_id,
            exponent=int(row["exponent"]),
            gross_amount=row["gross_amount"],
            gross_amount_display=display_amount(row["gross_amount"], asset_id),
            legs=legs,
            finalized=True,
        )

    # -- Border methods -------------------------------------------------------

    def get_border_healthz(self) -> BorderHealthResponse:
        degraded = self.status.is_follower_paused
        try:
            status = self.status.get_account_status(self.account_id, respect_pause=True)
            policy_epoch = str(status.policy_state["policy_epoch"])
        except StatusUnavailableError:
            degraded = True
            policy_epoch = self.store.get_meta("policy_epoch", "1") or "1"
        return BorderHealthResponse(
            status="degraded" if degraded else "ok",
            node_id=self.node_id,
            account_id=self.account_id,
            policy_epoch=policy_epoch,
            watermark=str(self.status.current_watermark()),
        )

    def get_border_manifest(self) -> BorderManifestResponse:
        rt = self.genesis.runtime(self.config.runtime_id)
        acct = self.genesis.accounts.get(self.account_id)
        policy_epoch = self.store.get_meta("policy_epoch", "1") or "1"
        kset_commit = (
            acct.keyset_commitment
            if acct is not None and acct.keyset_commitment is not None
            else digest_text(digest(tag_for("keyset"), dumps({"node": self.node_id})))
        )
        return BorderManifestResponse(
            node_id=self.node_id,
            account_id=self.account_id,
            policy_epoch=policy_epoch,
            profiles=["route", "commerce", "rights", "dispute", "client"],
            delegate_key_id=rt.delegate_key.key_id,
            adjudicator_key_id=rt.adjudicator_key.key_id,
            kem_key_id=rt.kem_key.key_id,
            keyset_commitment=kset_commit,
        )

    def handle_border_envelope(
        self,
        channel: str,
        envelope: dict[str, Any],
    ) -> BorderEnvelopeResponse:
        return self.border.handle_envelope(channel, envelope)

    def get_border_operation(self, operation_id: str) -> BorderOperationStatusResponse:
        return self.border.get_border_operation(operation_id)

    def get_border_notifications(
        self,
        *,
        cursor: str | None = None,
        wait_ms: int = 0,
        limit: int = 50,
    ) -> BorderNotificationsResponse:
        return self.border.get_border_notifications(cursor=cursor, wait_ms=wait_ms, limit=limit)

    # -- Owner approval surface -----------------------------------------------

    def list_approval_requests(
        self,
        *,
        status: ApprovalStatusName | None = None,
    ) -> ApprovalRequestsListResponse:
        return self.approvals.list_approval_requests(status=status)

    def get_approval_request_card(self, approval_request_digest: str) -> ApprovalRequestCardResponse:
        return self.approvals.get_approval_request_card(approval_request_digest)

    def submit_owner_approval(
        self,
        body: OwnerApprovalSubmission,
        *,
        idempotency_key: str,
    ) -> OwnerApprovalAck:
        return self.approvals.submit_owner_approval(body, idempotency_key=idempotency_key)

    # -- Read-only inspection surface (NEVER mutates store, spine, or signer) -

    def get_inspect_flow(self, *, limit: int = 50) -> InspectFlowResponse:
        rows = self.store.list_flow_log(limit=limit)
        entries = [
            InspectFlowEntry(
                operation_id=r["operation_id"],
                proposal_id=r["proposal_id"],
                action_kind=ActionKind(r["action_kind"]),
                decision=Decision(r["decision"]),
                sub_state=r["sub_state"],
                reason_codes=[ReasonCode(c) for c in r["reason_codes"]],
                stage=Stage(r["stage"]),
                action_intent_digest=r["action_intent_digest"],
                term_cid=r["term_cid"],
                signer_invoked=bool(r["signer_invoked"]),
                recorded_epoch=str(r["recorded_epoch"]),
            )
            for r in rows
        ]
        wm = self.store.get_meta("paused_observed_epoch") or str(self.memory.spine.position)
        return InspectFlowResponse(
            node_id=self.node_id,
            account_id=self.account_id,
            watermark=wm,
            signer_accept_count=str(self.signer_accept_count),
            signer_refuse_count=str(self.signer_refuse_count),
            entries=entries,
        )

    def get_inspect_spine(
        self,
        *,
        spine_class: SpineClassName | None = None,
        limit: int = 100,
    ) -> InspectSpineResponse:
        return self.memory.get_inspect_spine(spine_class=spine_class, limit=limit)

    def get_inspect_effects(self) -> InspectEffectsResponse:
        policy_epoch = self.store.get_meta("policy_epoch", "1") or "1"
        wm = self.store.get_meta("paused_observed_epoch") or str(self.memory.spine.position)
        holds = self.store.list_known_holds()
        ops = self.store.list_operations(limit=200)
        pending_ids = [
            op["operation_id"]
            for op in ops
            if op["stage"] in {Stage.DRAFT.value, Stage.ELIGIBLE.value, Stage.RESERVED.value, Stage.DISPATCHED.value}
        ]
        unknown_ids = [op["operation_id"] for op in ops if op["stage"] == Stage.UNKNOWN.value]
        summary = validate(
            "active_state.summary",
            {
                "schema": "wwaa-poc/active_state.summary/1",
                "balances": [],
                "holds": [
                    {
                        "hold_id": h["hold_id"],
                        "asset_id": h["asset_id"],
                        "exponent": int(h["exponent"]),
                        "amount": h["locked_amount"],
                        "state": h["state"],
                    }
                    for h in holds
                ],
                "frozen_slices": [],
                "liabilities": [],
                "pending_operation_ids": pending_ids,
                "unknown_operation_ids": unknown_ids,
                "watermark": wm,
            },
        )
        mandates = self.store.list_mandates(active_only=True)
        return InspectEffectsResponse(
            node_id=self.node_id,
            account_id=self.account_id,
            policy_epoch=policy_epoch,
            watermark=wm,
            summary=summary,
            writer_fence=self.store.get_meta("writer_fence"),
            active_mandate_digests=[m["mandate_digest"] for m in mandates],
        )

    def get_inspect_hooks(self) -> InspectHooksResponse:
        entries = [
            DemoHookLogEntry(
                seq=r["seq"],
                hook_kind=r["hook_kind"],
                active=bool(r["active"]),
                reason=r["reason"],
                recorded_epoch=r["recorded_epoch"],
            )
            for r in self.store.list_hook_log()
        ]
        return InspectHooksResponse(
            node_id=self.node_id,
            hooks_enabled=self.config.demo_hooks_enabled,
            events=entries,
        )

    def get_inspect_import(self, bundle_id: str) -> InspectImportResponse:
        row = self.store.get_bundle(bundle_id)
        if row is None:
            raise ServiceProblemError.not_found(f"bundle {bundle_id} not found")
        node_rep = row["import_report"] or {}
        v2_rep = row["verify2_report"]
        return InspectImportResponse(
            bundle_id=row["bundle_id"],
            status=row["status"],
            reports_equal=v2_rep is not None and node_rep == v2_rep,
            node_report=node_rep,
            verify2_report=v2_rep,
        )

    # -- Governed demo hooks --------------------------------------------------

    def trigger_node_fault(
        self,
        body: NodeFaultRequest,
        *,
        idempotency_key: str,
    ) -> NodeFaultResponse:
        # Ruling 17 (CR-0S-NODE-01): unknown fault identifiers answer HTTP 404 NOT_FOUND without mutating state.
        if body.fault not in KNOWN_NODE_FAULTS:
            raise ServiceProblemError.not_found(f"unknown demo fault {body.fault!r}")

        body_digest = digest_text(digest(tag_for("app_schema"), dumps(body.model_dump(mode="json"))))
        cached = self.check_service_idempotency("node_fault", idempotency_key, body_digest)
        if cached is not None:
            return NodeFaultResponse.model_validate(cached)

        epoch = self.status.current_ledger_epoch(allow_cached=True)
        if body.fault == "drop_ack_once":
            self.store.set_meta("drop_ack_once", "1" if body.active else "0")
        elif body.fault == "pause_status_follower":
            self.status.set_follower_paused(body.active)

        logged = self.store.append_hook_log(
            hook_kind=body.fault,
            active=body.active,
            reason=body.reason,
            epoch=epoch,
        )
        resp = NodeFaultResponse(
            recorded_seq=logged["seq"],
            node_id=self.node_id,
            fault=body.fault,
            active=body.active,
            recorded_epoch=format_index(epoch),
        )
        self.store.save_idempotency(
            "node_fault", idempotency_key, body_digest, 200, resp.model_dump(mode="json")
        )
        return resp

    def get_hooks_log(self) -> HooksLogResponse:
        entries = [
            RecordedHookEntry(
                seq=r["seq"],
                hook_kind=r["hook_kind"],
                active=bool(r["active"]),
                hours=None,
                reason=r["reason"],
                recorded_epoch=r["recorded_epoch"],
            )
            for r in self.store.list_hook_log()
        ]
        return HooksLogResponse(service_id=self.node_id, entries=entries)


__all__ = ["AgentNodeEngine"]

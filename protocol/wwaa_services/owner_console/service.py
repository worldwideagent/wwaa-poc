"""Owner console orchestration service: node fetch, cold signing, delivery, and audit.

Coordinates:
- Reading pending approval requests from the owner's agent node over ``mesh``
  via ``wwaa_services.agent_node.mesh_contract.OwnerClient``.
- Reading the logical ledger clock and attested account policy state via
  ``wwaa_services.ledger_node.contract.SequencerClient`` (or an injected
  provider in tests), failing closed whenever status is missing or stale.
- Requesting SLH-DSA-SHAKE-128s cold-root signatures over ``cold.sock`` via
  ``wwaa_services.cold_device.client.ColdDeviceClient``.
- Verifying returned cold-root signatures with ``wwaa_core.crypto_pq.public``
  before delivery (this service holds no key and never imports
  ``wwaa_core.crypto_pq.secret``).
- Delivering signed results back to the owner's node (and, when configured,
  policy updates to the ledger sequencer) and recording every outcome in the
  append-only local ``OutcomeAuditLog``.

Signed deliveries (``POST /owner/v1/approvals`` and policy-update submission)
use ``signed_delivery_timeout``. The node answers only after ledger finality,
which is longer than the read timeout. A delivery timeout is recorded as
``UNCONFIRMED``: the cold device has signed, and the node has not confirmed.
"""

from __future__ import annotations

import logging
import secrets
import threading
import time
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Any

import httpx
from wwaa_core.canonical import dumps, format_display, format_index, parse_index
from wwaa_core.crypto_pq import SIG_SUITES, SUITE_SLH_DSA_128S
from wwaa_core.crypto_pq.public import verify as pq_verify
from wwaa_core.dst import digest_text
from wwaa_core.errors import ReasonCode, Stage
from wwaa_core.mandates import build_mandate_signed_context, key_id_for_record, make_key_record
from wwaa_core.types import record_digest, validate
from wwaa_core.types.signing import SignerOp

from wwaa_services.agent_node.api_contract import PROBLEM_MEDIA_TYPE
from wwaa_services.agent_node.border_contract import ServiceClientError, service_error_from_response
from wwaa_services.agent_node.mesh_contract import (
    ApprovalRequestCardResponse,
    ApprovalRequestsListResponse,
    OpenAmountSummary,
    OwnerApprovalAck,
    OwnerApprovalSubmission,
    OwnerClient,
)
from wwaa_services.cold_device.client import (
    ColdCallResult,
    ColdDeviceClient,
    ColdDeviceClientError,
    build_approval_binding,
)
from wwaa_services.ledger_node.contract import (
    AccountStatusResponse,
    LedgerClientError,
    PolicyUpdateRequest,
    SequencerClient,
)
from wwaa_services.owner_console.audit import OutcomeAuditLog, OutcomeEntry
from wwaa_services.owner_console.cards import (
    CLOCK_UNAVAILABLE,
    CardVerificationError,
    VerifiedApprovalCard,
    verify_and_build_card,
)
from wwaa_services.owner_console.config import OwnerConsoleConfig
from wwaa_services.owner_console.directory import GenesisDirectory
from wwaa_services.owner_console.security import ConsoleProblemError

DEFAULT_EXECUTION_DOMAIN_DIGEST = "s512:" + ("00" * 64)

# Inbox discovery budget. Fetching the pending-approval list is a read, not a
# ledger finality wait. One node that accepts and then stalls, or that trickles a
# body slower than ``http_timeout``, must not hold the sweep: httpx resets its
# read timeout on every chunk, so a call still reading at the deadline is closed.
DISCOVERY_SWEEP_DEADLINE_SECONDS = 3.0
DISCOVERY_CALL_TIMEOUT_SECONDS = 2.0
# One node's pending list is an untrusted hint. Taking every summary would
# turn one inbox render into that many card fetches, here and on the nodes.
MAX_DISCOVERY_SUMMARIES_PER_NODE = 32

logger = logging.getLogger(__name__)


@dataclass(frozen=True, slots=True)
class AccountSigningContext:
    """Attested ledger epoch, policy epoch, keyset commitment, and keys for signing."""

    current_epoch: int
    policy_epoch: str
    keyset_commitment: str
    execution_domain_digest: str
    cold_root_key_id: str | None
    cold_root_public_key: bytes | None
    delegate_key_ids: tuple[str, ...]
    active_writer_fence: str | None = None


@dataclass(frozen=True, slots=True)
class ApprovalOutcomeResult:
    """Typed result rendered on the console result page after approve or decline."""

    approval_request_digest: str
    kind: str
    kind_title: str
    account_id: str
    node_id: str
    outcome: str
    canonical_payload_digest: str
    signed_record_type: str | None
    cold_root_key_id: str | None
    signature_suite: str | None
    signature_len: int | None
    cold_audit_seq: int | None
    cold_owner_sig_count: int | None
    cold_total_sig_count: int | None
    console_audit_seq: int
    node_ack_status: str
    node_verified_cold_key_id: str | None
    ledger_policy_status: str | None = None


@dataclass(frozen=True, slots=True)
class InboxItemView:
    """One verified pending approval request listed in an owner's inbox."""

    approval_request_digest: str
    kind: str
    kind_title: str
    account_id: str
    node_id: str
    status: str
    expires_at_epoch: str
    remaining_hours: int | None
    is_expired: bool


@dataclass(frozen=True, slots=True)
class OpenAmountView:
    """One amount that a node still holds for an operation without a final result.

    It is what the node says. Nothing signed covers it, so the page names the node.
    """

    account_id: str
    node_id: str
    operation_id: str
    action_kind: str
    amount_display: str
    since_epoch: str
    unanswered: bool
    approved_by_owner: bool


@dataclass(frozen=True, slots=True)
class InboxState:
    """One inbox render: verified rows, and the nodes that did not answer.

    ``unavailable`` is true when the page must not claim the empty state.
    Ruling 22 reserves that sentence for a node that answered with an empty list.
    ``open_amounts`` needs no ledger: an amount can be open because the ledger is gone.
    """

    items: list[InboxItemView]
    recent: list[OutcomeEntry]
    unreached_nodes: tuple[str, ...]
    unavailable: bool
    status_notice: str | None = None
    open_amounts: tuple[OpenAmountView, ...] = ()


@dataclass(frozen=True, slots=True)
class _DiscoverySweep:
    """Digests found in one inbox poll, and the nodes that did not answer in time."""

    digests: tuple[tuple[str, str], ...]
    unreached_nodes: tuple[str, ...]
    open_amounts: tuple[OpenAmountView, ...] = ()


@dataclass
class _InflightPoll:
    """One node's list call, running until it returns or the sweep closes it."""

    node_id: str
    abandoned: threading.Event = field(default_factory=threading.Event)
    summaries: tuple[Any, ...] | None = None
    open_amounts: tuple[OpenAmountSummary, ...] = ()
    unreached: bool = False
    error: BaseException | None = None
    thread: threading.Thread | None = None
    _mu: threading.Lock = field(default_factory=threading.Lock)
    _closer: Callable[[], None] | None = None

    def set_closer(self, closer: Callable[[], None]) -> None:
        with self._mu:
            self._closer = closer
            already_abandoned = self.abandoned.is_set()
        if already_abandoned:
            self._invoke_closer()

    def abort(self) -> None:
        """Stop waiting. Close a dedicated HTTP client if this call opened one."""
        self.abandoned.set()
        self._invoke_closer()

    def _invoke_closer(self) -> None:
        with self._mu:
            closer = self._closer
        if closer is None:
            return
        try:
            closer()
        except Exception:
            logger.debug("closing a discovery call after the sweep deadline failed", exc_info=True)


def build_signed_context(
    *,
    card: VerifiedApprovalCard,
    acct_ctx: AccountSigningContext,
) -> dict[str, Any]:
    """Construct the canonical 14-field ``signed.context`` for cold-root signing.

    Pinned by Ruling 14 ("Memory"): ``authority_id == card.account_id`` for
    every approval kind, ``audience == card.node_id`` for
    ``PROMOTION_APPROVAL`` / ``ACTION_APPROVAL``, ``audience == "ledger-sequencer"``
    for ``EPOCH_BUMP`` / ``CLIENT_REBIND``, and ``audience == mandate["audience"]``
    for ``MANDATE_ISSUE``.
    """
    nonce = secrets.token_hex(16)
    op_id = f"approval-{card.approval_request_digest[5:21]}"
    not_before = format_index(acct_ctx.current_epoch)
    expires_at = card.expires_at_epoch

    if card.signed_record_type == "auth.mandate":
        return build_mandate_signed_context(
            card.signed_record,
            execution_domain_digest=acct_ctx.execution_domain_digest,
            policy_epoch=acct_ctx.policy_epoch,
            authority_id=card.account_id,
            operation_id=op_id,
            nonce=nonce,
            not_before=not_before,
            expires_at=expires_at,
            keyset_commitment_digest=acct_ctx.keyset_commitment,
            writer_fence=acct_ctx.active_writer_fence,
        )

    if card.signed_record_type == "auth.policy_update":
        # The console refuses the card in the hour named by expires_at, and the node may then
        # prepare another key. A signature that is still under way must end before that hour.
        expires_at = format_index(parse_index(expires_at) - 1)

    payload_digest = digest_text(record_digest(card.signed_record_type, card.signed_record))
    writer_fence = (
        card.signed_record["writer_fence"]
        if card.signed_record_type == "client.rebind"
        else acct_ctx.active_writer_fence
    )
    audience = (
        "ledger-sequencer"
        if card.signed_record_type in {"auth.policy_update", "client.rebind"}
        else card.node_id
    )
    return validate(
        "signed.context",
        {
            "schema": "wwaa-poc/signed.context/1",
            "protocol_id": "wwaa-poc",
            "profile_version": "1",
            "suite_id": SUITE_SLH_DSA_128S,
            "execution_domain_digest": acct_ctx.execution_domain_digest,
            "account_id": card.account_id,
            "policy_epoch": acct_ctx.policy_epoch,
            "authority_id": card.account_id,
            "purpose": card.sign_purpose.value,
            "audience": audience,
            "operation_id": op_id,
            "nonce": nonce,
            "validity_and_fence": {
                "not_before": not_before,
                "expires_at": expires_at,
                "writer_fence": writer_fence,
            },
            "keyset_commitment": acct_ctx.keyset_commitment,
            "payload_digest": payload_digest,
        },
    )


_build_signed_context = build_signed_context


class _SignedDeliveryTimeout(ConsoleProblemError):
    """A signed approval POST exceeded ``signed_delivery_timeout``.

    Decline deliveries keep the ordinary problem response. An approval timeout
    is not a refusal: the cold device has signed and the node may still be
    waiting for the ledger.
    """


class OwnerConsoleService:
    """Core service backing the owner console routes."""

    def __init__(
        self,
        *,
        config: OwnerConsoleConfig,
        directory: GenesisDirectory,
        audit_log: OutcomeAuditLog,
        cold_client: ColdDeviceClient | None = None,
        owner_clients: Mapping[str, OwnerClient] | None = None,
        sequencer_client: SequencerClient | None = None,
        logical_clock_provider: Callable[[], int | None] | None = None,
        pending_digests_provider: Callable[[str | None], list[tuple[str, str]]] | None = None,
    ) -> None:
        self.config = config
        self.directory = directory
        self.audit_log = audit_log
        self.cold_client = cold_client or ColdDeviceClient(
            config.cold_socket,
            timeout=config.cold_timeout,
        )
        self._owner_clients: dict[str, OwnerClient] = dict(owner_clients or {})
        self._owns_owner_clients: set[str] = set()
        for node_id, entry in directory.nodes.items():
            if node_id not in self._owner_clients:
                self._owner_clients[node_id] = OwnerClient(
                    entry.mesh_url,
                    timeout=config.http_timeout,
                )
                self._owns_owner_clients.add(node_id)

        self._owns_sequencer = False
        if sequencer_client is not None:
            self.sequencer_client: SequencerClient | None = sequencer_client
        elif config.ledger_url:
            self.sequencer_client = SequencerClient(
                config.ledger_url,
                timeout=config.http_timeout,
            )
            self._owns_sequencer = True
        else:
            self.sequencer_client = None

        self._logical_clock_provider = logical_clock_provider
        self._pending_digests_provider = pending_digests_provider
        # Local index: approval_request_digest -> node_id for inbox & fast routing.
        # Routes run in the server threadpool, so this dict is guarded.
        self._known_digests: dict[str, str] = {}
        self._state_lock = threading.Lock()
        # Fetch-path refusals already written: (digest, answering node, reason).
        # Discovery repeats the same fetch on later renders; owner actions do not
        # use this set and are logged on every attempt.
        self._logged_fetch_refusals: set[tuple[str, str, str]] = set()

    def close(self) -> None:
        """Close any HTTP clients created by this service."""
        for node_id in self._owns_owner_clients:
            self._owner_clients[node_id].close()
        if self._owns_sequencer and self.sequencer_client is not None:
            self.sequencer_client.close()

    def register_pending_digest(self, approval_request_digest: str, node_id: str) -> None:
        """Track a pending approval request digest for inbox display and routing."""
        self._remember_digest(approval_request_digest, node_id)

    def _remember_digest(self, approval_request_digest: str, node_id: str) -> None:
        with self._state_lock:
            self._known_digests[approval_request_digest] = node_id

    def _forget_digest(self, approval_request_digest: str) -> None:
        with self._state_lock:
            self._known_digests.pop(approval_request_digest, None)

    def _node_audit_account(self, node_id: str) -> str:
        """Account a node's own refusals are filed under.

        A node that is not allowed to speak for the account named on a card
        must not write that account's outcome history. The row is filed under
        the node's directory account, or under the node id when it has none.
        """
        entry = self.directory.node_for(node_id)
        if entry is not None and entry.account_id:
            return entry.account_id
        return node_id

    def _record_fetch_refusal(
        self,
        *,
        approval_request_digest: str,
        kind: str,
        account_id: str,
        node_id: str,
        canonical_payload_digest: str | None,
        reason_code: str,
        logical_epoch: str | None = None,
    ) -> None:
        """Log one fetch-path refusal per digest, answering node, and reason."""
        key = (approval_request_digest, node_id, reason_code)
        with self._state_lock:
            if key in self._logged_fetch_refusals:
                return
            self._logged_fetch_refusals.add(key)
        self.audit_log.append(
            approval_request_digest=approval_request_digest,
            kind=kind,
            account_id=account_id,
            node_id=node_id,
            outcome="REFUSED",
            canonical_payload_digest=canonical_payload_digest,
            reason_code=reason_code,
            logical_epoch=logical_epoch,
        )

    def current_logical_epoch(self) -> int | None:
        """Read the current logical clock epoch (hours) from the ledger or provider."""
        if self._logical_clock_provider is not None:
            return self._logical_clock_provider()
        if self.sequencer_client is None:
            return None
        try:
            health = self.sequencer_client.get_healthz()
            return parse_index(health.current_epoch)
        except (LedgerClientError, httpx.HTTPError, ValueError):
            return None

    def _fetch_account_status(self, account_id: str) -> AccountStatusResponse | None:
        if self.sequencer_client is None:
            return None
        try:
            return self.sequencer_client.get_account_status(account_id)
        except (LedgerClientError, httpx.HTTPError, ValueError):
            return None

    def _resolve_signing_context(
        self,
        *,
        account_id: str,
        node_id: str,
        current_epoch: int | None,
    ) -> AccountSigningContext:
        if current_epoch is None:
            raise ConsoleProblemError(
                status=503,
                code="VERIFICATION_UNAVAILABLE",
                title="Logical Clock Unavailable",
                detail="Cannot verify expiry without a live logical clock epoch from the ledger.",
                reason_codes=(ReasonCode.VERIFICATION_UNAVAILABLE,),
                retryable=True,
            )

        status = self._fetch_account_status(account_id)
        owner_entry = self.directory.owner_for(account_id)
        node_entry = self.directory.node_for(node_id)

        if status is not None:
            observed = parse_index(status.observed_epoch)
            max_age = min(parse_index(status.max_status_age), self.config.max_status_age)
            if current_epoch - observed > max_age:
                raise ConsoleProblemError(
                    status=503,
                    code="INDETERMINATE",
                    title="Policy Watermark Stale",
                    detail="Attested ledger account status exceeds max_status_age; failing closed.",
                    reason_codes=(ReasonCode.STATUS_WATERMARK_STALE,),
                    retryable=True,
                )
            cold_kid = str(status.keyset["cold_root_key_id"])
            cold_pk: bytes | None = None
            if cold_kid in status.keys:
                cold_pk = bytes.fromhex(status.keys[cold_kid]["public_key"])
            elif owner_entry and owner_entry.cold_root_public_key is not None:
                cold_pk = owner_entry.cold_root_public_key
            return AccountSigningContext(
                current_epoch=current_epoch,
                policy_epoch=str(status.policy_state["policy_epoch"]),
                keyset_commitment=str(status.policy_state["keyset_commitment"]),
                execution_domain_digest=status.execution_domain_digest,
                cold_root_key_id=cold_kid,
                cold_root_public_key=cold_pk,
                delegate_key_ids=tuple(str(k) for k in status.keyset["delegate_key_ids"]),
                active_writer_fence=status.active_writer_fence,
            )

        # Fallback to genesis-pinned policy state when sequencer is not configured.
        if self.sequencer_client is not None:
            raise ConsoleProblemError(
                status=503,
                code="VERIFICATION_UNAVAILABLE",
                title="Account Status Unavailable",
                detail=f"Unable to fetch attested policy status for {account_id} from ledger.",
                reason_codes=(ReasonCode.VERIFICATION_UNAVAILABLE,),
                retryable=True,
            )

        policy_epoch = owner_entry.policy_epoch if owner_entry else "1"
        ks_commit = (
            owner_entry.keyset_commitment
            if owner_entry and owner_entry.keyset_commitment
            else (self.directory.execution_domain_digest or DEFAULT_EXECUTION_DOMAIN_DIGEST)
        )
        exec_domain = self.directory.execution_domain_digest or DEFAULT_EXECUTION_DOMAIN_DIGEST
        cold_kid = owner_entry.cold_root_key_id if owner_entry else None
        cold_pk = owner_entry.cold_root_public_key if owner_entry else None
        delegates = node_entry.delegate_key_ids if node_entry else ()
        return AccountSigningContext(
            current_epoch=current_epoch,
            policy_epoch=policy_epoch,
            keyset_commitment=ks_commit,
            execution_domain_digest=exec_domain,
            cold_root_key_id=cold_kid,
            cold_root_public_key=cold_pk,
            delegate_key_ids=delegates,
            active_writer_fence=None,
        )

    def _is_node_authorized_for_account(
        self,
        node_id: str,
        account_id: str,
        *,
        account_status: AccountStatusResponse | None = None,
    ) -> bool:
        """Check whether ``node_id`` is authorized to serve requests for ``account_id``.

        Enforces Finding 5: when attested ledger state is configured, authorization
        follows the account's active delegate keyset (reflecting any post-genesis
        ``client.rebind``); otherwise it follows the height-zero genesis directory
        binding. Fails closed on unknown nodes, unknown accounts, or missing status.
        """
        node_entry = self.directory.node_for(node_id)
        if node_entry is None:
            return False
        if self.directory.owners and self.directory.owner_for(account_id) is None:
            return False

        if self.sequencer_client is not None:
            status = (
                account_status
                if account_status is not None
                else self._fetch_account_status(account_id)
            )
            if status is None:
                return False
            active_delegates = {str(k) for k in status.keyset.get("delegate_key_ids", ())}
            if not active_delegates:
                return False
            if self.directory.genesis is not None:
                try:
                    rt = self.directory.genesis.runtime_for_node(node_id)
                except KeyError:
                    return False
                if rt.delegate_key.key_id in active_delegates:
                    return True
                for label in (node_id, rt.runtime_id, f"delegate-{rt.runtime_id}"):
                    if set(status.delegate_bindings.get(label, ())) & active_delegates:
                        return True
                return False
            if set(node_entry.delegate_key_ids) & active_delegates:
                return True
            if set(status.delegate_bindings.get(node_id, ())) & active_delegates:
                return True
            return False

        return node_entry.account_id == account_id

    def _candidate_nodes_for_owner(
        self,
        account_id: str,
        *,
        account_status: AccountStatusResponse | None = None,
    ) -> list[str]:
        """Return sorted configured node ids currently authorized for ``account_id``."""
        if self.sequencer_client is not None:
            status = (
                account_status
                if account_status is not None
                else self._fetch_account_status(account_id)
            )
            if status is None:
                return []
            return [
                nid
                for nid in sorted(self._owner_clients)
                if self._is_node_authorized_for_account(nid, account_id, account_status=status)
            ]
        return [
            nid
            for nid in sorted(self._owner_clients)
            if self._is_node_authorized_for_account(nid, account_id)
        ]

    def _fetch_from_nodes(
        self,
        approval_request_digest: str,
        *,
        expected_owner: str | None = None,
        only_node: str | None = None,
    ) -> tuple[str, ApprovalRequestCardResponse, AccountStatusResponse | None]:
        """Fetch an approval request only from an authorized owner node (Finding 5).

        ``only_node`` asks that one configured node. Inbox discovery sets it so a
        digest listed by one node is not fetched from every other node.
        """
        if not self._owner_clients:
            raise ConsoleProblemError(
                status=503,
                code="VERIFICATION_UNAVAILABLE",
                title="No Owner Nodes Configured",
                detail="Owner console has no configured node endpoints.",
                reason_codes=(ReasonCode.VERIFICATION_UNAVAILABLE,),
                retryable=True,
            )

        expected_status: AccountStatusResponse | None = None
        if expected_owner is not None:
            if self.sequencer_client is not None:
                expected_status = self._fetch_account_status(expected_owner)
                if expected_status is None:
                    if self.directory.owner_for(expected_owner) is not None:
                        raise ConsoleProblemError(
                            status=503,
                            code="VERIFICATION_UNAVAILABLE",
                            title="Account Status Unavailable",
                            detail=f"Unable to fetch attested policy status for {expected_owner}.",
                            reason_codes=(ReasonCode.VERIFICATION_UNAVAILABLE,),
                            retryable=True,
                        )
                    raise ConsoleProblemError(
                        status=404,
                        code="NOT_FOUND",
                        title="Approval Request Not Found",
                        detail="No authorized owner node holds an approval request with that digest.",
                    )
            candidate_nodes = self._candidate_nodes_for_owner(
                expected_owner,
                account_status=expected_status,
            )
            if only_node is not None:
                ordered_nodes = [only_node] if only_node in candidate_nodes else []
            else:
                ordered_nodes = []
                with self._state_lock:
                    hinted = self._known_digests.get(approval_request_digest)
                if hinted and hinted in candidate_nodes:
                    ordered_nodes.append(hinted)
                for nid in candidate_nodes:
                    if nid not in ordered_nodes:
                        ordered_nodes.append(nid)
        elif only_node is not None:
            ordered_nodes = [only_node] if only_node in self._owner_clients else []
        else:
            ordered_nodes = []
            with self._state_lock:
                hinted = self._known_digests.get(approval_request_digest)
            if hinted and hinted in self._owner_clients:
                ordered_nodes.append(hinted)
            for nid in sorted(self._owner_clients):
                if nid not in ordered_nodes:
                    ordered_nodes.append(nid)

        saw_transport_error = False
        saw_unauthorized = False
        for node_id in ordered_nodes:
            client = self._owner_clients[node_id]
            try:
                resp = client.get_approval_request(approval_request_digest)
            except ServiceClientError as exc:
                if exc.status_code == 404:
                    continue
                if exc.status_code in {400, 422}:
                    raise ConsoleProblemError(
                        status=exc.status_code,
                        code="SCHEMA_INVALID",
                        title="Invalid Approval Request",
                        detail=exc.detail,
                        reason_codes=exc.reason_codes,
                    ) from exc
                saw_transport_error = True
                continue
            except httpx.HTTPError:
                saw_transport_error = True
                continue
            except ValueError as exc:
                # pydantic.ValidationError and json.JSONDecodeError: a 200 body
                # that is not a card. Same as a transport failure for this node.
                logger.warning(
                    "node %s returned an unreadable approval card for %s: %s",
                    node_id,
                    approval_request_digest,
                    exc,
                )
                saw_transport_error = True
                continue

            if resp.node_id != node_id or (
                expected_owner is not None and resp.account_id != expected_owner
            ):
                self._record_fetch_refusal(
                    approval_request_digest=approval_request_digest,
                    kind=resp.kind,
                    account_id=self._node_audit_account(node_id),
                    node_id=node_id,
                    canonical_payload_digest=resp.canonical_payload_digest,
                    reason_code=ReasonCode.PRINCIPAL_MISMATCH.value,
                )
                saw_unauthorized = True
                continue

            status = (
                expected_status
                if expected_owner is not None and resp.account_id == expected_owner
                else self._fetch_account_status(resp.account_id)
            )
            if self.sequencer_client is not None and status is None:
                if self.directory.owner_for(resp.account_id) is None:
                    self._record_fetch_refusal(
                        approval_request_digest=approval_request_digest,
                        kind=resp.kind,
                        account_id=self._node_audit_account(node_id),
                        node_id=node_id,
                        canonical_payload_digest=resp.canonical_payload_digest,
                        reason_code=ReasonCode.PRINCIPAL_MISMATCH.value,
                    )
                    saw_unauthorized = True
                else:
                    saw_transport_error = True
                continue

            if not self._is_node_authorized_for_account(
                node_id,
                resp.account_id,
                account_status=status,
            ):
                self._record_fetch_refusal(
                    approval_request_digest=approval_request_digest,
                    kind=resp.kind,
                    account_id=self._node_audit_account(node_id),
                    node_id=node_id,
                    canonical_payload_digest=resp.canonical_payload_digest,
                    reason_code=ReasonCode.PRINCIPAL_MISMATCH.value,
                )
                saw_unauthorized = True
                continue

            self._remember_digest(approval_request_digest, node_id)
            return node_id, resp, status

        if saw_unauthorized:
            raise ConsoleProblemError(
                status=403,
                code="DENIED",
                title="Unauthorized Node Response",
                detail="Answering node is not authorized for the named owner account.",
                reason_codes=(ReasonCode.PRINCIPAL_MISMATCH,),
            )
        if saw_transport_error:
            raise ConsoleProblemError(
                status=503,
                code="VERIFICATION_UNAVAILABLE",
                title="Owner Node Unavailable",
                detail="Could not reach the owner's node to fetch canonical approval bytes.",
                reason_codes=(ReasonCode.VERIFICATION_UNAVAILABLE,),
                retryable=True,
            )
        raise ConsoleProblemError(
            status=404,
            code="NOT_FOUND",
            title="Approval Request Not Found",
            detail="No owner node holds an approval request with that digest.",
        )

    def _cold_root_key_id_hint(self, account_id: str) -> str | None:
        owner_entry = self.directory.owner_for(account_id)
        if owner_entry and owner_entry.cold_root_key_id:
            return owner_entry.cold_root_key_id
        try:
            res = self.cold_client.get_public(account_id=account_id)
            if res.ok and res.key_id:
                return res.key_id
        except ColdDeviceClientError:
            pass
        return None

    def fetch_verified_card(
        self,
        approval_request_digest: str,
        *,
        expected_owner: str | None = None,
        only_node: str | None = None,
    ) -> VerifiedApprovalCard:
        """Fetch an approval request from its authorized owner node and verify all canonical bytes.

        Owner-scoped path (``expected_owner="<account_id>"``): used by console pages
        whenever the owner is known (filtered inbox, inbox card links, and POST
        decisions bound to the session challenge); only that owner's candidate
        nodes are contacted.

        Unscoped path (``expected_owner=None``): used by direct digest deep links
        (``GET /approve/{digest}`` with no ``?owner=``) and programmatic digest
        lookups. Although every directory node may be queried to locate the digest,
        the unscoped path is still protected by Finding 5 enforcement:
        1. The answering node MUST equal ``resp.node_id`` (checked in both
           ``_fetch_from_nodes`` and ``verify_and_build_card``).
        2. The answering node MUST be bound to ``resp.account_id`` in attested
           ledger state (active delegate keyset/bindings) or height-zero genesis.
        3. Any unauthorized response is logged as ``REFUSED`` (``PRINCIPAL_MISMATCH``)
           and skipped rather than shadowing a later authorized node; if no
           authorized node answers, the request fails closed with HTTP 403.

        ``only_node`` limits the fetch to that one node. Inbox discovery passes the
        node that listed the digest. Deep links leave it unset and still search.
        """
        node_id, resp, status = self._fetch_from_nodes(
            approval_request_digest,
            expected_owner=expected_owner,
            only_node=only_node,
        )
        current_epoch = self.current_logical_epoch()
        cold_kid = (
            str(status.keyset["cold_root_key_id"])
            if status is not None
            else self._cold_root_key_id_hint(resp.account_id)
        )
        if cold_kid is None:
            raise ConsoleProblemError(
                status=503,
                code="VERIFICATION_UNAVAILABLE",
                title="Cold Root Key Unavailable",
                detail=f"Cannot verify approval card for {resp.account_id} without a pinned cold_root_key_id.",
                reason_codes=(ReasonCode.KEY_NOT_IN_KEYSET,),
                retryable=True,
            )
        delegates = (
            tuple(str(k) for k in status.keyset["delegate_key_ids"])
            if status is not None
            else ()
        )
        genesis_account = (
            self.directory.genesis.accounts.get(resp.account_id) if self.directory.genesis is not None else None
        )
        keyset = status.keyset if status is not None else getattr(genesis_account, "keyset", None)
        local_resolved = self.audit_log.resolved_entry(approval_request_digest)
        resolved_status = local_resolved.outcome if local_resolved is not None else None

        try:
            card = verify_and_build_card(
                resp,
                expected_request_digest=approval_request_digest,
                directory=self.directory,
                current_epoch=current_epoch if current_epoch is not None else CLOCK_UNAVAILABLE,
                cold_root_key_id=cold_kid,
                answering_node_id=node_id,
                active_delegate_key_ids=delegates,
                current_keyset=keyset,
                resolved_status=resolved_status,
            )
        except CardVerificationError as exc:
            self._record_fetch_refusal(
                approval_request_digest=approval_request_digest,
                kind=resp.kind,
                account_id=resp.account_id,
                node_id=node_id,
                canonical_payload_digest=resp.canonical_payload_digest,
                reason_code=exc.reason_code.value,
                logical_epoch=str(current_epoch) if current_epoch is not None else None,
            )
            raise ConsoleProblemError(
                status=exc.status_code,
                code="SCHEMA_INVALID",
                title="Approval Verification Failed",
                detail=str(exc),
                reason_codes=(exc.reason_code,),
            ) from exc
        return card

    def request_key_change(self, account_id: str) -> str:
        """Ask the owner's node to prepare a new working key and return the digest of its request.

        Nothing changes here. The owner still sees the verified card and signs it like any other.
        """
        nodes = self._candidate_nodes_for_owner(account_id)
        if not nodes:
            raise ConsoleProblemError(
                status=503,
                code="VERIFICATION_UNAVAILABLE",
                title="Owner Node Unavailable",
                detail="No node that the ledger names for this account is reachable from the console.",
                reason_codes=(ReasonCode.VERIFICATION_UNAVAILABLE,),
                retryable=True,
            )
        try:
            summary = self._owner_clients[nodes[0]].request_key_change()
        except ServiceClientError as exc:
            raise ConsoleProblemError(
                status=exc.status_code if exc.status_code in {403, 409, 503} else 503,
                code="DENIED" if exc.status_code == 403 else "VERIFICATION_UNAVAILABLE",
                title="Node Prepared No New Key",
                detail=exc.detail,
                reason_codes=exc.reason_codes,
                retryable=exc.status_code == 503,
            ) from exc
        except httpx.HTTPError as exc:
            raise ConsoleProblemError(
                status=503,
                code="VERIFICATION_UNAVAILABLE",
                title="Owner Node Unavailable",
                detail=f"The node did not answer: {type(exc).__name__}",
                reason_codes=(ReasonCode.VERIFICATION_UNAVAILABLE,),
                retryable=True,
            ) from exc
        self._remember_digest(summary.approval_request_digest, nodes[0])
        return summary.approval_request_digest

    def _discover_pending_digests(
        self,
        *,
        owner_filter: str | None,
        poll_nodes: list[str],
    ) -> _DiscoverySweep:
        """Poll nodes via ``GET /owner/v1/approval-requests?status=PENDING`` (Ruling 22).

        Summaries are discovery hints only; every returned digest still passes
        through ``fetch_verified_card`` for authorization and canonical-bytes
        verification (Ruling 14). Nodes are polled together. A node that errors,
        or that is still reading when ``DISCOVERY_SWEEP_DEADLINE_SECONDS``
        passes, is unreached and skipped. At most
        ``MAX_DISCOVERY_SUMMARIES_PER_NODE`` summaries from one node are accepted.
        Each digest is kept against one node that returned it: the node whose
        directory account matches the summary, or else the first such node.
        """
        missing = [node_id for node_id in poll_nodes if self._owner_clients.get(node_id) is None]
        nodes = [node_id for node_id in poll_nodes if node_id not in missing]
        if not nodes:
            return _DiscoverySweep(digests=(), unreached_nodes=tuple(missing))

        polls = [_InflightPoll(node_id=node_id) for node_id in nodes]
        for poll in polls:
            poll.thread = threading.Thread(
                target=self._poll_node_pending,
                args=(poll,),
                name=f"console-discover-{poll.node_id}",
                daemon=True,
            )
            poll.thread.start()

        deadline = time.monotonic() + DISCOVERY_SWEEP_DEADLINE_SECONDS
        for poll in polls:
            thread = poll.thread
            if thread is None:
                continue
            remaining = deadline - time.monotonic()
            if remaining > 0:
                thread.join(remaining)

        listed: list[tuple[str, str, str]] = []
        unreached: list[str] = list(missing)
        errors: list[BaseException] = []
        for poll in polls:
            thread = poll.thread
            if thread is not None and thread.is_alive():
                poll.abort()
                unreached.append(poll.node_id)
                continue
            if poll.error is not None:
                errors.append(poll.error)
                continue
            if poll.unreached or poll.summaries is None:
                unreached.append(poll.node_id)
                continue
            capped = poll.summaries[:MAX_DISCOVERY_SUMMARIES_PER_NODE]
            for summary in capped:
                if owner_filter is not None and summary.account_id != owner_filter:
                    continue
                if summary.status != "PENDING":
                    continue
                listed.append((summary.approval_request_digest, poll.node_id, summary.account_id))
        if errors:
            raise errors[0]
        answered = [poll for poll in polls if poll.node_id not in unreached]
        return _DiscoverySweep(
            digests=tuple(self._prefer_bound_lister(listed)),
            unreached_nodes=tuple(unreached),
            open_amounts=tuple(
                view for poll in answered for view in self._open_amount_views(poll)
                if owner_filter in {None, view.account_id}
            ),
        )

    def _open_amount_views(self, poll: _InflightPoll) -> list[OpenAmountView]:
        """Return what one node reports for its own owner. A standby node has none in the genesis file."""
        entry = self.directory.node_for(poll.node_id)
        if entry is None:
            return []
        return [
            OpenAmountView(
                account_id=row.account_id,
                node_id=poll.node_id,
                operation_id=row.operation_id,
                action_kind=row.action_kind.value,
                amount_display=format_display(int(row.amount), row.asset_id),
                since_epoch=row.since_epoch,
                unanswered=row.stage is Stage.UNKNOWN,
                approved_by_owner=row.approved_by_owner,
            )
            for row in poll.open_amounts
            if entry.account_id in {None, row.account_id}
        ]

    def _prefer_bound_lister(
        self,
        found: list[tuple[str, str, str]],
    ) -> list[tuple[str, str]]:
        """Keep one node per digest.

        A node whose directory account matches the summary replaces an earlier
        node that is not bound to that account. The first bound node is kept.
        """
        chosen: dict[str, str] = {}
        bound: dict[str, bool] = {}
        order: list[str] = []
        for digest, node_id, account_id in found:
            entry = self.directory.node_for(node_id)
            is_bound = entry is not None and entry.account_id == account_id
            if digest not in chosen:
                chosen[digest] = node_id
                bound[digest] = is_bound
                order.append(digest)
            elif is_bound and not bound[digest]:
                chosen[digest] = node_id
                bound[digest] = True
        return [(digest, chosen[digest]) for digest in order]

    def _poll_node_pending(self, poll: _InflightPoll) -> None:
        client = self._owner_clients.get(poll.node_id)
        if client is None:
            poll.unreached = True
            return
        try:
            listed = self._list_pending_for_discovery(client, poll)
        except (ServiceClientError, httpx.HTTPError, ValueError) as exc:
            if isinstance(exc, ValueError) and not isinstance(exc, httpx.HTTPError):
                logger.warning("node %s returned an unreadable approval list: %s", poll.node_id, exc)
            poll.unreached = True
            return
        except Exception as exc:
            poll.error = exc
            return
        poll.open_amounts = tuple(listed.open_amounts)
        poll.summaries = tuple(listed.requests)

    def _list_pending_for_discovery(
        self,
        client: OwnerClient,
        poll: _InflightPoll,
    ) -> ApprovalRequestsListResponse:
        """GET the pending list with a short socket timeout, on a closable client when possible.

        ``OwnerClient`` has one timeout for every call (the 15 s read budget).
        Discovery uses its own. A real mesh socket gets a dedicated client so
        the sweep can close it when the deadline passes; a trickle keeps each
        read inside the socket timeout and would otherwise never return.
        Injected transports (in-process tests) remain on the caller's client.
        """
        if poll.abandoned.is_set():
            raise httpx.TimeoutException("discovery sweep deadline passed")
        http = getattr(client, "_http", None)
        transport = getattr(http, "_transport", None) if http is not None else None
        timeout = httpx.Timeout(DISCOVERY_CALL_TIMEOUT_SECONDS)
        if isinstance(http, httpx.Client) and isinstance(transport, httpx.HTTPTransport):
            base_url = getattr(client, "_base_url", None) or str(http.base_url)
            dedicated = httpx.Client(
                base_url=str(base_url),
                headers={"Accept": f"application/json, {PROBLEM_MEDIA_TYPE}"},
                timeout=timeout,
            )
            poll.set_closer(dedicated.close)
            try:
                if poll.abandoned.is_set():
                    raise httpx.TimeoutException("discovery sweep deadline passed")
                response = dedicated.get(
                    "/owner/v1/approval-requests",
                    params={"status": "PENDING"},
                    timeout=timeout,
                )
            finally:
                dedicated.close()
        elif isinstance(http, httpx.Client):
            response = http.get(
                "/owner/v1/approval-requests",
                params={"status": "PENDING"},
                timeout=timeout,
            )
        else:
            return client.list_approval_requests(status="PENDING")
        if response.status_code != 200:
            raise service_error_from_response(response)
        return ApprovalRequestsListResponse.model_validate(response.json())

    def list_inbox(
        self,
        *,
        owner_filter: str | None = None,
    ) -> tuple[list[InboxItemView], list[OutcomeEntry]]:
        """Return verified inbox items and recent audit entries, optionally filtered by owner."""
        state = self.inbox_state(owner_filter=owner_filter)
        return state.items, state.recent

    def inbox_state(
        self,
        *,
        owner_filter: str | None = None,
    ) -> InboxState:
        """Return inbox rows plus which nodes, if any, did not answer.

        An explicit ``pending_digests_provider`` replaces the node sweep. A node
        that answers 200 with an empty list is a real empty inbox. A filtered
        owner whose ledger status cannot be read, or a sweep where every asked
        node failed, is unavailable: the page must not use the empty-state sentence.
        """
        recent = self.audit_log.recent_entries(account_id=owner_filter, limit=20)
        provider = self._pending_digests_provider is not None
        account_status: AccountStatusResponse | None = None
        if (
            not provider
            and owner_filter is not None
            and self.sequencer_client is not None
        ):
            account_status = self._fetch_account_status(owner_filter)
            if account_status is None and self.directory.owner_for(owner_filter) is not None:
                # No card can be verified now. What the owner's nodes still hold is no card.
                sweep = self._discover_pending_digests(
                    owner_filter=owner_filter,
                    poll_nodes=[
                        node_id for node_id in sorted(self._owner_clients)
                        if (entry := self.directory.node_for(node_id)) is not None
                        and entry.account_id in {None, owner_filter}
                    ],
                )
                return InboxState(
                    items=[],
                    recent=recent,
                    unreached_nodes=tuple(sorted(sweep.unreached_nodes)),
                    unavailable=True,
                    status_notice=(
                        f"Could not reach the ledger for account status of {owner_filter}."
                    ),
                    open_amounts=sweep.open_amounts,
                )

        candidate_nodes_for_owner = (
            self._candidate_nodes_for_owner(owner_filter, account_status=account_status)
            if owner_filter is not None
            else None
        )
        allowed_nodes = (
            set(candidate_nodes_for_owner)
            if candidate_nodes_for_owner is not None
            else None
        )

        unreached: set[str] = set()
        polled: list[str] = []
        open_amounts: tuple[OpenAmountView, ...] = ()
        if provider:
            discovered = list(self._pending_digests_provider(owner_filter))
        else:
            polled = (
                list(candidate_nodes_for_owner)
                if candidate_nodes_for_owner is not None
                else sorted(self._owner_clients)
            )
            sweep = self._discover_pending_digests(
                owner_filter=owner_filter,
                poll_nodes=polled,
            )
            discovered = list(sweep.digests)
            open_amounts = sweep.open_amounts
            unreached.update(sweep.unreached_nodes)

        candidates: list[tuple[str, str]] = []
        seen: set[str] = set()
        listed_nodes: set[str] = set()
        for dig, nid in discovered:
            listed_nodes.add(nid)
            if dig not in seen:
                seen.add(dig)
                candidates.append((dig, nid))
        with self._state_lock:
            known_items = list(self._known_digests.items())
        for dig, nid in known_items:
            if dig not in seen:
                seen.add(dig)
                candidates.append((dig, nid))

        items: list[InboxItemView] = []
        items_from: set[str] = set()
        card_unavailable: set[str] = set()
        for dig, nid in candidates:
            if allowed_nodes is not None and nid not in allowed_nodes:
                continue
            try:
                card = self.fetch_verified_card(
                    dig,
                    expected_owner=owner_filter,
                    only_node=nid,
                )
            except ConsoleProblemError as exc:
                # A miss, a refusal, or a bad card is not fetched again. A node
                # that could not be reached is kept, so a later render can retry.
                if exc.status == 503:
                    card_unavailable.add(nid)
                else:
                    self._forget_digest(dig)
                continue
            except Exception as exc:
                logger.warning(
                    "dropping inbox card %s listed by %s: %s",
                    dig,
                    nid,
                    exc,
                )
                self._forget_digest(dig)
                continue
            if owner_filter is not None and card.account_id != owner_filter:
                self._forget_digest(dig)
                continue
            if card.status != "PENDING":
                self._forget_digest(dig)
                continue
            self._remember_digest(dig, card.node_id)
            items_from.add(card.node_id)
            items.append(
                InboxItemView(
                    approval_request_digest=card.approval_request_digest,
                    kind=card.kind,
                    kind_title=card.kind_title,
                    account_id=card.account_id,
                    node_id=card.node_id,
                    status=card.status,
                    expires_at_epoch=card.expires_at_epoch,
                    remaining_hours=card.remaining_hours,
                    is_expired=card.is_expired,
                )
            )

        notice = tuple(sorted(unreached | card_unavailable))
        if provider:
            unavailable = False
        else:
            answered = [node_id for node_id in polled if node_id not in unreached]
            truthful_empty = any(node_id not in listed_nodes for node_id in answered)
            delivery_failed = {
                node_id
                for node_id in listed_nodes
                if node_id not in items_from and node_id in card_unavailable
            }
            unavailable = (
                not items
                and not truthful_empty
                and bool(polled)
                and (not answered or set(answered) <= delivery_failed)
            )
        return InboxState(
            items=items,
            recent=recent,
            unreached_nodes=notice,
            unavailable=unavailable,
            open_amounts=open_amounts,
        )

    def approve_request(
        self,
        *,
        approval_request_digest: str,
        approval_code: str,
        verified_card: VerifiedApprovalCard,
        approval_binding: Mapping[str, str] | None = None,
    ) -> ApprovalOutcomeResult:
        """Cold-sign, self-verify, deliver to node, and log an owner approval.

        Finding 1 / Ruling 14: ``verified_card`` is required and this method
        never fetches from a node. The cold root signs ONLY the exact verified
        card the caller holds and checked the approval code against.

        Finding 22 / Contract Amendment 9: builds (or forwards when already built
        from the verified card and consumed code) the ``approval_binding`` object
        via ``wwaa_services.cold_device.client.build_approval_binding`` and sends
        it on every cold-device signing call.

        Finding 11: once the cold device signs, every outcome (``APPROVED``,
        ``UNCONFIRMED``, ``SIGNATURE_VERIFY_FAILED``, ``SUBMISSION_FAILED``,
        ``DELIVERY_FAILED``) is recorded in the append-only outcome log without
        secrets or signature bytes. ``UNCONFIRMED`` means the signature was
        made and the node had not answered before the delivery timeout.
        """
        if not isinstance(verified_card, VerifiedApprovalCard):
            raise TypeError("approve_request requires a VerifiedApprovalCard instance")
        if verified_card.approval_request_digest != approval_request_digest:
            raise ConsoleProblemError(
                status=422,
                code="SCHEMA_INVALID",
                title="Approval Card Digest Mismatch",
                detail="Verified card digest does not match the approval request digest.",
                reason_codes=(ReasonCode.PAYLOAD_DIGEST_MISMATCH,),
            )
        card = verified_card

        if self.audit_log.resolved_entry(approval_request_digest) is not None or card.status in {
            "APPROVED",
            "REJECTED",
        }:
            raise ConsoleProblemError(
                status=409,
                code="REVISION_CONFLICT",
                title="Approval Already Resolved",
                detail="This approval request has already been resolved and cannot be approved again.",
            )
        if card.clock_unavailable:
            raise ConsoleProblemError(
                status=503,
                code="VERIFICATION_UNAVAILABLE",
                title="Logical Clock Unavailable",
                detail="Cannot approve while the ledger logical clock is unavailable.",
                reason_codes=(ReasonCode.VERIFICATION_UNAVAILABLE,),
                retryable=True,
            )
        if card.is_expired:
            self.audit_log.append(
                approval_request_digest=card.approval_request_digest,
                kind=card.kind,
                account_id=card.account_id,
                node_id=card.node_id,
                outcome="REFUSED",
                canonical_payload_digest=card.canonical_payload_digest,
                reason_code=ReasonCode.VALIDITY_EXPIRED.value,
                logical_epoch=card.current_epoch,
            )
            raise ConsoleProblemError(
                status=409,
                code="DENIED",
                title="Approval Request Expired",
                detail="Cannot approve an expired approval request.",
                reason_codes=(ReasonCode.VALIDITY_EXPIRED,),
            )

        current_epoch = parse_index(card.current_epoch) if card.current_epoch is not None else None
        acct_ctx = self._resolve_signing_context(
            account_id=card.account_id,
            node_id=card.node_id,
            current_epoch=current_epoch,
        )
        signed_ctx = build_signed_context(card=card, acct_ctx=acct_ctx)
        if approval_binding is not None:
            resolved_binding: dict[str, str] = dict(approval_binding)
        else:
            try:
                resolved_binding = build_approval_binding(
                    approval_code=approval_code,
                    account_id=card.account_id,
                    node_id=card.node_id,
                    kind=card.kind,
                    payload_digest=signed_ctx["payload_digest"],
                )
            except ValueError as exc:
                raise ConsoleProblemError(
                    status=403,
                    code="DENIED",
                    title="Invalid Approval Binding",
                    detail=f"Cannot build cold-device approval binding: {exc}",
                    reason_codes=(ReasonCode.APPROVAL_REQUIRED,),
                ) from exc

        cold_res = self._call_cold_device(
            card=card,
            signed_ctx=signed_ctx,
            approval_code=approval_code,
            approval_binding=resolved_binding,
        )
        if not cold_res.ok or cold_res.signature is None or cold_res.key_id is None:
            reason = cold_res.code or ReasonCode.APPROVAL_REQUIRED
            self.audit_log.append(
                approval_request_digest=card.approval_request_digest,
                kind=card.kind,
                account_id=card.account_id,
                node_id=card.node_id,
                outcome="REFUSED",
                canonical_payload_digest=card.canonical_payload_digest,
                cold_root_key_id=cold_res.key_id,
                cold_audit_seq=cold_res.audit_seq,
                reason_code=reason.value,
                logical_epoch=card.current_epoch,
            )
            raise ConsoleProblemError(
                status=403,
                code="DENIED",
                title="Cold Device Refused Signature",
                detail=f"Cold device refused signing with reason {reason.value}.",
                reason_codes=(reason,),
            )

        sig_len = len(cold_res.signature)
        owner_sig_count, total_sig_count = self._read_cold_counters(card.account_id)

        def _finish_unconfirmed(ledger_status: str | None) -> ApprovalOutcomeResult:
            entry = self.audit_log.append(
                approval_request_digest=card.approval_request_digest,
                kind=card.kind,
                account_id=card.account_id,
                node_id=card.node_id,
                outcome="UNCONFIRMED",
                canonical_payload_digest=card.canonical_payload_digest,
                signed_record_type=card.signed_record_type,
                cold_root_key_id=cold_res.key_id,
                signature_len=sig_len,
                cold_audit_seq=cold_res.audit_seq,
                cold_owner_sig_count=owner_sig_count,
                reason_code=ReasonCode.VERIFICATION_UNAVAILABLE.value,
                logical_epoch=card.current_epoch,
            )
            return ApprovalOutcomeResult(
                approval_request_digest=card.approval_request_digest,
                kind=card.kind,
                kind_title=card.kind_title,
                account_id=card.account_id,
                node_id=card.node_id,
                outcome="UNCONFIRMED",
                canonical_payload_digest=card.canonical_payload_digest,
                signed_record_type=card.signed_record_type,
                cold_root_key_id=cold_res.key_id,
                signature_suite=SUITE_SLH_DSA_128S,
                signature_len=sig_len,
                cold_audit_seq=cold_res.audit_seq,
                cold_owner_sig_count=owner_sig_count,
                cold_total_sig_count=total_sig_count,
                console_audit_seq=entry.seq,
                node_ack_status="UNCONFIRMED",
                node_verified_cold_key_id=None,
                ledger_policy_status=ledger_status,
            )

        def _log_post_sign_failure(outcome_label: str, reason_code: str) -> None:
            self.audit_log.append(
                approval_request_digest=card.approval_request_digest,
                kind=card.kind,
                account_id=card.account_id,
                node_id=card.node_id,
                outcome=outcome_label,
                canonical_payload_digest=card.canonical_payload_digest,
                signed_record_type=card.signed_record_type,
                cold_root_key_id=cold_res.key_id,
                signature_len=sig_len,
                cold_audit_seq=cold_res.audit_seq,
                cold_owner_sig_count=owner_sig_count,
                reason_code=reason_code,
                logical_epoch=card.current_epoch,
            )

        try:
            self._verify_cold_signature(
                account_id=card.account_id,
                acct_ctx=acct_ctx,
                cold_key_id=cold_res.key_id,
                signed_ctx=signed_ctx,
                signature=cold_res.signature,
            )
        except ConsoleProblemError as exc:
            _log_post_sign_failure(
                "SIGNATURE_VERIFY_FAILED",
                exc.reason_codes[0].value if exc.reason_codes else exc.code,
            )
            raise

        sig_block = validate(
            "signature.block",
            {
                "schema": "wwaa-poc/signature.block/1",
                "alg": SUITE_SLH_DSA_128S,
                "key_id": cold_res.key_id,
                "sig": cold_res.signature.hex(),
                "ctx": signed_ctx,
            },
        )

        idempotency_key = f"console-approve-{card.approval_request_digest[5:29]}"
        ledger_policy_status: str | None = None
        if (
            self.sequencer_client is not None
            and card.signed_record_type in {"auth.policy_update", "client.rebind"}
        ):
            try:
                with self._signed_delivery_timeout(self.sequencer_client):
                    pu_resp = self.sequencer_client.submit_policy_update(
                        PolicyUpdateRequest(
                            record_type=card.signed_record_type,  # type: ignore[arg-type]
                            body=card.signed_record,
                            signature=sig_block,
                            new_keyset=card.new_keyset,
                            new_keys=card.new_keys,
                            wait_ms=0,
                        ),
                        idempotency_key=f"ledger-{idempotency_key}",
                    )
                ledger_policy_status = pu_resp.status
                if pu_resp.status == "REJECTED":
                    reason = (
                        pu_resp.reason_codes[0].value
                        if pu_resp.reason_codes
                        else ReasonCode.POLICY_EPOCH_CAS_CONFLICT.value
                    )
                    _log_post_sign_failure("SUBMISSION_FAILED", reason)
                    raise ConsoleProblemError(
                        status=409,
                        code="POLICY_EPOCH_CAS_CONFLICT",
                        title="Ledger Rejected Policy Update",
                        detail="Ledger sequencer rejected the signed policy update.",
                        reason_codes=tuple(pu_resp.reason_codes),
                    )
            except LedgerClientError as exc:
                reason = exc.reason_codes[0].value if exc.reason_codes else exc.code
                _log_post_sign_failure("SUBMISSION_FAILED", reason)
                raise ConsoleProblemError(
                    status=exc.status_code if exc.status_code in {403, 409, 503} else 503,
                    code=exc.code if exc.code in {"POLICY_EPOCH_CAS_CONFLICT", "DENIED"} else "VERIFICATION_UNAVAILABLE",
                    title="Ledger Policy Update Failed",
                    detail=exc.detail,
                    reason_codes=exc.reason_codes,
                    retryable=exc.retryable,
                ) from exc
            except httpx.TimeoutException:
                return _finish_unconfirmed(None)
            except httpx.HTTPError as exc:
                _log_post_sign_failure(
                    "SUBMISSION_FAILED",
                    ReasonCode.VERIFICATION_UNAVAILABLE.value,
                )
                raise ConsoleProblemError(
                    status=503,
                    code="VERIFICATION_UNAVAILABLE",
                    title="Ledger Sequencer Unavailable",
                    detail=f"Failed to submit policy update to ledger: {exc}",
                    reason_codes=(ReasonCode.VERIFICATION_UNAVAILABLE,),
                    retryable=True,
                ) from exc

        submission = OwnerApprovalSubmission(
            approval_request_digest=card.approval_request_digest,
            kind=card.kind,  # type: ignore[arg-type]
            outcome="APPROVED",
            signed_record_type=card.signed_record_type,  # type: ignore[arg-type]
            signed_record=card.signed_record,
            signature=sig_block,
        )
        try:
            ack = self._deliver_to_node(card.node_id, submission, idempotency_key=idempotency_key)
        except _SignedDeliveryTimeout:
            return _finish_unconfirmed(ledger_policy_status)
        except ConsoleProblemError as exc:
            _log_post_sign_failure(
                "DELIVERY_FAILED",
                exc.reason_codes[0].value if exc.reason_codes else exc.code,
            )
            raise
        if not ack.accepted:
            _log_post_sign_failure(
                "DELIVERY_FAILED",
                ack.reason_codes[0].value if ack.reason_codes else "NODE_REJECTED",
            )
            raise ConsoleProblemError(
                status=409,
                code="DENIED",
                title="Owner Node Rejected Signed Approval",
                detail="Owner node did not accept the signed approval submission.",
                reason_codes=tuple(ack.reason_codes),
            )

        entry = self.audit_log.append(
            approval_request_digest=card.approval_request_digest,
            kind=card.kind,
            account_id=card.account_id,
            node_id=card.node_id,
            outcome="APPROVED",
            canonical_payload_digest=card.canonical_payload_digest,
            signed_record_type=card.signed_record_type,
            cold_root_key_id=cold_res.key_id,
            signature_len=sig_len,
            cold_audit_seq=cold_res.audit_seq,
            cold_owner_sig_count=owner_sig_count,
            logical_epoch=card.current_epoch,
        )
        return ApprovalOutcomeResult(
            approval_request_digest=card.approval_request_digest,
            kind=card.kind,
            kind_title=card.kind_title,
            account_id=card.account_id,
            node_id=card.node_id,
            outcome="APPROVED",
            canonical_payload_digest=card.canonical_payload_digest,
            signed_record_type=card.signed_record_type,
            cold_root_key_id=cold_res.key_id,
            signature_suite=SUITE_SLH_DSA_128S,
            signature_len=sig_len,
            cold_audit_seq=cold_res.audit_seq,
            cold_owner_sig_count=owner_sig_count,
            cold_total_sig_count=total_sig_count,
            console_audit_seq=entry.seq,
            node_ack_status=ack.status,
            node_verified_cold_key_id=ack.verified_cold_root_key_id,
            ledger_policy_status=ledger_policy_status,
        )

    def decline_request(
        self,
        *,
        approval_request_digest: str,
        verified_card: VerifiedApprovalCard | None = None,
    ) -> ApprovalOutcomeResult:
        """Decline a pending approval request without invoking the cold device."""
        if verified_card is not None:
            if verified_card.approval_request_digest != approval_request_digest:
                raise ConsoleProblemError(
                    status=422,
                    code="SCHEMA_INVALID",
                    title="Approval Card Digest Mismatch",
                    detail="Verified card digest does not match the approval request digest.",
                    reason_codes=(ReasonCode.PAYLOAD_DIGEST_MISMATCH,),
                )
            card = verified_card
        else:
            card = self.fetch_verified_card(approval_request_digest)
        if self.audit_log.resolved_entry(approval_request_digest) is not None or card.status in {
            "APPROVED",
            "REJECTED",
        }:
            raise ConsoleProblemError(
                status=409,
                code="REVISION_CONFLICT",
                title="Approval Already Resolved",
                detail="This approval request has already been resolved.",
            )

        submission = OwnerApprovalSubmission(
            approval_request_digest=card.approval_request_digest,
            kind=card.kind,  # type: ignore[arg-type]
            outcome="REJECTED",
            rejection_note="Declined by owner on owner-console",
        )
        idempotency_key = f"console-decline-{card.approval_request_digest[5:29]}"
        ack = self._deliver_to_node(card.node_id, submission, idempotency_key=idempotency_key)
        entry = self.audit_log.append(
            approval_request_digest=card.approval_request_digest,
            kind=card.kind,
            account_id=card.account_id,
            node_id=card.node_id,
            outcome="REJECTED",
            canonical_payload_digest=card.canonical_payload_digest,
            logical_epoch=card.current_epoch,
        )
        return ApprovalOutcomeResult(
            approval_request_digest=card.approval_request_digest,
            kind=card.kind,
            kind_title=card.kind_title,
            account_id=card.account_id,
            node_id=card.node_id,
            outcome="REJECTED",
            canonical_payload_digest=card.canonical_payload_digest,
            signed_record_type=None,
            cold_root_key_id=None,
            signature_suite=None,
            signature_len=None,
            cold_audit_seq=None,
            cold_owner_sig_count=None,
            cold_total_sig_count=None,
            console_audit_seq=entry.seq,
            node_ack_status=ack.status,
            node_verified_cold_key_id=ack.verified_cold_root_key_id,
        )

    def _call_cold_device(
        self,
        *,
        card: VerifiedApprovalCard,
        signed_ctx: dict[str, Any],
        approval_code: str,
        approval_binding: Mapping[str, str],
    ) -> ColdCallResult:
        try:
            if card.cold_op is SignerOp.SIGN_ROOT_MANDATE:
                return self.cold_client.sign_root_mandate(
                    account_id=card.account_id,
                    m=signed_ctx,
                    payload=card.signed_record,
                    approval_code=approval_code,
                    approval_binding=approval_binding,
                )
            if card.cold_op is SignerOp.SIGN_POLICY_UPDATE:
                return self.cold_client.sign_policy_update(
                    account_id=card.account_id,
                    m=signed_ctx,
                    payload=card.signed_record,
                    approval_code=approval_code,
                    approval_binding=approval_binding,
                    payload_type=card.signed_record_type,
                )
            if card.cold_op is SignerOp.SIGN_APPROVAL:
                return self.cold_client.sign_approval(
                    account_id=card.account_id,
                    m=signed_ctx,
                    payload=card.signed_record,
                    approval_code=approval_code,
                    approval_binding=approval_binding,
                )
            raise ConsoleProblemError(
                status=400,
                code="SCHEMA_INVALID",
                title="Unsupported Cold-Device Operation",
                detail=f"Unsupported cold-device operation {card.cold_op.value}.",
            )
        except ColdDeviceClientError as exc:
            raise ConsoleProblemError(
                status=503,
                code="VERIFICATION_UNAVAILABLE",
                title="Cold Device Unavailable",
                detail=f"Cold-device signing socket call failed: {exc}",
                reason_codes=(ReasonCode.VERIFICATION_UNAVAILABLE,),
                retryable=True,
            ) from exc

    def _verify_cold_signature(
        self,
        *,
        account_id: str,
        acct_ctx: AccountSigningContext,
        cold_key_id: str,
        signed_ctx: dict[str, Any],
        signature: bytes,
    ) -> None:
        expected_sig_len = SIG_SUITES[SUITE_SLH_DSA_128S].signature_len
        if len(signature) != expected_sig_len:
            raise ConsoleProblemError(
                status=503,
                code="VERIFICATION_UNAVAILABLE",
                title="Invalid Cold Signature Length",
                detail="Cold device returned a signature with unexpected byte length.",
                reason_codes=(ReasonCode.VERIFICATION_UNAVAILABLE,),
            )

        if acct_ctx.cold_root_key_id is not None and cold_key_id != acct_ctx.cold_root_key_id:
            raise ConsoleProblemError(
                status=503,
                code="VERIFICATION_UNAVAILABLE",
                title="Cold Root Key Mismatch",
                detail="Cold device signed with a key id different from the pinned cold root.",
                reason_codes=(ReasonCode.KEY_NOT_IN_KEYSET,),
            )

        public_key = acct_ctx.cold_root_public_key
        if public_key is None:
            try:
                pub_res = self.cold_client.get_public(account_id=account_id)
            except ColdDeviceClientError as exc:
                raise ConsoleProblemError(
                    status=503,
                    code="VERIFICATION_UNAVAILABLE",
                    title="Cold Public Key Unavailable",
                    detail=f"Unable to read cold-root public key for verification: {exc}",
                    reason_codes=(ReasonCode.VERIFICATION_UNAVAILABLE,),
                ) from exc
            if not pub_res.ok or pub_res.public_key is None:
                raise ConsoleProblemError(
                    status=503,
                    code="VERIFICATION_UNAVAILABLE",
                    title="Cold Public Key Unavailable",
                    detail="Cold device did not return a public key for signature verification.",
                    reason_codes=(ReasonCode.KEY_NOT_IN_KEYSET,),
                )
            computed_kid = key_id_for_record(make_key_record(SUITE_SLH_DSA_128S, pub_res.public_key))
            if computed_kid != cold_key_id:
                raise ConsoleProblemError(
                    status=503,
                    code="VERIFICATION_UNAVAILABLE",
                    title="Cold Public Key Mismatch",
                    detail="Returned cold public key does not hash to the returned key_id.",
                    reason_codes=(ReasonCode.KEY_NOT_IN_KEYSET,),
                )
            public_key = pub_res.public_key

        if not pq_verify(SUITE_SLH_DSA_128S, public_key, dumps(signed_ctx), signature):
            raise ConsoleProblemError(
                status=503,
                code="VERIFICATION_UNAVAILABLE",
                title="Cold Signature Verification Failed",
                detail="Signature returned by cold device failed SLH-DSA-128s verification.",
                reason_codes=(ReasonCode.VERIFICATION_UNAVAILABLE,),
            )

    def _read_cold_counters(self, account_id: str) -> tuple[int | None, int | None]:
        try:
            stats_res = self.cold_client.get_stats(account_id=account_id)
        except ColdDeviceClientError:
            return None, None
        if not stats_res.ok or stats_res.stats is None:
            return None, None
        by_owner = stats_res.stats.get("signatures_by_owner", {})
        owner_count = by_owner.get(account_id)
        total_count = stats_res.stats.get("signed_count")
        return (
            int(owner_count) if isinstance(owner_count, int) else None,
            int(total_count) if isinstance(total_count, int) else None,
        )

    def _deliver_to_node(
        self,
        node_id: str,
        submission: OwnerApprovalSubmission,
        *,
        idempotency_key: str,
    ) -> OwnerApprovalAck:
        client = self._owner_clients.get(node_id)
        if client is None:
            raise ConsoleProblemError(
                status=503,
                code="VERIFICATION_UNAVAILABLE",
                title="Owner Node Endpoint Missing",
                detail=f"No mesh client registered for node {node_id}.",
                reason_codes=(ReasonCode.VERIFICATION_UNAVAILABLE,),
            )
        try:
            with self._signed_delivery_timeout(client):
                return client.submit_owner_approval(submission, idempotency_key=idempotency_key)
        except ServiceClientError as exc:
            raise ConsoleProblemError(
                status=exc.status_code if 400 <= exc.status_code < 600 else 503,
                code=exc.code,
                title="Owner Node Delivery Refused",
                detail=exc.detail,
                reason_codes=exc.reason_codes,
                retryable=exc.retryable,
            ) from exc
        except httpx.TimeoutException as exc:
            detail = f"Timed out waiting for node {node_id} to confirm the signed decision: {exc}"
            if submission.outcome == "APPROVED":
                raise _SignedDeliveryTimeout(
                    status=503,
                    code="VERIFICATION_UNAVAILABLE",
                    title="Signed Delivery Unconfirmed",
                    detail=detail,
                    reason_codes=(ReasonCode.VERIFICATION_UNAVAILABLE,),
                    retryable=True,
                ) from exc
            raise ConsoleProblemError(
                status=503,
                code="VERIFICATION_UNAVAILABLE",
                title="Owner Node Delivery Failed",
                detail=f"Failed to deliver approval to node {node_id}: {exc}",
                reason_codes=(ReasonCode.VERIFICATION_UNAVAILABLE,),
                retryable=True,
            ) from exc
        except httpx.HTTPError as exc:
            raise ConsoleProblemError(
                status=503,
                code="VERIFICATION_UNAVAILABLE",
                title="Owner Node Delivery Failed",
                detail=f"Failed to deliver approval to node {node_id}: {exc}",
                reason_codes=(ReasonCode.VERIFICATION_UNAVAILABLE,),
                retryable=True,
            ) from exc

    @contextmanager
    def _signed_delivery_timeout(self, client: object) -> Iterator[None]:
        """Apply ``signed_delivery_timeout`` for one delivery, then restore.

        ``OwnerClient`` and ``SequencerClient`` (package 0S) take one timeout
        for every call. Reads must keep ``http_timeout``. Those clients do not
        accept a per-call timeout, so the httpx client they hold is adjusted
        for this call only and put back, including when the call times out.
        """
        http = getattr(client, "_http", None)
        if not isinstance(http, httpx.Client):
            yield
            return
        previous = http.timeout
        http.timeout = self.config.signed_delivery_timeout
        try:
            yield
        finally:
            http.timeout = previous

    def health_summary(self) -> dict[str, Any]:
        """Return non-secret liveness details for ``GET /healthz``."""
        current_epoch = self.current_logical_epoch()
        return {
            "status": "ok",
            "service": "owner-console",
            "public_origin": self.config.public_origin,
            "cold_socket_present": self.config.cold_socket.exists(),
            "ledger_epoch": str(current_epoch) if current_epoch is not None else None,
            "owners_count": len(self.directory.owners),
            "nodes_count": len(self._owner_clients),
            "audit_seq": self.audit_log.seq,
        }


__all__ = [
    "AccountSigningContext",
    "ApprovalOutcomeResult",
    "InboxItemView",
    "OwnerConsoleService",
    "build_signed_context",
]
